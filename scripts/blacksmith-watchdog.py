#!/usr/bin/env python3
"""Cancels this CI run when a Blacksmith macOS job never gets a runner.

With the repository variable MACOS_RUNNER set to `blacksmith`, the macOS jobs
of ci.yml, services.yml and colibrid.yml run on Blacksmith's
`blacksmith-6vcpu-macos-26` on a run's first attempt, and on GitHub's
`macos-latest` on any later one (each workflow's "Where the macOS jobs run").
A Blacksmith label behaves like a self-hosted one: when no machine picks a
job up, GitHub doesn't fail it but leaves it queued for up to 24 hours. All
this has to do is turn that into a cancel, which a re-run of the run's
failed jobs (`gh run rerun <id> --failed`, attempt 2) moves to GitHub.

A port of freedom-browser's scripts/ci/blacksmith-watchdog.js, without its
WAIT_FOR_JOBS (only its release workflow needs that, and no release workflow
here runs on Blacksmith), and with a cancel that is rechecked before each
request and confirmed after. The rules:

  - Only the jobs WATCH_JOBS names, and only while their labels name a
    `blacksmith-` runner. A watched job not listed yet is pending: it wasn't
    queued, so its clock hasn't started.
  - Stuck: still queued, no runner, STUCK_AFTER (10 minutes) after its own
    `created_at`. Blacksmith picked jobs up in under 40 s in freedom-browser's
    trial, so 10 minutes is far outside a healthy wait.
  - One stuck job cancels the whole run: GitHub has no API to cancel a
    single job, and the re-run takes every cancelled job anyway.
  - A listing can be stale by the time it is read. Right before each cancel
    and force-cancel request, each stuck job is fetched again, on its own (one
    that can't be fetched doesn't hide the others): the request is made only
    while one of them is still queued with no runner. If every one has a
    runner and no request was accepted, the run is spared and the watch goes
    on.
  - A rejected request is retried every RETRY seconds, for CANCEL_WINDOW
    after the decision. Once a job has stayed stuck for CANCEL_GRACE since
    the first fresh look that found it so, the request is a force-cancel,
    whether or not the cancel was accepted. Each accepted request is sent
    once.
  - "cancelled" means a stuck job was seen with the conclusion `cancelled`.
    Anything short of that, an accepted cancel whose jobs got runners anyway
    or a window that ran out, is logged as unconfirmed, and the watch goes on
    with the jobs still queued, inside the same deadline; a watch that never
    sees a cancel confirmed ends as unconfirmed.
  - Exit as soon as every watched job has started (or finished, or was
    skipped); never cancel a run whose watched jobs have all started.
  - Never fail: a failed watchdog would be one more red check on a healthy
    run, worse than the outage it guards against. An API error is logged and
    retried, each request gives up after REQUEST_TIMEOUT, the watch ends at
    MAX_WAIT without a cancel when nothing is stuck, and HARD_STOP exits the
    process with 0 whatever is still in flight, inside the step's and the
    job's `timeout-minutes`.

Env: GITHUB_TOKEN (`actions: write`), GITHUB_REPOSITORY, GITHUB_RUN_ID,
GITHUB_RUN_ATTEMPT, WATCH_JOBS (one job name per line), and optionally
GITHUB_API_URL and GITHUB_STEP_SUMMARY.

usage: python3 scripts/blacksmith-watchdog.py
"""

import datetime
import json
import os
import sys
import threading
import time
import urllib.request

STUCK_AFTER = 10 * 60
MAX_WAIT = 16 * 60
POLL = 30
# From the decision to cancel: how long a rejected request is retried and an
# accepted one awaited, and how long a job stays stuck, from the first fresh
# look that found it so, before the request is a force-cancel.
CANCEL_WINDOW = 120
CANCEL_GRACE = 60
RETRY = 10
# One API request, headers and body, before it counts as an API error.
REQUEST_TIMEOUT = 15
# The latest the watch can still be working, every request taking its full
# timeout (a run lists well under 100 jobs, so one page a listing): the last
# poll starts just before the deadline and finds a job stuck, the cancel
# window runs out, and one request started just before its end runs on.
# 18.5 min; 30 s of slack on top for the hard stop: 19 min. The workflows'
# step timeout (21 min) and job timeout (30 min) sit above it.
SLOWEST_FINISH = MAX_WAIT + REQUEST_TIMEOUT + CANCEL_WINDOW + REQUEST_TIMEOUT
HARD_STOP = SLOWEST_FINISH + 30
BLACKSMITH_PREFIX = "blacksmith-"
# Statuses of a job no runner has started.
NOT_STARTED = {"queued", "waiting", "pending", "requested"}


class ApiError(Exception):
    pass


def log(message):
    print(f"blacksmith-watchdog: {message}", flush=True)


def parse_watch_list(text):
    return [line.strip() for line in (text or "").split("\n") if line.strip()]


def on_blacksmith(job):
    return any(str(label).startswith(BLACKSMITH_PREFIX) for label in job.get("labels") or [])


def unstarted(job):
    """Queued on a Blacksmith label, with no runner."""
    return job.get("status") in NOT_STARTED and not job.get("runner_name") and on_blacksmith(job)


def created_at(job):
    """The job's `created_at` as a Unix time, or None."""
    try:
        stamp = str(job.get("created_at") or "").replace("Z", "+00:00")
        return datetime.datetime.fromisoformat(stamp).timestamp()
    except ValueError:
        return None


def assess(jobs, watched, now, stuck_after=STUCK_AFTER):
    """The watched jobs as pending (not listed yet), waiting (queued on a
    Blacksmith label, under the threshold), stuck (queued past it) and done
    (started, finished, skipped, or not on Blacksmith at all), by name; and
    the stuck jobs themselves."""
    state = {"pending": [], "waiting": [], "stuck": [], "done": [], "stuck_jobs": []}
    for name in watched:
        matches = [job for job in jobs if job.get("name") == name]
        if not matches:
            state["pending"].append(name)
            continue
        for job in matches:
            if not unstarted(job):
                state["done"].append(name)
                continue
            created = created_at(job)
            age = now - created if created is not None else 0
            if age >= stuck_after:
                state["stuck"].append(name)
                state["stuck_jobs"].append(job)
            else:
                state["waiting"].append(name)
    return state


def make_api(token, repo, api_url="https://api.github.com", timeout=REQUEST_TIMEOUT,
             urlopen=urllib.request.urlopen):
    """A call to the repository's REST API, bounded as a whole: urllib's own
    timeout bounds each socket operation, not a response that trickles in, so
    the request runs on a thread of its own that is abandoned at `timeout`."""

    def call(method, route):
        request = urllib.request.Request(
            f"{api_url}/repos/{repo}/{route}",
            method=method,
            data=b"" if method == "POST" else None,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        with urlopen(request, timeout=timeout) as response:
            body = response.read()
        if not body:
            return None
        try:
            return json.loads(body)
        except ValueError:
            # A cancel's body that isn't JSON is no error.
            return None

    def api(method, route):
        result = {}

        def run():
            try:
                result["value"] = call(method, route)
            except Exception as error:  # noqa: BLE001 - every failure is an API error
                result["error"] = error

        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        worker.join(timeout)
        if worker.is_alive():
            raise ApiError(f"{method} {route}: no answer in {timeout} s")
        if "error" in result:
            raise ApiError(f"{method} {route}: {result['error']}")
        return result.get("value")

    return api


def list_jobs(api, run_id, attempt):
    jobs = []
    for page in range(1, 11):
        body = api("GET", f"actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100&page={page}")
        batch = (body or {}).get("jobs") or []
        jobs.extend(batch)
        if len(batch) < 100:
            break
    return jobs


def describe(job):
    labels = ", ".join(job.get("labels") or [])
    return f"{job.get('name')} [{labels}] queued since {job.get('created_at')}"


def classify(job):
    """A stuck job, fetched again: "cancelled" (its conclusion), "started" (it
    has a runner, or ran, or isn't on Blacksmith), "stuck" (still queued with
    no runner), or "unknown" (no answer)."""
    if not job:
        return "unknown"
    if job.get("status") == "completed":
        return "cancelled" if job.get("conclusion") == "cancelled" else "started"
    return "stuck" if unstarted(job) else "started"


def recheck(api, stuck_jobs, now, end):
    """Each stuck job fetched again, on its own, while the window lasts: its
    id mapped to classify()'s answer. A fetch that fails, or one the window
    leaves no time for, is "unknown" and doesn't stop the others."""
    states = {}
    for job in stuck_jobs:
        if now() >= end:
            states[job.get("id")] = "unknown"
            continue
        try:
            states[job.get("id")] = classify(api("GET", f"actions/jobs/{job.get('id')}"))
        except ApiError as error:
            log(f"could not fetch {job.get('name')} again ({error})")
            states[job.get("id")] = "unknown"
    return states


def cancel(api, run_id, stuck_jobs, now, sleep, window=CANCEL_WINDOW, grace=CANCEL_GRACE,
           retry=RETRY):
    """Cancels the run while a stuck job is still queued: "cancelled" (a stuck
    job's conclusion is `cancelled`), "spared" (every one got a runner before
    any request was accepted), or "unconfirmed" (they got runners after an
    accepted request without being cancelled, or the window ran out with one
    still queued or unread)."""
    end = now() + window
    confirmed = None  # the first fresh look that found a job still stuck
    accepted = []
    while True:
        states = recheck(api, stuck_jobs, now, end)
        if "cancelled" in states.values():
            log("confirmed: a stuck job's conclusion is cancelled")
            return "cancelled"
        if all(state == "started" for state in states.values()):
            if accepted:
                log(f"unconfirmed: the {accepted[-1]} was accepted, but the stuck jobs got "
                    "runners without being cancelled")
                return "unconfirmed"
            log("the stuck jobs got runners before a cancel was accepted; not cancelling")
            return "spared"
        if now() >= end:
            break
        if "stuck" in states.values():
            if confirmed is None:
                confirmed = now()
            action = "force-cancel" if now() - confirmed >= grace else "cancel"
            if action not in accepted:
                try:
                    api("POST", f"actions/runs/{run_id}/{action}")
                    accepted.append(action)
                    log(f"{action} requested for run {run_id}")
                except ApiError as error:
                    log(f"{action} rejected ({error}); trying again")
        sleep(max(0, min(retry, end - now())))
    what = f"the {accepted[-1]} was accepted" if accepted else "no cancel was accepted"
    log(f"unconfirmed: {what}, and no stuck job was seen cancelled within {window} s")
    return "unconfirmed"


def watch(api, run_id, attempt, watched, now=time.time, sleep=time.sleep,
          stuck_after=STUCK_AFTER, max_wait=MAX_WAIT, poll=POLL, **cancel_timing):
    if not watched:
        log("no jobs to watch")
        return {"outcome": "nothing-to-watch"}
    deadline = now() + max_wait
    log(f"watching {' | '.join(watched)} on run {run_id} attempt {attempt}")
    last = None
    unconfirmed = None  # the stuck jobs of the last cancel not confirmed

    def finish(outcome):
        if unconfirmed:
            return {"outcome": "unconfirmed", "stuck": unconfirmed}
        return {"outcome": outcome}

    while True:
        try:
            jobs = list_jobs(api, run_id, attempt)
        except ApiError as error:
            log(f"could not list jobs ({error}); trying again")
            jobs = None
        if jobs is not None:
            state = assess(jobs, watched, now(), stuck_after)
            last = state
            if state["stuck"]:
                for job in state["stuck_jobs"]:
                    log(f"no runner after {stuck_after // 60} min: {describe(job)}")
                log("cancelling the run, so a re-run of its failed jobs runs these on GitHub's runners")
                outcome = cancel(api, run_id, state["stuck_jobs"], now, sleep, **cancel_timing)
                if outcome == "cancelled":
                    return {"outcome": "cancelled", "stuck": state["stuck"]}
                if outcome == "unconfirmed":
                    unconfirmed = state["stuck"]
                    log("watching the jobs still queued again")
            elif not state["pending"] and not state["waiting"]:
                log(f"every watched job has a runner or needs none: {' | '.join(state['done'])}")
                return finish("all-started")
        if now() >= deadline:
            detail = ""
            if last:
                detail = (f" (pending: {' | '.join(last['pending']) or '-'};"
                          f" waiting: {' | '.join(last['waiting']) or '-'})")
            log(f"giving up after {max_wait // 60} min without a confirmed cancel{detail}")
            return finish("deadline")
        # Never past the deadline: the last poll starts no later than it.
        sleep(max(0, min(poll, deadline - now())))


SUMMARIES = {
    "all-started": "Every Blacksmith job got a runner; nothing to do.",
    "cancelled": "No Blacksmith runner for {stuck} after 10 minutes: cancelled the run, so a "
                 "re-run of its failed jobs (attempt 2) runs them on GitHub's runners.",
    "unconfirmed": "No Blacksmith runner for {stuck} after 10 minutes, and no cancel was "
                   "confirmed (no stuck job concluded cancelled): check the run, and cancel and "
                   "re-run it by hand if it still waits.",
    "deadline": "Stopped watching at the deadline without cancelling anything.",
    "error": "Stopped on an unexpected error without cancelling anything.",
    "nothing-to-watch": "No jobs to watch.",
}


def summarise(result, env):
    path = env.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    line = SUMMARIES.get(result["outcome"], result["outcome"])
    try:
        with open(path, "a", encoding="utf-8") as summary:
            summary.write(f"### Blacksmith watchdog\n\n{line.format(stuck=', '.join(result.get('stuck', [])))}\n")
    except OSError:
        pass  # A summary is a nicety; never let it fail the job.


def main(env=os.environ, **overrides):
    try:
        api = overrides.pop("api", None) or make_api(
            env.get("GITHUB_TOKEN", ""),
            env.get("GITHUB_REPOSITORY", ""),
            env.get("GITHUB_API_URL") or "https://api.github.com",
        )
        result = watch(api, env.get("GITHUB_RUN_ID", ""), env.get("GITHUB_RUN_ATTEMPT") or "1",
                       parse_watch_list(env.get("WATCH_JOBS")), **overrides)
    except Exception as error:  # noqa: BLE001 - never fail the job
        log(f"unexpected error, exiting without cancelling: {error!r}")
        result = {"outcome": "error"}
    summarise(result, env)
    return result


def arm_hard_stop(seconds=HARD_STOP, exit=os._exit):
    """Exits with 0 after `seconds` whatever is still running, so a stalled
    request or a slow cancel never outlives the step and turns into a
    timed-out (cancelled) job. A daemon timer: a finished watch exits at once."""

    def stop():
        log(f"hard stop after {seconds} s; exiting without waiting further")
        sys.stdout.flush()
        exit(0)

    timer = threading.Timer(seconds, stop)
    timer.daemon = True
    timer.start()
    return timer


if __name__ == "__main__":
    arm_hard_stop()
    main()
    sys.exit(0)
