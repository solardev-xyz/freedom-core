"""blacksmith-watchdog.py: a Blacksmith job queued with no runner for 10
minutes cancels the run, but only while a fresh fetch of each stuck job, on
its own, still finds one queued, right before each cancel and force-cancel; a
rejected request is retried, and a job still stuck a minute on is
force-cancelled, rejections or not; "cancelled" needs a `cancelled`
conclusion, and anything less is unconfirmed and goes back to watching; a job
that gets a runner, a job on GitHub's label and a job not listed yet never
cancel anything; and nothing it meets, an API that fails or hangs included,
makes it raise."""

import datetime
import importlib.util
import io
import pathlib
import threading
import time
import unittest
import unittest.mock
import urllib.error

SPEC = importlib.util.spec_from_file_location(
    "watchdog", pathlib.Path(__file__).with_name("blacksmith-watchdog.py")
)
watchdog = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(watchdog)
# Quiet: the tests read what it did, not what it logged.
watchdog.log = lambda message: None

START = 1_800_000_000.0
STUCK = START + watchdog.STUCK_AFTER
BLACKSMITH = ["blacksmith-6vcpu-macos-26"]
GITHUB = ["macos-latest"]


def stamp(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def job(name, status="queued", labels=BLACKSMITH, runner=None, created=START, conclusion=None):
    return {"id": sum(map(ord, name)), "name": name, "status": status, "labels": labels,
            "runner_name": runner, "created_at": stamp(created), "conclusion": conclusion}


def started(name):
    return job(name, status="in_progress", runner="blacksmith-1")


def cancelled(name):
    return job(name, status="completed", conclusion="cancelled")


def finished(name):
    return job(name, status="completed", conclusion="success", runner="blacksmith-1")


class Clock:
    def __init__(self):
        self.t = START

    def now(self):
        return self.t

    def sleep(self, seconds):
        assert seconds >= 0
        self.t += seconds


class Api:
    """A run whose jobs are a function of the clock: what the run lists, and
    separately what a fetch of one job answers (by default the same). After
    an accepted cancel or force-cancel, `cancelled_by` names which of them
    took, and the jobs are `after_cancel`'s. `reject` counts how many of each
    request are rejected (None: all of them)."""

    def __init__(self, clock, listing, fetch=None, after_cancel=None, takes=("cancel",),
                 reject=None, fail=()):
        self.clock, self.listing, self.fetch = clock, listing, fetch or listing
        self.after_cancel, self.takes = after_cancel, takes
        self.reject = dict(reject or {})
        self.fail = set(fail)
        self.calls = []
        self.cancelled_by = None

    def jobs(self, source):
        if self.cancelled_by and self.after_cancel is not None:
            source = self.after_cancel
        return source(self.clock.t) if callable(source) else source

    def __call__(self, method, route):
        self.calls.append((method, route, self.clock.t))
        if method == "POST":
            action = route.rsplit("/", 1)[-1]
            left = self.reject.get(action, 0)
            if left is None or left > 0:
                if left:
                    self.reject[action] = left - 1
                raise watchdog.ApiError(f"POST {route}: HTTP 500")
            if action in self.takes:
                self.cancelled_by = action
            return {}
        if "list" in self.fail and "/attempts/" in route:
            raise watchdog.ApiError(f"GET {route}: HTTP 500")
        if route.startswith("actions/jobs/") and (
                "fetch" in self.fail or f"fetch {route.rsplit('/', 1)[-1]}" in self.fail):
            raise watchdog.ApiError(f"GET {route}: HTTP 500")
        if route.startswith("actions/jobs/"):
            wanted = int(route.rsplit("/", 1)[-1])
            return next((j for j in self.jobs(self.fetch) if j["id"] == wanted), None)
        return {"jobs": self.jobs(self.listing)}

    def posts(self):
        return [route.rsplit("/", 1)[-1] for method, route, _ in self.calls if method == "POST"]

    def times(self, method):
        return [t for m, _, t in self.calls if m == method]


def run(api, clock, watched, **timing):
    return watchdog.watch(api, "7", "1", watched, now=clock.now, sleep=clock.sleep, **timing)


class Assess(unittest.TestCase):
    def test_the_decision_table(self):
        now = START + 11 * 60
        jobs = [
            started("started"),
            job("assigned", runner="blacksmith-2"),
            finished("finished"),
            job("on github", labels=GITHUB),
            job("fresh", created=now - 60),
            job("stuck"),
            job("no date") | {"created_at": "not a date"},
            job("waiting for approval", status="waiting"),
        ]
        watched = ["started", "assigned", "finished", "on github", "fresh", "stuck",
                   "no date", "waiting for approval", "not listed"]
        state = watchdog.assess(jobs, watched, now)
        self.assertEqual(state["done"], ["started", "assigned", "finished", "on github"])
        self.assertEqual(state["waiting"], ["fresh", "no date"])
        self.assertEqual(state["stuck"], ["stuck", "waiting for approval"])
        self.assertEqual([j["name"] for j in state["stuck_jobs"]], state["stuck"])
        self.assertEqual(state["pending"], ["not listed"])

    def test_ten_minutes_exactly_is_stuck(self):
        self.assertEqual(watchdog.assess([job("a")], ["a"], STUCK)["stuck"], ["a"])
        self.assertEqual(watchdog.assess([job("a")], ["a"], STUCK - 1)["waiting"], ["a"])

    def test_watch_jobs_one_per_line(self):
        self.assertEqual(watchdog.parse_watch_list("  a (x)\n\nb\n  "), ["a (x)", "b"])
        self.assertEqual(watchdog.parse_watch_list(None), [])


class Watch(unittest.TestCase):
    def test_every_job_started_ends_the_watch_without_a_cancel(self):
        clock = Clock()
        api = Api(clock, [started("a"), finished("b")])
        self.assertEqual(run(api, clock, ["a", "b"])["outcome"], "all-started")
        self.assertEqual(api.posts(), [])
        self.assertEqual(clock.t, START)

    def test_a_job_that_gets_a_runner_in_time_is_left_alone(self):
        clock = Clock()
        api = Api(clock, lambda t: [job("a", runner="r" if t >= START + 9 * 60 else None)])
        self.assertEqual(run(api, clock, ["a"])["outcome"], "all-started")
        self.assertEqual(api.posts(), [])

    def test_a_job_queued_ten_minutes_cancels_the_run(self):
        clock = Clock()
        api = Api(clock, [started("a"), job("b")], after_cancel=[started("a"), cancelled("b")])
        self.assertEqual(run(api, clock, ["a", "b"]), {"outcome": "cancelled", "stuck": ["b"]})
        self.assertEqual(api.posts(), ["cancel"])
        cancel_at = api.times("POST")[0]
        self.assertGreaterEqual(cancel_at, STUCK)
        self.assertLess(cancel_at, STUCK + watchdog.POLL)

    def test_the_job_is_fetched_again_right_before_the_cancel(self):
        clock = Clock()
        api = Api(clock, [job("a")], after_cancel=[cancelled("a")])
        run(api, clock, ["a"])
        before = [route for method, route, _ in api.calls][-3:]
        self.assertEqual(before[0], f"actions/jobs/{job('a')['id']}")
        self.assertEqual(before[1], "actions/runs/7/cancel")

    def test_a_runner_assigned_after_the_listing_spares_the_run(self):
        # The listing still says queued; the job itself already has a runner.
        clock = Clock()
        api = Api(clock, lambda t: [job("a")] if t < STUCK + 5 else [started("a")],
                  fetch=lambda t: [job("a", runner="blacksmith-3") if t >= STUCK else job("a")])
        self.assertEqual(run(api, clock, ["a"])["outcome"], "all-started")
        self.assertEqual(api.posts(), [])

    def test_a_runner_assigned_after_the_cancel_spares_the_force_cancel(self):
        # The cancel was accepted but didn't take; before the force-cancel,
        # the job turns out to have a runner. No job concluded cancelled, so
        # that is no confirmed cancel: the watch goes on, and ends unconfirmed.
        clock = Clock()
        late = lambda t: api.posts() and t >= api.times("POST")[0] + 30  # noqa: E731
        api = Api(clock, lambda t: [started("a") if late(t) else job("a")], takes=(),
                  fetch=lambda t: [started("a") if late(t) else job("a")])
        self.assertEqual(run(api, clock, ["a"]), {"outcome": "unconfirmed", "stuck": ["a"]})
        self.assertEqual(api.posts(), ["cancel"])

    def test_a_job_that_gets_a_runner_is_no_confirmation(self):
        # Codex's case: an accepted cancel never takes; A gets a runner, and
        # B, queued later, crosses ten minutes. The watch must not stop at A.
        clock = Clock()
        b_created = START + 5 * 60
        a_runs = lambda t: api.posts() and t >= api.times("POST")[0] + 20  # noqa: E731
        jobs = lambda t: [started("a") if a_runs(t) else job("a"),  # noqa: E731
                          job("b", created=b_created)]
        api = Api(clock, jobs, takes=())
        result = run(api, clock, ["a", "b"])
        self.assertEqual(result, {"outcome": "unconfirmed", "stuck": ["b"]})
        later = [t for t in api.times("POST") if t >= b_created + watchdog.STUCK_AFTER]
        self.assertTrue(later, "no cancel once b was stuck")
        fetched_b = [t for _, route, t in api.calls if route == f"actions/jobs/{job('b')['id']}"]
        self.assertTrue(fetched_b and min(fetched_b) <= min(later))

    def test_a_cancel_that_does_not_take_is_forced(self):
        clock = Clock()
        api = Api(clock, [job("a")], takes=("force-cancel",), after_cancel=[cancelled("a")])
        self.assertEqual(run(api, clock, ["a"])["outcome"], "cancelled")
        self.assertEqual(api.posts(), ["cancel", "force-cancel"])
        cancel_at, force_at = api.times("POST")
        self.assertGreaterEqual(force_at - cancel_at, watchdog.CANCEL_GRACE)

    def test_a_rejected_cancel_is_retried_until_accepted(self):
        clock = Clock()
        api = Api(clock, [job("a")], after_cancel=[cancelled("a")], reject={"cancel": 2})
        self.assertEqual(run(api, clock, ["a"])["outcome"], "cancelled")
        self.assertEqual(api.posts(), ["cancel", "cancel", "cancel"])

    def test_both_requests_rejected_is_unconfirmed_not_cancelled(self):
        clock = Clock()
        api = Api(clock, [job("a")], reject={"cancel": None, "force-cancel": None})
        result = run(api, clock, ["a"])
        self.assertEqual(result, {"outcome": "unconfirmed", "stuck": ["a"]})
        self.assertGreater(api.posts().count("cancel"), 1)
        self.assertIsNone(api.cancelled_by)

    def test_an_accepted_cancel_that_never_takes_is_unconfirmed(self):
        clock = Clock()
        api = Api(clock, [job("a")], takes=(), reject={"force-cancel": None})
        self.assertEqual(run(api, clock, ["a"])["outcome"], "unconfirmed")
        self.assertEqual(api.posts()[0], "cancel")
        self.assertIn("force-cancel", api.posts())

    def test_accepted_requests_are_sent_once_each(self):
        # Neither takes: one cancel, one force-cancel after the grace, then
        # only rechecks until the window ends.
        clock = Clock()
        api = Api(clock, [job("a")], takes=())
        self.assertEqual(run(api, clock, ["a"])["outcome"], "unconfirmed")
        first = [route.rsplit("/", 1)[-1] for method, route, t in api.calls
                 if method == "POST" and t < STUCK + watchdog.CANCEL_WINDOW]
        self.assertEqual(first, ["cancel", "force-cancel"])

    def test_rejected_cancels_still_lead_to_a_force_cancel(self):
        # Every cancel rejected: a minute after the first fresh look found the
        # job stuck, the request is a force-cancel.
        clock = Clock()
        api = Api(clock, [job("a")], takes=("force-cancel",), reject={"cancel": None},
                  after_cancel=[cancelled("a")])
        self.assertEqual(run(api, clock, ["a"])["outcome"], "cancelled")
        posts = api.posts()
        self.assertGreater(posts.count("cancel"), 1)
        self.assertEqual(posts[-1], "force-cancel")
        force_at = api.times("POST")[-1]
        self.assertGreaterEqual(force_at, STUCK + watchdog.CANCEL_GRACE)
        self.assertLess(force_at, STUCK + watchdog.CANCEL_WINDOW)

    def test_one_failed_lookup_does_not_hide_another_stuck_job(self):
        clock = Clock()
        api = Api(clock, [job("a"), job("b")], fail=[f"fetch {job('a')['id']}"],
                  after_cancel=[cancelled("a"), cancelled("b")])
        self.assertEqual(run(api, clock, ["a", "b"])["outcome"], "cancelled")
        self.assertEqual(api.posts(), ["cancel"])

    def test_no_cancel_while_the_job_cannot_be_fetched_again(self):
        clock = Clock()
        api = Api(clock, [job("a")], fail=["fetch"])
        self.assertEqual(run(api, clock, ["a"]), {"outcome": "unconfirmed", "stuck": ["a"]})
        self.assertEqual(api.posts(), [])

    def test_the_watch_keeps_its_time_budget(self):
        # Nothing ever takes: cancel windows follow polls until the deadline,
        # and the last one ends inside the budget the hard stop is set from.
        for reject in [{"cancel": None, "force-cancel": None}, {}]:
            clock = Clock()
            api = Api(clock, [job("a")], takes=(), reject=reject)
            self.assertEqual(run(api, clock, ["a"])["outcome"], "unconfirmed")
            polls = [t for _, route, t in api.calls if "/attempts/" in route]
            self.assertLessEqual(max(polls), START + watchdog.MAX_WAIT)
            last = max(t for _, _, t in api.calls)
            self.assertLess(last, max(polls) + watchdog.CANCEL_WINDOW)
            self.assertLessEqual(clock.t, START + watchdog.SLOWEST_FINISH)

    def test_a_job_queued_on_github_is_never_cancelled(self):
        clock = Clock()
        api = Api(clock, [job("a", labels=GITHUB)])
        self.assertEqual(run(api, clock, ["a"])["outcome"], "all-started")
        self.assertEqual(api.posts(), [])

    def test_a_job_never_listed_ends_at_the_deadline_without_a_cancel(self):
        clock = Clock()
        api = Api(clock, [job("other")])
        self.assertEqual(run(api, clock, ["a"])["outcome"], "deadline")
        self.assertEqual(api.posts(), [])
        self.assertEqual(clock.t, START + watchdog.MAX_WAIT)

    def test_an_api_that_always_fails_ends_at_the_deadline(self):
        clock = Clock()
        api = Api(clock, [job("a")], fail=["list", "fetch"])
        self.assertEqual(run(api, clock, ["a"])["outcome"], "deadline")
        self.assertEqual(api.posts(), [])
        self.assertLessEqual(max(t for _, _, t in api.calls), START + watchdog.MAX_WAIT)

    def test_no_jobs_to_watch(self):
        clock = Clock()
        api = Api(clock, [])
        self.assertEqual(run(api, clock, [])["outcome"], "nothing-to-watch")
        self.assertEqual(api.calls, [])


class Main(unittest.TestCase):
    def test_an_unexpected_error_is_no_failure(self):
        def broken(method, route):
            raise TypeError("not an API error")

        self.assertEqual(watchdog.main({"WATCH_JOBS": "a"}, api=broken)["outcome"], "error")

    def test_the_summary(self):
        for outcome, text in [("cancelled", "No Blacksmith runner for a, b after 10 minutes"),
                              ("unconfirmed", "no cancel was confirmed")]:
            with unittest.mock.patch("builtins.open", unittest.mock.mock_open()) as opened:
                watchdog.summarise({"outcome": outcome, "stuck": ["a", "b"]},
                                   {"GITHUB_STEP_SUMMARY": "summary.md"})
            written = "".join(call.args[0] for call in opened().write.call_args_list)
            self.assertIn(text, written)


class Requests(unittest.TestCase):
    def test_a_request_that_never_answers_is_an_api_error(self):
        release = threading.Event()

        def hangs(request, timeout):
            release.wait(5)
            raise AssertionError("not reached")

        api = watchdog.make_api("t", "o/r", timeout=0.2, urlopen=hangs)
        began = time.monotonic()
        with self.assertRaises(watchdog.ApiError):
            api("GET", "actions/runs/7/attempts/1/jobs")
        self.assertLess(time.monotonic() - began, 2)
        release.set()

    def test_an_http_error_is_an_api_error(self):
        def refuses(request, timeout):
            raise urllib.error.HTTPError(request.full_url, 403, "Forbidden", {}, io.BytesIO(b""))

        api = watchdog.make_api("t", "o/r", urlopen=refuses)
        with self.assertRaises(watchdog.ApiError):
            api("POST", "actions/runs/7/cancel")

    def test_the_request(self):
        seen = {}

        class Response(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        def answers(request, timeout):
            seen.update(url=request.full_url, method=request.get_method(),
                        auth=request.get_header("Authorization"), timeout=timeout)
            return Response(b'{"jobs": []}')

        api = watchdog.make_api("secret", "o/r", "https://api.example", urlopen=answers)
        self.assertEqual(api("GET", "actions/runs/7/attempts/1/jobs?page=1"), {"jobs": []})
        self.assertEqual(seen, {"url": "https://api.example/repos/o/r/actions/runs/7/attempts/1/jobs?page=1",
                                "method": "GET", "auth": "Bearer secret",
                                "timeout": watchdog.REQUEST_TIMEOUT})


class Timing(unittest.TestCase):
    def test_the_hard_stop_follows_the_slowest_finish(self):
        self.assertEqual(watchdog.SLOWEST_FINISH, 18.5 * 60)
        self.assertEqual(watchdog.HARD_STOP, 19 * 60)
        self.assertLess(watchdog.CANCEL_GRACE + watchdog.RETRY, watchdog.CANCEL_WINDOW)

    def test_the_hard_stop_exits_with_zero(self):
        exited = threading.Event()
        codes = []

        def exit(code):
            codes.append(code)
            exited.set()

        watchdog.arm_hard_stop(0.05, exit=exit)
        self.assertTrue(exited.wait(2))
        self.assertEqual(codes, [0])


if __name__ == "__main__":
    unittest.main()
