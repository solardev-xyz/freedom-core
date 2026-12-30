"""blacksmith-watchdog.py: a Blacksmith job queued with no runner for 10
minutes cancels the run (and a cancel that doesn't take is forced); a job that
gets a runner, a job on GitHub's label and a job not listed yet never do; and
nothing it meets, an API that fails or hangs included, makes it raise."""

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
BLACKSMITH = ["blacksmith-6vcpu-macos-26"]
GITHUB = ["macos-latest"]


def stamp(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def job(name, status="queued", labels=BLACKSMITH, runner=None, created=START):
    return {"name": name, "status": status, "labels": labels, "runner_name": runner,
            "created_at": stamp(created)}


class Clock:
    def __init__(self):
        self.t = START

    def now(self):
        return self.t

    def sleep(self, seconds):
        assert seconds >= 0
        self.t += seconds


class Api:
    """The run's jobs as a function of the clock, and the requests made."""

    def __init__(self, clock, jobs, fail=(), after_cancel=None):
        self.clock, self.jobs, self.fail, self.after_cancel = clock, jobs, set(fail), after_cancel
        self.calls = []
        self.cancelled = False

    def __call__(self, method, route):
        self.calls.append((method, route, self.clock.t))
        kind = route.split("?")[0].rsplit("/", 1)[-1]
        if kind in self.fail or "all" in self.fail:
            raise watchdog.ApiError(f"{method} {route}: HTTP 500")
        if kind == "cancel":
            self.cancelled = True
            return {}
        if kind == "force-cancel":
            return {}
        jobs = self.after_cancel if self.cancelled and self.after_cancel is not None else self.jobs
        return {"jobs": jobs(self.clock.t) if callable(jobs) else jobs}

    def posts(self):
        return [route.rsplit("/", 1)[-1] for method, route, _ in self.calls if method == "POST"]


def run(api, clock, watched):
    return watchdog.watch(api, "7", "1", watched, now=clock.now, sleep=clock.sleep)


class Assess(unittest.TestCase):
    def test_the_decision_table(self):
        now = START + 11 * 60
        jobs = [
            job("started", status="in_progress", runner="blacksmith-1"),
            job("assigned", runner="blacksmith-2"),
            job("finished", status="completed"),
            job("on github", labels=GITHUB),
            job("fresh", created=now - 60),
            job("stuck"),
            job("no date", created=START) | {"created_at": "not a date"},
            job("waiting for approval", status="waiting"),
        ]
        watched = ["started", "assigned", "finished", "on github", "fresh", "stuck",
                   "no date", "waiting for approval", "not listed"]
        state = watchdog.assess(jobs, watched, now)
        self.assertEqual(state["done"], ["started", "assigned", "finished", "on github"])
        self.assertEqual(state["waiting"], ["fresh", "no date"])
        self.assertEqual(state["stuck"], ["stuck", "waiting for approval"])
        self.assertEqual(state["pending"], ["not listed"])

    def test_ten_minutes_exactly_is_stuck(self):
        state = watchdog.assess([job("a")], ["a"], START + watchdog.STUCK_AFTER)
        self.assertEqual(state["stuck"], ["a"])
        state = watchdog.assess([job("a")], ["a"], START + watchdog.STUCK_AFTER - 1)
        self.assertEqual(state["waiting"], ["a"])

    def test_watch_jobs_one_per_line(self):
        self.assertEqual(watchdog.parse_watch_list("  a (x)\n\nb\n  "), ["a (x)", "b"])
        self.assertEqual(watchdog.parse_watch_list(None), [])


class Watch(unittest.TestCase):
    def test_every_job_started_ends_the_watch_without_a_cancel(self):
        clock = Clock()
        api = Api(clock, [job("a", status="in_progress", runner="r"), job("b", status="completed")])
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
        api = Api(clock, [job("a", status="in_progress", runner="r"), job("b")],
                  after_cancel=[job("b", status="completed")])
        result = run(api, clock, ["a", "b"])
        self.assertEqual(result, {"outcome": "cancelled", "stuck": ["b"]})
        self.assertEqual(api.posts(), ["cancel"])
        cancel_at = [t for method, _, t in api.calls if method == "POST"][0]
        self.assertGreaterEqual(cancel_at, START + watchdog.STUCK_AFTER)
        self.assertLess(cancel_at, START + watchdog.STUCK_AFTER + watchdog.POLL)

    def test_a_cancel_that_does_not_take_is_forced(self):
        clock = Clock()
        api = Api(clock, [job("a")])
        self.assertEqual(run(api, clock, ["a"])["outcome"], "cancelled")
        self.assertEqual(api.posts(), ["cancel", "force-cancel"])

    def test_a_failed_cancel_asks_for_a_force_cancel(self):
        clock = Clock()
        api = Api(clock, [job("a")], fail=["cancel"])
        self.assertEqual(run(api, clock, ["a"])["outcome"], "cancelled")
        self.assertEqual(api.posts(), ["cancel", "force-cancel"])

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
        api = Api(clock, [job("a")], fail=["all"])
        self.assertEqual(run(api, clock, ["a"])["outcome"], "deadline")
        self.assertEqual(api.posts(), [])
        polls = [t for method, _, t in api.calls]
        self.assertLessEqual(max(polls), START + watchdog.MAX_WAIT)

    def test_no_jobs_to_watch(self):
        clock = Clock()
        api = Api(clock, [])
        self.assertEqual(run(api, clock, [])["outcome"], "nothing-to-watch")
        self.assertEqual(api.calls, [])


class Main(unittest.TestCase):
    def test_an_unexpected_error_is_no_failure(self):
        def broken(method, route):
            raise TypeError("not an API error")

        result = watchdog.main({"WATCH_JOBS": "a"}, api=broken)
        self.assertEqual(result["outcome"], "error")

    def test_the_summary(self):
        with unittest.mock.patch("builtins.open", unittest.mock.mock_open()) as opened:
            watchdog.summarise({"outcome": "cancelled", "stuck": ["a", "b"]},
                               {"GITHUB_STEP_SUMMARY": "summary.md"})
        written = "".join(call.args[0] for call in opened().write.call_args_list)
        self.assertIn("No Blacksmith runner for a, b after 10 minutes", written)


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
    def test_the_hard_stop_follows_the_slowest_force_cancel(self):
        self.assertEqual(watchdog.SLOWEST_FORCE_CANCEL, 18.5 * 60)
        self.assertEqual(watchdog.HARD_STOP, 19 * 60)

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
