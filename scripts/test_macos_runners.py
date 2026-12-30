"""Where the macOS jobs run (ci.yml's "Where the macOS jobs run"): every macOS
job of ci.yml, services.yml and colibrid.yml resolves to Blacksmith's label
exactly on attempt 1 of a trusted event or of a pull request from this
repository's own branch, with MACOS_RUNNER not `github`, and to
`macos-latest` otherwise; no Linux or Windows job, and no other workflow,
can name Blacksmith; the check names stay; and each workflow's
`blacksmith-watchdog` runs exactly where Blacksmith can be in use, watches
exactly those jobs, and can't fail or time out."""

import importlib.util
import itertools
import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
SPEC = importlib.util.spec_from_file_location(
    "watchdog", pathlib.Path(__file__).with_name("blacksmith-watchdog.py")
)
watchdog = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(watchdog)

REPOSITORY = "solardev-xyz/freedom-core"
BLACKSMITH = "blacksmith-6vcpu-macos-26"
GITHUB = "macos-latest"
TRUSTED = ["merge_group", "push", "schedule", "workflow_dispatch"]

# Each workflow's macOS checks, by name: main's ruleset requires
# `test (macos-latest)`, and the CI watcher matches on the others.
MACOS_JOBS = {
    "ci.yml": [
        "clippy (macOS confinement)",
        "keystore (macOS temporary keychain)",
        "test (macos-latest)",
        "profile gate (macos-latest)",
        "engine (iOS)",
    ],
    "services.yml": [
        "freedom-ipfsd test (macos-latest)",
        "freedom-radicled test (macos-latest)",
    ],
    "colibrid.yml": ["freedom-colibrid replay (macos-latest)"],
}
# Main's ruleset's required checks (repos/.../rules/branches/main).
REQUIRED = [
    "fmt + clippy",
    "cargo-deny",
    "test (ubuntu-latest)",
    "test (macos-latest)",
    "test (windows-latest)",
    "compile check (iOS, Android)",
]


class Workflow:
    """The few parts of a workflow file these checks read, by indentation."""

    def __init__(self, name):
        self.name = name
        self.text = (WORKFLOWS / name).read_text()
        self.code = "\n".join(line for line in self.text.split("\n")
                              if not line.lstrip().startswith("#"))
        on = re.search(r"^on:\n((?: {2}.*\n|\n)+)", self.code, re.M).group(1)
        self.triggers = re.findall(r"^ {2}([a-z_]+):", on, re.M)
        body = self.code.split("\njobs:\n", 1)[1]
        self.jobs = {}
        current = None
        for line in body.split("\n"):
            header = re.match(r"^ {2}([A-Za-z0-9_-]+):\s*$", line)
            if header:
                current = header.group(1)
                self.jobs[current] = []
            elif current:
                self.jobs[current].append(line)
        self.jobs = {job: "\n".join(lines) for job, lines in self.jobs.items()}

    def field(self, job, key):
        found = re.search(rf"^ {{4}}{key}: (.*)$", self.jobs[job], re.M)
        return found.group(1).strip() if found else None

    def oses(self, job):
        """The job's `matrix.os` values: a list, or `include` entries."""
        block = self.jobs[job]
        listed = re.search(r"^ {8}os: \[(.*)\]$", block, re.M)
        if listed:
            return [os.strip() for os in listed.group(1).split(",")]
        return re.findall(r"^ {10}- \{ os: ([^,}]+)", block, re.M)

    def legs(self, job):
        """(check name, matrix.os) for each of the job's runs."""
        name = self.field(job, "name") or job
        oses = self.oses(job)
        if not oses:
            return [(name, None)]
        return [(name.replace("${{ matrix.os }}", os), os) for os in oses]


IDENTIFIERS = {
    "github.event.pull_request.head.repo.full_name": "head_repo",
    "github.event_name": "event",
    "github.run_attempt": "attempt",
    "github.repository": "repository",
    "vars.MACOS_RUNNER": "macos_runner",
    "matrix.os": "os",
}


def resolve(value, event, attempt, macos_runner, head_repo, os=None):
    """The subset of the Actions expression language these lines use, and
    nothing else: anything more raises rather than evaluating to something
    plausible. `&&` and `||` give an operand's value, as Python's `and` and
    `or` do. Actions compares `github.run_attempt`, a string, with `1` as a
    number; `attempt` is that number here."""
    expression = re.fullmatch(r"\$\{\{ (.*) \}\}", value)
    if not expression:
        return value
    source = expression.group(1)
    code = re.sub(r"fromJSON\('([^']*)'\)", lambda m: repr(json.loads(m.group(1))), source)
    for name in sorted(IDENTIFIERS, key=len, reverse=True):
        code = code.replace(name, IDENTIFIERS[name])
    code = code.replace("&&", " and ").replace("||", " or ")
    leftover = re.sub(r"'[^']*'", "", code)
    leftover = re.sub(rf"\b(contains|and|or|{'|'.join(IDENTIFIERS.values())}|\d+)\b", "", leftover)
    leftover = re.sub(r"==|!=|[\[\](),\s]", "", leftover)
    if leftover:
        raise ValueError(f"unsupported expression: {source}")
    names = {"event": event, "attempt": attempt, "macos_runner": macos_runner,
             "head_repo": head_repo, "repository": REPOSITORY, "os": os,
             "contains": lambda items, item: item in items}
    return eval(code, {"__builtins__": {}}, names)  # noqa: S307 - checked above


def cases(workflow):
    events = sorted(set(workflow.triggers) | set(TRUSTED)
                    | {"pull_request", "pull_request_target", "workflow_run"})
    for event, attempt, macos_runner in itertools.product(events, [1, 2, 3],
                                                          ["", "blacksmith", "github"]):
        heads = [REPOSITORY, "someone/freedom-core", None] if event.startswith("pull_request") else [None]
        for head_repo in heads:
            yield {"event": event, "attempt": attempt, "macos_runner": macos_runner,
                   "head_repo": head_repo}


def on_blacksmith(case):
    trusted = case["event"] in TRUSTED or (
        case["event"] == "pull_request" and case["head_repo"] == REPOSITORY)
    return trusted and case["attempt"] == 1 and case["macos_runner"] != "github"


def is_macos(label):
    return label is not None and label.startswith("macos-")


class Routing(unittest.TestCase):
    def setUp(self):
        self.workflows = [Workflow(name) for name in MACOS_JOBS]

    def runners(self, workflow, job, case):
        """(check name, label) for each of the job's runs in this case."""
        runs_on = workflow.field(job, "runs-on")
        self.assertIsNotNone(runs_on, f"{workflow.name} {job}")
        return [(name, resolve(runs_on, os=os, **case)) for name, os in workflow.legs(job)]

    def test_every_trigger_is_routed_on_purpose(self):
        # A new trigger has to be added to TRUSTED or treated like
        # pull_request: one that is neither would start on GitHub silently.
        for workflow in self.workflows:
            self.assertEqual(sorted(set(workflow.triggers) - set(TRUSTED)), ["pull_request"],
                             workflow.name)
            for job in workflow.jobs:
                runs_on = workflow.field(job, "runs-on") or ""
                for allow in re.findall(r"fromJSON\('(\[[^']*\])'\)", runs_on):
                    self.assertEqual(json.loads(allow), TRUSTED, f"{workflow.name} {job}")

    def test_the_macos_jobs_run_on_blacksmith_exactly_where_they_may(self):
        for workflow in self.workflows:
            seen = []
            for job in workflow.jobs:
                if job == "blacksmith-watchdog":
                    continue
                for case in cases(workflow):
                    for (name, label), (_, os) in zip(self.runners(workflow, job, case),
                                                      workflow.legs(job)):
                        github = os or workflow.field(job, "runs-on")
                        if label in (BLACKSMITH, GITHUB) or is_macos(os) or is_macos(label):
                            expected = BLACKSMITH if on_blacksmith(case) else GITHUB
                            seen.append(name)
                        else:
                            expected = github
                        self.assertEqual(label, expected, f"{workflow.name} {name} {case}")
            self.assertEqual(sorted(set(seen)), sorted(MACOS_JOBS[workflow.name]), workflow.name)

    def test_no_other_job_and_no_other_workflow_names_blacksmith(self):
        for workflow in self.workflows:
            for job, block in workflow.jobs.items():
                if "blacksmith-6vcpu" in block:
                    names = [name for name, _ in workflow.legs(job)]
                    self.assertTrue(set(names) & set(MACOS_JOBS[workflow.name]),
                                    f"{workflow.name} {job}")
        # The release workflows build, attest and publish on GitHub's runners.
        for path in sorted(WORKFLOWS.glob("*.yml")):
            if path.name not in MACOS_JOBS:
                self.assertNotIn("blacksmith", Workflow(path.name).code.lower(), path.name)

    def test_the_check_names_stay(self):
        ci = Workflow("ci.yml")
        names = {name for job in ci.jobs for name, _ in ci.legs(job)}
        for required in REQUIRED:
            self.assertIn(required, names)


class Watchdog(unittest.TestCase):
    def test_each_workflow_has_one(self):
        for name, macos_jobs in MACOS_JOBS.items():
            workflow = Workflow(name)
            self.assertIn("blacksmith-watchdog", workflow.jobs, name)
            block = workflow.jobs["blacksmith-watchdog"]

            # Where Blacksmith can be in use, and nowhere else.
            condition = workflow.field("blacksmith-watchdog", "if")
            for case in cases(workflow):
                self.assertEqual(bool(resolve(condition, **case)), on_blacksmith(case),
                                 f"{name} {case}")
            self.assertEqual(workflow.field("blacksmith-watchdog", "runs-on"), "ubuntu-latest")
            self.assertIsNone(workflow.field("blacksmith-watchdog", "needs"), name)
            self.assertRegex(block, r"(?m)^ {6}actions: write$")

            # Exactly the jobs that can be on Blacksmith.
            watched = re.search(r"(?m)^ {10}WATCH_JOBS: \|\n((?: {12}.*\n)+)", block + "\n")
            self.assertIsNotNone(watched, name)
            self.assertEqual(watchdog.parse_watch_list(watched.group(1)), macos_jobs, name)

            # Neither a failed step nor a timeout: every step carries on on
            # error, the script's step outlasts its hard stop, and the steps
            # fit in the job.
            steps = re.split(r"(?m)^ {6}- ", block)[1:]
            self.assertEqual(len(steps), 2, name)
            minutes = []
            for step in steps:
                self.assertRegex(step, r"(?m)^ {8}continue-on-error: true$", name)
                minutes.append(int(re.search(r"(?m)^ {8}timeout-minutes: (\d+)$", step).group(1)))
            self.assertRegex(steps[0], r"sparse-checkout: scripts/blacksmith-watchdog\.py")
            self.assertIn("run: python3 scripts/blacksmith-watchdog.py", steps[1])
            self.assertGreater(minutes[1] * 60, watchdog.HARD_STOP, name)
            self.assertLess(sum(minutes), int(workflow.field("blacksmith-watchdog", "timeout-minutes")),
                            name)


if __name__ == "__main__":
    unittest.main()
