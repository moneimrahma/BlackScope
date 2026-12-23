"""Prove that private records survive an upgrade, and what an older build does with newer ones.

Builds wheels from earlier commits and from HEAD, writes synthetic records with
one build and handles them with another. No network, no real organizations.
Run from the checkout root with the pinned flit_core installed.
"""

import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import time
import venv
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path

LOCAL = ("demo", "operator")
SEALED = (*LOCAL, "lab", "https")
BASELINES = {
    "0ddf85238d3571c7bb97f39bbadabf22ab9deca6": LOCAL,
    "5dd6e10408e3007e7558044d78091535ce276659": SEALED,
    "284694d667dde62eee7d67bce7503a94a9e1a160": SEALED,
}
OLDEST = next(iter(BASELINES))
# Version 0.4 could run Opengrep. Its results are in records that must stay usable.
WITH_SCANNER = "6499f1bbe7ce4723c1401c9a2f17118b0f058c39"
SCANNER = """
import json, sys
if sys.argv[1:] == ["--version"]:
    sys.exit(print("2.2.0"))
code = sys.argv[-1]
place = {
    "artifactLocation": {"uri": code + "/app.py"},
    "region": {"startLine": 2, "startColumn": 1},
}
rule = {
    "id": "fictional-rule",
    "shortDescription": {"text": "A fictional weakness"},
    "fullDescription": {"text": "Fictional advice"},
}
result = {
    "ruleId": "fictional-rule",
    "level": "error",
    "message": {"text": "fictional"},
    "locations": [{"physicalLocation": place}],
}
driver = {"name": "Opengrep", "rules": [rule]}
report = {"runs": [{"tool": {"driver": driver}, "results": [result]}]}
other = {"version": "2.2.0", "paths": {"scanned": [code + "/app.py"]}, "errors": []}
for word in sys.argv:
    for option, data in (("--output=", report), ("--json-output=", other)):
        if word.startswith(option):
            open(word.removeprefix(option), "w").write(json.dumps(data))
"""
ATTEST = (
    "--founder-notified",
    "--acknowledged",
    "--remediation-confirmed",
    "--publication-approved",
)
COLLECT = """
import sys
from blackscope import cli, policy, workflow

def fictional(record, current):
    if sys.argv.pop() == "fail":
        raise policy.Denied("Fictional collection failure")
    names = "https tls_modern certificate_valid csp frame_protection referrer_policy"
    controls = dict.fromkeys(names.split(), True) | {"hsts": False}
    return controls, {
        "protocol": "TLSv1.3", "certificate_expires": "2099-01-01T00:00:00Z"
    }

workflow.collect = fictional
sys.exit(cli.main(sys.argv[1:-1]))
"""


SCHEMA = "blackscope-report/2"
ADDED = ("schema", "executive_summary", "recheck")
ADDED_TO_FINDINGS = ("confidence_basis", "may_not_apply", "verify_change")
APART = f"apart from the order of findings and fields added by {SCHEMA}"


def check(ok, reason):
    if not ok:
        raise SystemExit(f"Upgrade check failed: {reason}")


def run(*command, **options):
    return subprocess.run(
        [str(part) for part in command],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=120,
        **options,
    )


def pip(*args):
    result = run(sys.executable, "-m", "pip", *args)
    check(result.returncode == 0, "pip: " + result.stderr[-2000:])
    return result.stdout


def make_wheel(commit, folder):
    source = folder / "source"
    source.mkdir(parents=True)
    exported = subprocess.run(
        ["/usr/bin/git", "archive", "--format=tar", commit],
        capture_output=True,
        check=False,
    )
    check(exported.returncode == 0, f"commit {commit} is missing; fetch full history")
    with tarfile.open(fileobj=io.BytesIO(exported.stdout)) as archive:
        archive.extractall(source, filter="data")
    pip(
        "wheel",
        "--no-index",
        "--no-deps",
        "--no-build-isolation",
        "--wheel-dir",
        folder,
        source,
    )
    return next(folder.glob("*.whl"))


class Store:
    """One private home, one environment, and whichever build is installed in it."""

    def __init__(self, folder):
        self.home = folder / "home"
        self.home.mkdir(parents=True, mode=0o700)
        self.records = self.home / ".blackscope"
        self.env = folder / "env"
        venv.create(self.env, with_pip=False)
        self.python = self.env / "bin/python"

    def install(self, wheel):
        # Without --force-reinstall, pip keeps a build with the same version number.
        pip(
            "--python",
            self.python,
            "install",
            "--no-index",
            "--no-deps",
            "--force-reinstall",
            wheel,
        )
        installed = pip("--python", self.python, "list", "--format=freeze").split()
        version = wheel.name.split("-")[1]
        check(installed == [f"blackscope=={version}"], f"installed {installed}")

    def call(self, *args, program=("-m", "blackscope.cli")):
        result = run(
            self.python, "-I", *program, *args, cwd=self.home, env={"HOME": self.home}
        )
        check(
            result.returncode in (0, 2) and "Traceback" not in result.stderr,
            f"{args[0]} crashed: {result.stderr[-2000:]}",
        )
        return result

    def ok(self, *args, **options):
        result = self.call(*args, **options)
        check(result.returncode == 0, f"{args[0]} refused: {result.stderr}")
        return result.stdout

    def refused(self, reason, *args):
        before = self.contents()
        result = self.call(*args)
        check(result.returncode == 2, f"{args[0]} was not refused")
        check(result.stdout == "", f"{args[0]} printed output while refusing")
        check(reason in result.stderr, f"{args[0]} gave: {result.stderr}")
        check(self.contents() == before, f"{args[0]} changed files while refusing")

    def ids(self):
        return set(os.listdir(self.records)) if self.records.exists() else set()

    def contents(self):
        return {
            str(path.relative_to(self.records)): (
                path.stat().st_mode,
                path.read_bytes(),
            )
            for path in self.records.rglob("*")
            if path.is_file()
        }

    def start(self, *args):
        known = self.ids()
        self.ok("init", *args)
        (key,) = self.ids() - known
        return key

    def report(self, key):
        self.ok("report", key)
        return sha256((self.records / key / "report.json").read_bytes()).hexdigest()

    def approval(self, key, *extra):
        return (
            "approve",
            key,
            "--rule",
            "hsts",
            "--report-sha256",
            sha256((self.records / key / "report.json").read_bytes()).hexdigest(),
            *extra,
            *ATTEST,
        )

    def private(self, name, data):
        path = self.home / name
        path.write_text(json.dumps(data))
        path.chmod(0o600)
        return path


def create(store, kinds):
    """Write one record per kind and stage; return stages by assessment ID."""
    stages = {}
    for stage in ("open", "assessed", "reported", "approved"):
        key = store.start("--demo")
        if stage != "open":
            store.ok("assess", key)
        if stage in ("reported", "approved"):
            store.report(key)
        if stage == "approved":
            store.ok(*store.approval(key))
        stages[key] = stage

    grant = {
        "organization": "Workshop Example",
        "owner": "Synthetic Owner",
        "reference": "example-only",
        "assets": ["workshop.example"],
        "activities": ["snapshot-review"],
        "exclusions": [],
        "starts": "2025-01-01T00:00:00Z",
        "expires": "2099-01-01T00:00:00Z",
        "disclosure": "separate-approval",
        "status": "approved",
    }
    scope = store.private("scope.json", grant)
    pair = []
    for number, hsts in enumerate((False, True)):
        snapshot = store.private(
            f"snapshot-{number}.json",
            {"asset": "workshop.example", "controls": {"https": True, "hsts": hsts}},
        )
        key = store.start("--authorization", scope)
        store.ok("assess", key, "--snapshot", snapshot)
        pair.append((key, store.report(key)))
        time.sleep(1.1)
    (before, _), (after, fingerprint) = pair
    if kinds == SEALED:
        store.ok(
            *store.approval(before, "--after", after, "--after-sha256", fingerprint)
        )
        stages.update({before: "approved", after: "reported"})
    else:
        store.ok(*store.approval(before))
        stages.update({before: "approved", after: "reported"})

    if "lab" in kinds:
        known = store.ids()
        store.ok("rehearse", "--approve-synthetic-outline")
        for key in store.ids() - known:
            approved = (store.records / key / "approval.json").exists()
            stages[key] = "approved" if approved else "reported"
    if "https" in kinds:
        for outcome in ("untried", "fail", "success"):
            live = store.private(
                f"{outcome}.json",
                grant
                | {
                    "reference": f"fictional-{outcome}",
                    "activities": ["public-https-metadata"],
                    "resource": "https://workshop.example/",
                },
            )
            key = store.start("--live-authorization", live)
            stages[key] = "open"
            if outcome == "untried":
                continue
            result = store.call(
                "collect", key, "--confirm-https", outcome, program=("-c", COLLECT)
            )
            check(
                (result.returncode == 0) == (outcome == "success"),
                f"fictional collection: {result.stderr}",
            )
            if outcome == "success":
                store.report(key)
                store.ok(*store.approval(key))
                stages[key] = "approved"
    if kinds == SEALED:
        key = store.start("--demo")
        store.ok("assess", key)
        store.ok("revoke", key)
        stages[key] = "revoked"
    return stages


def unversioned(result):
    """Remove exactly what blackscope-report/2 added, and the order it lists
    findings in. All else must be equal."""
    ordered = sorted(result["findings"], key=lambda item: item["id"])
    if "schema" not in result:
        return result | {"findings": ordered}
    check(result["schema"] == SCHEMA, "unknown report schema")
    check({*ADDED} <= result.keys(), "incomplete report schema")
    findings = []
    for item in ordered:
        check({*ADDED_TO_FINDINGS} <= item.keys(), "incomplete finding schema")
        findings.append({k: v for k, v in item.items() if k not in ADDED_TO_FINDINGS})
    kept = {k: v for k, v in result.items() if k not in ADDED}
    return kept | {"findings": findings}


def reviews(store, stages, *, rules_only=False):
    results = {
        key: unversioned(json.loads(store.ok("review", key)))
        for key, stage in stages.items()
        if stage not in ("open", "revoked")
    }
    if rules_only:
        return {
            key: {f["id"] for f in result["findings"]}
            for key, result in results.items()
        }
    return results


def retire(store, key, *flags):
    inventory = json.loads(store.ok("retention", key, *flags))
    check(
        set(inventory["files"]) == set(os.listdir(store.records / key)),
        "incomplete inventory",
    )
    store.ok(
        "delete",
        key,
        "--confirm-delete",
        key,
        "--inventory-sha256",
        inventory["inventory_sha256"],
        *flags,
    )
    check(os.listdir(store.records / key) == [".retired"], "records remain")
    store.refused("retired", "review", key)


def upgrade(folder, commit, old, new):
    """Version 0.1.0 predates sealed records and today's report wording."""
    unsealed = commit == OLDEST
    store = Store(folder)
    store.install(old)
    stages = create(store, BASELINES[commit])
    seen = reviews(store, stages, rules_only=unsealed)
    before = store.contents()
    store.install(new)
    check(store.contents() == before, "installation changed private records")
    check(
        reviews(store, stages, rules_only=unsealed) == seen,
        "a review reads differently after upgrade",
    )
    check(store.contents() == before, "reading changed private records")
    for key, stage in stages.items():
        if stage == "revoked":
            store.refused("revoked", "review", key)
            continue
        store.ok("validate", key)
        if stage == "assessed":
            store.report(key)
        evidence = store.records / key / "evidence.json"
        if (
            stage in ("assessed", "reported")
            and not (json.loads(evidence.read_bytes())["controls"]["hsts"])
        ):
            if unsealed and stage == "reported":
                store.refused("Review the current report", *store.approval(key))
            else:
                store.ok(*store.approval(key))
        store.ok("revoke", key)
        store.refused("revoked", "review", key)
    for key in stages:
        if unsealed:
            store.refused("Sealed assessments only", "retention", key)
            retire(store, key, "--unverified")
        else:
            retire(store, key)
    print(
        f"{commit[:7]} to HEAD: {len(stages)} records unchanged and revocable; "
        + (
            f"{len(seen)} reviews keep the same observations; all removable with --unverified"
            if unsealed
            else f"{len(seen)} reviews unchanged {APART}; all removable"
        )
    )


def downgrade(folder, commit, old, new):
    store = Store(folder)
    store.install(new)
    stages = create(store, SEALED)
    seen = reviews(store, stages)
    retired = store.start("--demo")
    retire(store, retired)
    before = store.contents()
    store.install(old)
    read = 0
    for key, expected in seen.items():
        result = store.call("review", key)
        if result.returncode == 0:
            check(
                unversioned(json.loads(result.stdout)) == expected,
                "older build misread a record",
            )
            read += 1
    for key in (retired, *(k for k, stage in stages.items() if stage == "revoked")):
        store.refused("Denied", "review", key)
    check(store.contents() == before, "older build changed private records")
    store.install(new)
    check(reviews(store, stages) == seen, "records unreadable after returning to HEAD")
    print(
        f"HEAD to {commit[:7]}: {read} of {len(seen)} reviews the same {APART}, "
        f"{len(seen) - read} refused, withdrawn and retired records refused, "
        "nothing changed"
    )


def project(store):
    """A fictional project, and a stand-in for Opengrep with a folder for rules."""
    code, rules = store.home / "app", store.home / "rules"
    code.mkdir()
    rules.mkdir()
    (code / "app.py").write_text("import hashlib\nhashlib.md5(b'fictional')\n")
    (rules / "one.yml").write_text("rules: []\n")
    program = store.home / "opengrep"
    program.write_text(f"#!{sys.executable} -I\n{SCANNER}")
    program.chmod(0o700)
    return code, ("--general-rules", rules, "--scanner", program)


def scans(folder, commit, old, new):
    """Records of code scans, also with results of Opengrep, across both versions."""
    store = Store(folder)
    store.install(old)
    code, general = project(store)
    words = "check", code, "--confirm-permission", "--json"
    plain, both = (json.loads(store.ok(*words, *more)) for more in ((), general))
    tracked = both["general"]["record_id"]
    listed = store.ok("findings", "list", tracked, "--json")
    check("Opengrep" in listed, "the older build kept no result of the scanner")
    before = store.contents()
    store.install(new)
    for report in (plain, both):
        key = report["record_id"]
        shown = store.ok("show", key)
        check(report["general"]["text"][0] in shown, "a text of the older scan is gone")
        check(json.loads(store.ok("show", key, "--json")) == report, "a scan changed")
        check(key in store.ok("status", key), "a scan is not listed")
    check(store.ok("findings", "list", tracked, "--json") == listed, "findings changed")
    check(store.contents() == before, "reading changed private records")
    store.ok("findings", "export", tracked)
    exported = (store.records / tracked / "findings.sarif").read_text()
    check("A fictional weakness" in exported, "a result of the scanner is not exported")
    newer = json.loads(store.ok(*words, "--track", tracked))["record_id"]
    before = store.contents()
    store.install(old)
    store.refused("Denied", "crypto", "show", newer)
    store.refused("Denied", "retention", newer)
    check("other kind of record" in store.ok("status", newer), "misread a newer check")
    check(store.contents() == before, "older build changed a newer record")
    store.install(new)
    for key in (plain["record_id"], both["record_id"], tracked, newer):
        retire(store, key)
    print(
        f"{commit[:7]} to HEAD: code scans and results of Opengrep read the same, can be "
        f"exported and removed. HEAD to {commit[:7]}: a newer check is refused, "
        "nothing changed"
    )


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        head = make_wheel("HEAD", root / "head")
        older = {c: make_wheel(c, root / c) for c in (*BASELINES, WITH_SCANNER)}
        steps = [
            (step, commit) for commit in BASELINES for step in (upgrade, downgrade)
        ]
        steps.append((scans, WITH_SCANNER))
        # Each step has a folder and an environment of its own.
        with ThreadPoolExecutor(os.cpu_count() or 2) as pool:
            running = [
                pool.submit(step, root / f"{number}", commit, older[commit], head)
                for number, (step, commit) in enumerate(steps)
            ]
            for step in running:
                step.result()


if __name__ == "__main__":
    main()
