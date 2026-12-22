"""Offline privacy preflight, reviewed builds and opt-in PyPI checks."""

import argparse
import http.client
import json
import re
import runpy
import stat
import subprocess
import tempfile
import tomllib
from contextlib import chdir
from hashlib import sha256
from pathlib import Path

PINS = {"flit_core": "4.2.0", "ruff": "0.17.8"}
GUIDE = (
    "    name: Install guide on Ubuntu 26.04\n"
    "    runs-on: ubuntu-26.04\n    timeout-minutes: "
)
SECRET = re.compile(
    rb"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----|AKIA[A-Z0-9]{16}|"
    rb"gh[pousr]_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{70,}|"
    rb"sk-[a-zA-Z0-9_-]{30,}|(?i:(?:password|api_key|token)['\"]?\s*[:=]\s*['\"][^'\"\n]{12,})"
)
DEMO_DIGEST = "8b0764a9da5fc5b3ccfd7377f7ba94d34114f0173ffec08dbf98ee10ab257a18"
EXAMPLE_REPORTS = Path("examples/reports")
EXAMPLE_DIGESTS = {
    "code-check-brief.txt": "89403fd83e9ba880468cf13f885b6d020402177a49e7896ee13cd32fa35f75ac",
    "code-check.json": "1422c3eea47c38b37308e38f8237a06de41bb89eeb6214b067e8599758e7bdaf",
    "code-check.md": "ca1098479adc5b2c2dd531b8e6415400615d6fe13f6cb053b8c678de3e1ca46b",
    "code-check.txt": "8991d7ffd5937fbce46a3d719c9f3f378fb0266f67c620409588f1ee9857df83",
    "configuration-review.json": "3ceca4b9df8653520294ad5cdbcf2e9d4e22633723c207c4160c409b539ae303",
    "configuration-review.md": "059ea1f8abfd63ddfff98c84d40b403caa02b65e08c292ae9a7f275197370894",
    "findings.json": "b4be075fb9d3f01e720b19450bbb30fcc6cc5e3cec4db8ebbf66c20b1a54e08e",
    "findings.md": "54e284c047ec187b6604f44db69829b66e0cd0c3d53bfecadbf6860ac0b85185",
    "findings.sarif": "e8b6943f30bd006d6641c7f7ca1beca732300c0f526726f3b81bcec7fba3596a",
}
SCAN_TEXT = re.compile(
    rb"\s*(?:[0-9a-f]{32}  code (?:scan|check) of |FIX (?:PLAN|BRIEF: [^\n]*)\n\nWHAT THIS TEXT IS\n)"
)
PRIVATE_FIELDS = (
    {"owner", "reference", "assets", "activities"},
    {"assessment_id", "authorization"},
    {"assessment_id", "authorization_sha256"},
    {"assessment_id", "revoked"},
    {"checked_at", "command_running", "records"},
    {"assessment_id", "evidence_sha256"},
    {"finding", "report_sha256"},
    {"before_evidence", "after_evidence"},
    {"rule", "observed", "choices"},
    {"status", "advice", "tokens"},
    {"schema", "record_id"},
    {"version", "runs", "properties"},
    {"record_id", "items"},
    {"record_id", "events"},
    {"record_id", "files"},
)


def check(condition, reason):
    if not condition:
        raise SystemExit(reason)


def check_file(path, data):
    check(".blackscope" not in path.parts, "Private data path")
    check(not SECRET.search(data), "Possible secret; inspect changes locally")
    if path == Path("examples/synthetic_demo/authorization.json"):
        check(
            sha256(data).hexdigest() == DEMO_DIGEST,
            "Review changed demo authorization",
        )
        return
    if path.parent == EXAMPLE_REPORTS and path.name != "README.md":
        check(
            sha256(data).hexdigest() == EXAMPLE_DIGESTS.get(path.name),
            "Review changed example report",
        )
        return
    check(
        not data.lstrip().startswith(
            (
                "# BlackScope · Private review".encode(),
                "# BlackScope · Private code scan".encode(),
                "# BlackScope · Private code check".encode(),
                "# Hacking Your Startup · ".encode(),
            )
        ),
        "Possible private Markdown export",
    )
    check(not SCAN_TEXT.match(data), "Possible private scan summary or fix brief")
    if data.removeprefix(b"\xef\xbb\xbf").lstrip().startswith(b"{"):
        try:
            record = json.loads(data)
        except (UnicodeError, ValueError):
            return
        if isinstance(record, dict):
            check(
                not any(fields <= record.keys() for fields in PRIVATE_FIELDS)
                and record.keys() != {"sha256"},
                "Possible private JSON record",
            )


def git(*args):
    return subprocess.check_output(
        ["/usr/bin/git", "--no-replace-objects", *args],
        env={
            "PATH": "/usr/bin:/bin",
            "GIT_ALLOW_PROTOCOL": "",
            "GIT_NO_LAZY_FETCH": "1",
        },
        stdin=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=10,
    )


def blobs(commit=None):
    if commit is None:
        entries = git("ls-files", "--stage", "-z")
    else:
        entries = git("ls-tree", "-rz", "--full-tree", commit)
    for entry in entries.split(b"\0"):
        if not entry:
            continue
        metadata, name = entry.split(b"\t", 1)
        mode, second, third = metadata.split()
        check(mode in (b"100644", b"100755"), "Unexpected Git file type")
        check(
            third == b"0" if commit is None else second == b"blob",
            "Unexpected Git entry",
        )
        oid = second if commit is None else third
        path = Path(name.decode())
        check(not path.is_absolute() and ".." not in path.parts, "Unexpected path")
        data = git("cat-file", "blob", oid.decode())
        check_file(path, data)
        yield path, data


def files():
    check(not git("rev-parse", "--show-prefix").strip(), "Run from repository root")
    tracked = {path for path, _ in blobs()}
    check(Path("pyproject.toml") in tracked, "Missing project configuration")
    others = git("ls-files", "-z", "--others", "--exclude-standard")
    for path in tracked | {Path(name.decode()) for name in others.split(b"\0") if name}:
        try:
            for parent in reversed(path.parents):
                check(stat.S_ISDIR(parent.lstat().st_mode), "Unexpected directory type")
            info = path.lstat()
        except FileNotFoundError:
            continue
        check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "Unexpected file type")
        check_file(path, path.read_bytes())
    for directory in (Path(".github"), Path(".github/workflows")):
        check(stat.S_ISDIR(directory.lstat().st_mode), "Unexpected workflow directory")
    workflows = list(Path(".github/workflows").iterdir())
    check(
        workflows == [Path(".github/workflows/checks.yml")], "Review workflow inventory"
    )
    check(stat.S_ISREG(workflows[0].lstat().st_mode), "Unexpected workflow file")
    text = workflows[0].read_text().replace("${{ matrix.python }}", "")
    # The guide runs every test one after the other, so only this job may take longer.
    text = text.replace(GUIDE + "10\n", GUIDE + "5\n", 1)
    lines = [line.strip() for line in text.splitlines()]
    runners = [line for line in lines if line.startswith("runs-on:")]
    check(
        [line for line in lines if line.startswith("permissions:")]
        == ["permissions: {}"]
        and runners
        and set(runners) <= {"runs-on: ubuntu-24.04", "runs-on: ubuntu-26.04"}
        and lines.count("timeout-minutes: 5") == len(runners),
        "Missing workflow restriction",
    )
    for forbidden in (
        "pull_request_target",
        "secrets.",
        "uses:",
        "self-hosted",
        "${{",
        "write",
        "workflow_run",
    ):
        check(forbidden not in text.lower(), "Workflow privilege review required")


def build(commit, destination):
    check(
        commit == git("rev-parse", "--verify", "HEAD").decode().strip(),
        "Expected full reviewed HEAD ID",
    )
    destination = Path(destination).absolute()
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as stage:
        root = Path(tmp)
        for path, data in blobs(commit):
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_bytes(data)
        with chdir(root):
            backend = runpy.run_path("build_support/backend.py")
            wheel = backend["build_wheel"](stage)
            sdist = backend["build_sdist"](stage)
        destination.mkdir(mode=0o700)
        for name in (wheel, sdist):
            with (destination / name).open("xb") as output:
                output.write((Path(stage) / name).read_bytes())
        with (destination / "SHA256SUMS").open("x") as output:
            for name in (wheel, sdist):
                digest = sha256((destination / name).read_bytes()).hexdigest()
                output.write(f"{digest}  {name}\n")


def packages():
    config = tomllib.loads(Path("pyproject.toml").read_text())
    check(config["project"]["dependencies"] == [], "Audit new runtime dependencies")
    check(
        config["build-system"]
        == {
            "requires": ["flit_core==" + PINS["flit_core"]],
            "build-backend": "backend",
            "backend-path": ["build_support"],
        },
        "Review backend",
    )
    build = Path("requirements-build.txt").read_text().splitlines()
    include, *lint = Path("requirements-ci.txt").read_text().splitlines()
    requirements = build + lint
    check(
        include == "-r requirements-build.txt" and len(requirements) == len(PINS),
        "Review CI dependencies",
    )
    for (package, version), requirement in zip(PINS.items(), requirements, strict=True):
        prefix = f"{package}=={version} --hash=sha256:"
        check(requirement.startswith(prefix), "Unexpected CI pin")
        connection = http.client.HTTPSConnection("pypi.org", timeout=15)
        try:
            connection.request("GET", f"/pypi/{package}/{version}/json")
            response = connection.getresponse()
            check(response.status == 200, "PyPI metadata unavailable")
            data = json.loads(response.read(2_000_000))
        finally:
            connection.close()
        check(not data["vulnerabilities"], f"Review PyPI advisories for {package}")
        check(
            any(
                not entry["yanked"]
                and entry["digests"]["sha256"] == requirement.removeprefix(prefix)
                for entry in data["urls"]
            ),
            "Unexpected wheel digest",
        )
        print(f"{package} {version}: wheel listed; no PyPI advisories returned")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--pypi", action="store_true", help="also check public tool pins online"
    )
    group.add_argument("--build", nargs=2, metavar=("REVIEWED_HEAD", "NEW_DIRECTORY"))
    args = parser.parse_args()
    try:
        if args.build:
            build(*args.build)
        else:
            files()
            if args.pypi:
                packages()
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        raise SystemExit(
            f"Audit failed ({type(error).__name__}); inspect privately"
        ) from None
