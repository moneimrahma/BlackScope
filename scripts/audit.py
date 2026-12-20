"""CI only: check tracked files, workflow invariants and direct PyPI advisories."""

import http.client
import json
import re
import sys
import tomllib
from hashlib import sha256
from pathlib import Path

PINS = {"flit_core": "4.2.0", "ruff": "0.17.8"}
SECRET = re.compile(
    rb"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----|AKIA[A-Z0-9]{16}|"
    rb"gh[pousr]_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{70,}|"
    rb"sk-[a-zA-Z0-9_-]{30,}|(?i:(?:password|api_key|token)['\"]?\s*[:=]\s*['\"][^'\"\n]{12,})"
)
DEMO_DIGEST = "8b0764a9da5fc5b3ccfd7377f7ba94d34114f0173ffec08dbf98ee10ab257a18"
PRIVATE_FIELDS = (
    {"owner", "reference", "assets", "activities"},
    {"assessment_id", "authorization"},
    {"assessment_id", "authorization_sha256"},
    {"assessment_id", "revoked"},
    {"assessment_id", "evidence_sha256"},
    {"finding", "report_sha256"},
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
    check(
        not data.lstrip().startswith(
            (
                "# BlackScope · Private review".encode(),
                "# Hacking Your Startup · ".encode(),
            )
        ),
        "Possible private Markdown export",
    )
    if data.lstrip().startswith(b"{"):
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


def files():
    tracked = sys.stdin.buffer.read().rstrip(b"\0").split(b"\0")
    check(b"pyproject.toml" in tracked, "Pipe git ls-files -z to this script")
    for name in tracked:
        path = Path(name.decode())
        check(not path.is_symlink() and path.is_file(), "Unexpected file type")
        check_file(path, path.read_bytes())
    workflows = list(Path(".github/workflows").iterdir())
    check(
        workflows == [Path(".github/workflows/checks.yml")], "Review workflow inventory"
    )
    text = workflows[0].read_text()
    for required in ("permissions: {}", "runs-on: ubuntu-24.04", "timeout-minutes: 5"):
        check(required in text, "Missing workflow restriction")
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


def packages():
    config = tomllib.loads(Path("pyproject.toml").read_text())
    check(config["project"]["dependencies"] == [], "Audit new runtime dependencies")
    check(
        config["build-system"]["requires"] == ["flit_core==" + PINS["flit_core"]],
        "Review backend",
    )
    requirements = Path("requirements-ci.txt").read_text().splitlines()
    check(len(requirements) == len(PINS), "Review CI dependencies")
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
    files()
    packages()
