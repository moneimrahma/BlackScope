"""Write or check the CycloneDX inventory of runtime, build and check dependencies."""

import argparse
import json
import runpy
import sys
import tomllib
from pathlib import Path

OUTPUT = Path("dependencies.cdx.json")
FLIT = {
    "flit_core": ("BSD-3-Clause", "https://github.com/pypa/flit", "Builds the package"),
}
LINT = {
    "ruff": ("MIT", "https://github.com/astral-sh/ruff", "Formats and lints"),
}
SCANNERS = {
    "gitleaks": ("8.30.1", "gitleaks/gitleaks", "Scans committed files for secrets"),
    "zizmor": ("1.33.1", "zizmorcore/zizmor", "Scans the CI workflow"),
}


def component(name, version, license_id, purl, source, purpose, download, digest):
    return {
        "type": "application",
        "bom-ref": purl,
        "name": name,
        "version": version,
        "description": purpose + ". Not shipped with or used by BlackScope at runtime.",
        "scope": "excluded",
        "licenses": [{"license": {"id": license_id}}],
        "purl": purl,
        "externalReferences": [
            {"type": "vcs", "url": source},
            {
                "type": "distribution",
                "url": download,
                "comment": "SHA-256 of the one pinned Linux x86-64 or pure Python file",
                "hashes": [{"alg": "SHA-256", "content": digest}],
            },
        ],
    }


def python_tools(path, facts):
    for line in Path(path).read_text().splitlines():
        if line.startswith("-r "):
            continue
        requirement, digest = line.split(" --hash=sha256:")
        name, version = requirement.split("==")
        license_id, source, purpose = facts[name]
        yield component(
            name,
            version,
            license_id,
            f"pkg:pypi/{name.replace('_', '-')}@{version}",
            source,
            purpose,
            f"https://pypi.org/project/{name}/{version}/#files",
            digest,
        )


def scanners():
    pins = runpy.run_path("scripts/offline_checks.py")["PINS"]
    for name, (filename, digest, _) in pins.items():
        version, repository, purpose = SCANNERS[name]
        source = f"https://github.com/{repository}"
        yield component(
            name,
            version,
            "MIT",
            f"pkg:github/{repository}@v{version}",
            source,
            purpose,
            f"{source}/releases/download/v{version}/{filename}",
            digest,
        )


def inventory():
    project = tomllib.loads(Path("pyproject.toml").read_text())["project"]
    if project["dependencies"]:
        raise SystemExit("Add the new runtime dependencies to this inventory")
    (flit,) = python_tools("requirements-build.txt", FLIT)
    flit["type"] = "library"
    flit["components"] = [
        {
            "type": "library",
            "bom-ref": "pkg:pypi/tomli@1.2.3",
            "name": "tomli",
            "version": "1.2.3",
            "description": "Copy bundled inside flit_core",
            "scope": "excluded",
            "licenses": [{"license": {"id": "MIT"}}],
            "purl": "pkg:pypi/tomli@1.2.3",
        }
    ]
    tools = [flit, *python_tools("requirements-ci.txt", LINT), *scanners()]
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": "blackscope",
                "name": project["name"],
                "version": project["version"],
                "description": project["description"],
                "licenses": [{"license": {"id": project["license"]}}],
            }
        },
        "components": tools,
        "dependencies": [
            {"ref": "blackscope", "dependsOn": []},
            {"ref": flit["bom-ref"], "dependsOn": ["pkg:pypi/tomli@1.2.3"]},
        ],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="fail if the committed file is stale"
    )
    args = parser.parse_args()
    expected = json.dumps(inventory(), indent=2) + "\n"
    if not args.check:
        OUTPUT.write_text(expected)
    elif OUTPUT.read_text() != expected:
        sys.exit("Inventory is stale: run python -I scripts/inventory.py")
