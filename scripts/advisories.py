"""Match the inventory against a dated copy of the OSV database for PyPI.

Only pinned build and check tools can match: BlackScope has no runtime packages.
"""

import argparse
import hashlib
import http.client
import json
import tempfile
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

HOST = "osv-vulnerabilities.storage.googleapis.com"
LIMIT = 500_000_000
CONTROL = ("jinja2", "2.10", "GHSA-462w-v97r-4m45")


def download(path):
    connection = http.client.HTTPSConnection(HOST, timeout=60)
    try:
        connection.request("GET", "/PyPI/all.zip")
        response = connection.getresponse()
        if response.status != 200:
            raise SystemExit("Advisory database unavailable")
        with path.open("wb") as output:
            while block := response.read(1 << 20):
                output.write(block)
                if output.tell() > LIMIT:
                    raise SystemExit("Advisory database larger than expected")
    finally:
        connection.close()


def packages(inventory):
    """PyPI names by version; zizmor publishes the same releases there."""
    pending, found, skipped = list(inventory["components"]), {}, []
    while pending:
        item = pending.pop(0)
        pending.extend(item.get("components", []))
        if item["purl"].startswith("pkg:pypi/") or item["name"] == "zizmor":
            found[item["name"].replace("_", "-")] = item["version"]
        else:
            skipped.append(f"{item['name']} {item['version']}")
    return found, skipped


def affects(entry, version):
    if version in entry.get("versions", []):
        return True
    events = [
        event for block in entry.get("ranges", []) for event in block.get("events", [])
    ]
    closed = any("fixed" in event or "last_affected" in event for event in events)
    return not entry.get("versions") or not closed


def match(archive, wanted):
    hits, newest = {name: set() for name in wanted}, ""
    names = archive.namelist()
    for name in names:
        advisory = json.loads(archive.read(name))
        newest = max(newest, advisory["modified"])
        if "withdrawn" in advisory:
            continue
        for entry in advisory.get("affected", []):
            package = entry.get("package", {}).get("name", "")
            package = package.lower().replace("_", "-").replace(".", "-")
            if package in wanted and affects(entry, wanted[package]):
                hits[package].add(advisory["id"])
    return hits, newest, len(names)


def main(database):
    inventory = json.loads(Path("dependencies.cdx.json").read_text())
    wanted, skipped = packages(inventory)
    control, version, expected = CONTROL
    with database.open("rb") as stream:
        fingerprint = hashlib.file_digest(stream, "sha256").hexdigest()
    with zipfile.ZipFile(database) as archive:
        hits, newest, count = match(archive, wanted | {control: version})
    print(f"OSV PyPI database: {count} advisories, newest change {newest}")
    print(f"Database sha256 {fingerprint}")
    if expected not in hits.pop(control):
        raise SystemExit(
            "The known vulnerable control was not found; do not trust this"
        )
    if datetime.fromisoformat(newest) < datetime.now(UTC) - timedelta(days=7):
        raise SystemExit("The database is more than 7 days old")
    print("BlackScope runtime packages: none, so nothing to match")
    for name, found in hits.items():
        print(f"{name} {wanted[name]}: {', '.join(sorted(found)) or 'no advisory'}")
    print(f"Not covered: {', '.join(skipped)}, Python, pip, OpenSSL, Git, the OS")
    if any(hits.values()):
        raise SystemExit("Review the advisories above")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, help="use an already downloaded file")
    args = parser.parse_args()
    if args.database:
        main(args.database)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "all.zip"
            download(path)
            main(path)
