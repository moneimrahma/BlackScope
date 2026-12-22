"""Run two pinned development audits of committed HEAD from the checkout root."""

import hashlib
import json
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

PINS = {
    "gitleaks": (
        "gitleaks_8.30.1_linux_x64.tar.gz",
        "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
        "88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509",
    ),
    "zizmor": (
        "zizmor-x86_64-unknown-linux-gnu.tar.gz",
        "3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43",
        "14970ef52920b926a53cd858ca98dced1c85c5b06415cc8a9298a641a41cb772",
    ),
}


FOUND = {"gitleaks": 9, "zizmor": 14}


def install(archives, root):
    for name, (filename, archive_hash, tool_hash) in PINS.items():
        with (archives / filename).open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != archive_hash:
                raise SystemExit("Unexpected archive digest")
            stream.seek(0)
            with tarfile.open(fileobj=stream, mode="r:gz") as archive:
                binary = archive.extractfile(name).read()
        if hashlib.sha256(binary).hexdigest() != tool_hash:
            raise SystemExit("Unexpected tool digest")
        (root / name).write_bytes(binary)
        (root / name).chmod(0o500)


def git(*args):
    return subprocess.check_output(
        ["/usr/bin/git", "--no-replace-objects", *args],
        env={
            "PATH": "/usr/bin:/bin",
            "GIT_ALLOW_PROTOCOL": "",
            "GIT_NO_LAZY_FETCH": "1",
        },
        stdin=subprocess.DEVNULL,
        timeout=10,
    )


def snapshot(target):
    commit = git("rev-parse", "--verify", "HEAD").decode().strip()
    entries = git("ls-tree", "-rz", "--full-tree", commit).rstrip(b"\0").split(b"\0")
    for entry in entries:
        metadata, name = entry.split(b"\t", 1)
        mode, kind, oid = metadata.split()
        path = Path(name.decode())
        if (
            mode not in (b"100644", b"100755")
            or kind != b"blob"
            or path.is_absolute()
            or ".." in path.parts
            or path.name in (".gitleaks.toml", ".gitleaksignore")
        ):
            raise SystemExit("Review unexpected tree entry or scanner configuration")
        (target / path).parent.mkdir(parents=True, exist_ok=True)
        (target / path).write_bytes(git("cat-file", "blob", oid.decode()))
    print(f"Scanning {commit}: {len(entries)} tracked blobs")


def isolated(root, *command):
    return subprocess.run(
        ["/usr/bin/unshare", "-Urn", *command],
        cwd=root,
        env={"PATH": "/usr/bin:/bin", "HOME": str(root), "TMPDIR": str(root)},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=60,
    )


def check_versions(root):
    """The inventory names a version; ask the program itself."""
    listed = json.loads((root / "tree/dependencies.cdx.json").read_bytes())
    versions = {item["name"]: item["version"] for item in listed["components"]}
    for name in PINS:
        output = isolated(root, f"./{name}", "--version").stdout.decode().split()
        actual = output[-1] if output else "nothing"
        if actual != versions[name]:
            raise SystemExit(
                f"{name} reports {actual}, inventory says {versions[name]}"
            )
        print(f"{name} {actual}")


def scan(root, tree):
    """Return each scanner's exit code; a finding and a crash have different ones."""
    commands = {
        "gitleaks": (
            *("dir", "--redact=100", "--ignore-gitleaks-allow"),
            *(f"--exit-code={FOUND['gitleaks']}", tree),
        ),
        "zizmor": (
            *("--offline", "--no-config", "--no-ignores"),
            f"{tree}/.github/workflows/checks.yml",
        ),
    }
    return {
        name: isolated(root, f"./{name}", *args).returncode
        for name, args in commands.items()
    }


def plant(tree):
    """A made-up key and an unsafe workflow that both scanners must report."""
    workflow = tree / ".github/workflows/checks.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        "on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n"
        "      - run: echo ${{ github.event.pull_request.title }}\n"
    )
    key = "AKIA" + "Z7Q2M5X3K6W4T2RB"
    (tree / "settings.py").write_text(f'aws_access_key_id = "{key}"\n')


def main(archives):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        if isolated(root, "/usr/bin/true").returncode:
            raise SystemExit(
                "This system does not allow unprivileged network namespaces"
            )
        install(archives, root)
        snapshot(root / "tree")
        check_versions(root)
        plant(root / "planted")
        if scan(root, "planted") != FOUND:
            raise SystemExit("A scanner missed a planted problem; do not trust it")
        results = scan(root, "tree")
        for name, code in results.items():
            print(f"{name} exit {code}")
        if any(results.values()):
            raise SystemExit("Finding or scanner failure; review privately")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
