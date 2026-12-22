"""Install, upgrade or remove BlackScope for the current user.

Builds the committed source of this checkout, checks it and puts it in a private
virtual environment. Private records in ~/.blackscope are never touched.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SOURCE = Path(__file__).resolve().parent.parent
BASE = Path.home() / ".local/share/blackscope"
BUILDS = BASE / "builds"
CURRENT = BASE / "current"
LAUNCHER = Path.home() / ".local/bin/blackscope"
TARGET = CURRENT / "bin/blackscope"


def stop(reason):
    raise SystemExit("Not installed: " + reason)


def run(*command):
    result = subprocess.run(
        [str(part) for part in command],
        cwd=str(SOURCE),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()[-2000:]
        stop(f"{Path(str(command[0])).name} failed\n{detail}")
    return result.stdout.strip()


def git(*args):
    return subprocess.run(
        ["/usr/bin/git", *args],
        cwd=str(SOURCE),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        universal_newlines=True,
    )


def owned_launcher():
    return LAUNCHER.is_symlink() and os.readlink(str(LAUNCHER)) == str(TARGET)


def check_system():
    if sys.version_info < (3, 12):
        stop(
            "Python 3.12 or newer is required, this is "
            + sys.version.split()[0]
            + ". Run this script with a newer one, for example python3.12."
        )
    if sys.platform != "linux" or os.uname().machine != "x86_64":
        stop("only Linux on x86-64 is supported.")
    missing = [
        package
        for package, found in (
            ("git", Path("/usr/bin/git").exists()),
            ("openssl", Path("/usr/bin/openssl").exists()),
            ("python3-venv", importlib.util.find_spec("ensurepip")),
        )
        if not found
    ]
    if missing:
        stop("install these system packages first: " + " ".join(missing))
    if os.path.lexists(str(LAUNCHER)) and not owned_launcher():
        stop(f"{LAUNCHER} exists and was not created by this script. Move it away.")


def reviewed_commit(allow_downgrade):
    commit = git("rev-parse", "--verify", "HEAD").stdout.strip()
    if not commit:
        stop("run this from a Git checkout of BlackScope that you own.")
    if git("status", "--porcelain", "--untracked-files=no").stdout:
        stop("this checkout has local edits. Commit or undo them first.")
    try:
        installed = json.loads((CURRENT / "install.json").read_text())["commit"]
    except FileNotFoundError:
        return commit
    newer = git("merge-base", "--is-ancestor", installed, commit).returncode == 0
    if not newer and not allow_downgrade:
        stop(
            f"{commit[:12]} does not follow the installed {installed[:12]}. "
            "An older build may refuse newer records. "
            "Use --allow-downgrade if you mean it."
        )
    return commit


def install(args):
    check_system()
    commit = reviewed_commit(args.allow_downgrade)
    print(f"Building {commit}")
    with tempfile.TemporaryDirectory() as tmp:
        tools = Path(tmp) / "tools"
        run(sys.executable, "-m", "venv", tools)
        python = tools / "bin/python"
        offline = (
            ["--no-index", "--find-links", args.offline.resolve()]
            if args.offline
            else []
        )
        run(
            python,
            *("-m", "pip", "install", "--require-hashes", "--only-binary=:all:"),
            *offline,
            *("-r", "requirements-build.txt"),
        )
        packages = Path(tmp) / "packages"
        run(python, "-I", "scripts/audit.py", "--build", commit, packages)
        wheel = next(packages.glob("*.whl"))
        fingerprint = hashlib.sha256(wheel.read_bytes()).hexdigest()
        print(f"{wheel.name} sha256 {fingerprint}")
        if args.wheel_sha256 not in (None, fingerprint):
            stop("the wheel does not match --wheel-sha256.")

        BUILDS.mkdir(parents=True, exist_ok=True)
        LAUNCHER.parent.mkdir(parents=True, exist_ok=True)
        build = Path(tempfile.mkdtemp(prefix=commit[:12] + "-", dir=str(BUILDS)))
        run(sys.executable, "-m", "venv", "--without-pip", build)
        pip = [python, "-m", "pip", "--python", build / "bin/python"]
        run(*pip, "install", "--no-index", "--no-deps", wheel)
        run(*pip, "check")
        run(build / "bin/blackscope", "--help")
        (build / "install.json").write_text(
            json.dumps({"commit": commit, "wheel_sha256": fingerprint}) + "\n"
        )

        link = BASE / "next"
        if link.is_symlink():
            link.unlink()
        link.symlink_to(build)
        os.replace(str(link), str(CURRENT))
        if not owned_launcher():
            LAUNCHER.symlink_to(TARGET)
    for other in BUILDS.iterdir():
        if other != build:
            shutil.rmtree(str(other))
    print(f"Installed {LAUNCHER}")
    if str(LAUNCHER.parent) not in os.environ.get("PATH", "").split(os.pathsep):
        print('Add it to your PATH: export PATH="$HOME/.local/bin:$PATH"')


def uninstall():
    if owned_launcher():
        LAUNCHER.unlink()
    if CURRENT.is_symlink():
        CURRENT.unlink()
    if BASE.exists():
        shutil.rmtree(str(BASE))
    print("BlackScope removed. Private records in ~/.blackscope were not touched.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uninstall", action="store_true")
    parser.add_argument(
        "--wheel-sha256", metavar="HASH", help="refuse any build but this one"
    )
    parser.add_argument(
        "--offline", metavar="DIR", type=Path, help="use a downloaded build tool wheel"
    )
    parser.add_argument("--allow-downgrade", action="store_true")
    options = parser.parse_args()
    if options.uninstall:
        uninstall()
    else:
        install(options)
