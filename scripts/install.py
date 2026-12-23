"""Install, upgrade or remove BlackScope for the current user.

Builds the committed source of this checkout, checks it and puts it in a private
virtual environment. Private records in ~/.blackscope are never touched.
"""

import argparse
import contextlib
import hashlib
import importlib.util
import json
import os
import re
import shlex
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
# Only the first one can run rehearse and collect, which need the openssl command.
SUPPORTED = (("linux", "x86_64"), ("linux", "aarch64"), ("darwin", "arm64"))
QUIET = {
    "stdin": subprocess.DEVNULL,
    "stdout": subprocess.DEVNULL,
    "stderr": subprocess.DEVNULL,
}


class Stop(Exception):
    pass


def stop(reason):
    raise Stop(reason)


def run(*command):
    """Python's own variables could make a check use code from somewhere else."""
    result = subprocess.run(
        [str(part) for part in command],
        cwd=str(SOURCE),
        env={k: v for k, v in os.environ.items() if not k.startswith("PYTHON")},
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


@contextlib.contextmanager
def locked():
    """Lock the program folder itself, so that nothing extra is left behind."""
    import fcntl

    BASE.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(BASE), os.O_RDONLY)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            same = os.path.samestat(os.fstat(fd), os.stat(str(BASE)))
        except (BlockingIOError, FileNotFoundError):
            same = False
        if not same:
            stop("another install or removal is running. Try again when it is done.")
        try:
            yield
        finally:
            with contextlib.suppress(OSError):
                BUILDS.rmdir()
            with contextlib.suppress(OSError):
                BASE.rmdir()
    finally:
        os.close(fd)


def remove_builds(keep=None):
    """Only folders this script names, such as 0123456789ab-x1y2z3_4."""
    for path in BUILDS.iterdir() if BUILDS.is_dir() else ():
        if (
            path != keep
            and re.fullmatch("[0-9a-f]{12}-[a-z0-9_]{8}", path.name)
            and path.is_dir()
            and not path.is_symlink()
        ):
            shutil.rmtree(str(path))


def check_user():
    if os.geteuid() == 0:
        stop("run this as the person who will use BlackScope, without sudo.")


def check_system():
    here = sys.platform, os.uname().machine
    if here not in SUPPORTED:
        stop("only Linux on x86-64 or ARM and macOS on Apple silicon are supported.")
    mac = here[0] == "darwin"
    if sys.version_info < ((3, 13) if mac else (3, 12)):
        wanted, get = "Python 3.12 or newer", ""
        if mac:
            wanted = "Python 3.13 or newer on macOS"
            get = "Get it from https://www.python.org/downloads/macos/ or with brew install python. "
        stop(
            f"{wanted} is required, this is {sys.version.split()[0]}. {get}"
            f"Run this script with a newer one, for example python3.{13 if mac else 12}."
        )
    check_user()
    if mac and subprocess.run(["/usr/bin/xcode-select", "-p"], **QUIET).returncode:
        # Without them, macOS has programs that only offer to install the real ones.
        stop("install Apple's command line tools first: xcode-select --install")
    missing = [
        package
        for package, found in (
            ("git", Path("/usr/bin/git").exists()),
            ("openssl", here != SUPPORTED[0] or Path("/usr/bin/openssl").exists()),
            ("python3-venv", importlib.util.find_spec("ensurepip")),
        )
        if not found
    ]
    if missing:
        stop("install these system packages first: " + " ".join(missing))
    if os.path.lexists(str(LAUNCHER)) and not owned_launcher():
        stop(f"{LAUNCHER} exists and was not created by this script. Move it away.")


def installed_commit():
    path = CURRENT / "install.json"
    try:
        marker = json.loads(path.read_text())
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError):
        marker = None
    if isinstance(marker, dict):
        commit, wheel = (str(marker.get(key)) for key in ("commit", "wheel_sha256"))
        if re.fullmatch("[0-9a-f]{40}|[0-9a-f]{64}", commit) and re.fullmatch(
            "[0-9a-f]{64}", wheel
        ):
            return commit
    stop(
        f"{path} is damaged, so the installed version is unknown. Remove the program "
        "with python3 scripts/install.py --uninstall, then install again. "
        "Your private records stay."
    )


def reviewed_commit(allow_downgrade):
    commit = git("rev-parse", "--verify", "HEAD").stdout.strip()
    if not commit:
        stop("run this from a Git checkout of BlackScope that you own.")
    status = git("status", "--porcelain", "--untracked-files=no")
    if status.returncode:
        stop("Git cannot read this checkout. Run git status to see why.")
    if status.stdout:
        stop("this checkout has local edits. Commit or undo them first.")
    installed = installed_commit()
    if installed is None or allow_downgrade:
        return commit
    answer = git("merge-base", "--is-ancestor", installed, commit).returncode
    shallow = git("rev-parse", "--is-shallow-repository").stdout.strip() != "false"
    if answer not in (0, 1) or (answer == 1 and shallow):
        stop(
            f"cannot tell whether {commit[:12]} is newer than the installed "
            f"{installed[:12]}, because this checkout lacks that part of the history. "
            "Fetch it with git fetch --unshallow, or use a full clone."
        )
    if answer == 1:
        stop(
            f"{commit[:12]} does not follow the installed {installed[:12]}. "
            "An older build may refuse newer records. "
            "Use --allow-downgrade if you mean it."
        )
    return commit


def write_launcher(build):
    """Ignore PYTHONPATH and similar, which could run another copy."""
    python = shlex.quote(str(build / "bin/python"))
    path = build / "bin/blackscope"
    path.write_text(f'#!/bin/sh\nexec {python} -I -m blackscope.cli "$@"\n')
    path.chmod(0o755)
    return path


def install(args):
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

        BUILDS.mkdir(exist_ok=True)
        LAUNCHER.parent.mkdir(parents=True, exist_ok=True)
        build = Path(tempfile.mkdtemp(prefix=commit[:12] + "-", dir=str(BUILDS)))
        run(sys.executable, "-m", "venv", "--without-pip", build)
        pip = [python, "-m", "pip", "--python", build / "bin/python"]
        run(*pip, "install", "--no-index", "--no-deps", wheel)
        run(*pip, "check")
        run(write_launcher(build), "--help")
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
    remove_builds(keep=build)
    print(f"Installed {LAUNCHER}")
    if str(LAUNCHER.parent) not in os.environ.get("PATH", "").split(os.pathsep):
        print('Add it to your PATH: export PATH="$HOME/.local/bin:$PATH"')


def uninstall():
    if owned_launcher():
        LAUNCHER.unlink()
    for link in (CURRENT, BASE / "next"):
        if link.is_symlink() and Path(os.readlink(str(link))).parent == BUILDS:
            link.unlink()
    remove_builds()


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
    try:
        if options.uninstall:
            check_user()
        else:
            check_system()
        with locked():
            if options.uninstall:
                uninstall()
            else:
                install(options)
    except Stop as error:
        action = "removed" if options.uninstall else "installed"
        raise SystemExit(f"Not {action}: {error}") from None
    if options.uninstall:
        print("BlackScope removed. Private records in ~/.blackscope were not touched.")
        if BASE.exists():
            print(f"Files this script did not create are still in {BASE}")
