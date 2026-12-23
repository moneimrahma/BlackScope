"""Read-only check of this computer. No network, no changes, no private content."""

import os
import re
import ssl
import subprocess
import sys
from importlib import metadata
from pathlib import Path

from . import system
from .policy import Denied, require
from .storage import store

SCHEMA = "blackscope-doctor/1"
RECORDS = "all private records"
REHEARSE = "rehearse"
COLLECT = "collect"
FEATURES = (RECORDS, REHEARSE, COLLECT)
OPENSSL = "/usr/bin/openssl"
ROOTS = "/etc/ssl/certs/ca-certificates.crt"
SPACE = 1 << 20
PROBE = "import runpy,sys; runpy.run_path(sys.argv[1])['confine']()"


def version():
    try:
        return metadata.version("blackscope")
    except metadata.PackageNotFoundError:
        return "unknown (not installed as a package)"


def _run(*command):
    return subprocess.run(  # noqa: S603
        command,
        env={},
        cwd="/",
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=10,
        check=False,
    )


def _python():
    found = ".".join(map(str, sys.version_info[:3]))
    return sys.version_info >= system.PYTHON, found, f"Install {PYTHON}."


def _platform():
    return (
        system.name() in system.SUPPORTED,
        " ".join(system.name()),
        "Use Linux on x86-64 or ARM, or macOS on Apple silicon.",
    )


def _library():
    return (
        ssl.OPENSSL_VERSION_INFO >= (3,) and ssl.HAS_TLSv1_2,
        re.sub("[^A-Za-z0-9. ]", "", ssl.OPENSSL_VERSION),
        "Use a Python built with OpenSSL 3.",
    )


def _tool():
    fix = f"Install the system OpenSSL 3 package so that {OPENSSL} exists."
    try:
        done = _run(OPENSSL, "version")
    except (OSError, subprocess.SubprocessError):
        return False, f"{OPENSSL} could not be run", fix
    match = re.match(rb"OpenSSL ([0-9]+)(\.[0-9.]+)", done.stdout)
    if done.returncode or not match:
        return False, f"{OPENSSL} gave no usable version", fix
    return int(match[1]) >= 3, f"{OPENSSL} {b''.join(match.groups()).decode()}", fix


def _roots():
    fix = "Install the ca-certificates package."
    try:
        with open(ROOTS, "rb") as stream:
            return bool(stream.read(1)), ROOTS, fix
    except OSError:
        return False, f"{ROOTS} cannot be read", fix


def _isolation():
    fix = "Run on a Linux x86-64 system that allows seccomp filters and memory files. Do not turn the isolation off."
    try:
        os.close(os.memfd_create("probe"))
        worker = str(Path(__file__).with_name("_workshop.py"))
        done = _run(sys.executable, "-I", "-B", "-S", "-c", PROBE, worker)
    except (AttributeError, OSError, subprocess.SubprocessError):
        return False, "the isolation test could not start", fix
    if done.returncode:
        return False, "the kernel refused the filter or its limits", fix
    return True, "a test process was confined, then exited", fix


def _home():
    fixes = {
        "Unsafe private directory": "Run: chmod 700 ~/.blackscope (it must be a real folder that you own).",
        "A trusted, non-shared home is required": "Own your home folder and remove write access for others: chmod go-w ~",
        "Git storage denied": "Use an account whose home folder, and every folder above it, is outside Git.",
    }
    try:
        store()
    except FileNotFoundError:
        if os.access(Path.home(), os.W_OK | os.X_OK):
            return True, "suitable, no records yet", ""
        return (
            False,
            "home folder is missing or read-only",
            "Set HOME to your own folder.",
        )
    except Denied as error:
        fix = fixes.get(str(error), "Set HOME to the real path of your own folder.")
        return False, str(error), fix
    except (OSError, RuntimeError):
        return False, "home folder cannot be checked", "Check that you own it."
    if not os.access(Path.home(), os.W_OK | os.X_OK):
        return False, "home folder is read-only", "Use a home folder you can write to."
    return True, "private and owned by you", ""


def _space():
    fix = "Free some disk space first. A full disk can interrupt a save."
    try:
        root = Path.home() / ".blackscope"
        info = os.statvfs(root if root.is_dir() else Path.home())
    except (OSError, RuntimeError):
        return False, "free space cannot be read", fix
    free = info.f_bavail * info.f_frsize
    nodes = info.f_files == 0 or info.f_favail >= 16
    if not nodes:
        return False, "no room for new files (inodes)", fix
    return free >= SPACE, f"{free // SPACE} MiB free, 1 MiB needed", fix


PYTHON = "Python " + ".".join(map(str, system.PYTHON)) + " or newer"
CHECKS = (
    ("Supported system", FEATURES, _platform),
    (PYTHON, FEATURES, _python),
    ("Home folder permissions", FEATURES, _home),
    ("Free disk space", FEATURES, _space),
    ("OpenSSL 3 in Python", (REHEARSE, COLLECT), _library),
    ("OpenSSL command", (REHEARSE,), _tool),
    ("Seccomp isolation", (REHEARSE,), _isolation),
    ("Trusted certificate list", (COLLECT,), _roots),
)


def examine():
    checks, here = [], system.complete()
    for name, affects, check in CHECKS:
        if not here and RECORDS not in affects:
            continue
        passed, found, fix = check()
        require(type(passed) is bool)
        checks.append(
            {
                "name": name,
                "passed": passed,
                "found": found,
                "affects": list(affects),
                "fix": None if passed else fix,
            }
        )
    return {
        "schema": SCHEMA,
        "version": version(),
        "checks": checks,
        "features": {
            feature: all(c["passed"] for c in checks if feature in c["affects"])
            and (here or feature == RECORDS)
            for feature in FEATURES
        },
        "not_on_this_system": [] if here else [REHEARSE, COLLECT],
    }


def render(report):
    yield f"BlackScope {report['version']}", "bold"
    yield "Read-only check of this computer. Nothing is changed or sent.", None
    yield "", None
    for check in report["checks"]:
        mark, style = ("ok  ", "green") if check["passed"] else ("FIX ", "red")
        yield f"{mark} {check['name']}: {check['found']}", style
        if not check["passed"]:
            yield f"       Affects: {', '.join(check['affects'])}", None
            yield f"       Fix:     {check['fix']}", None
    yield "", None
    for feature, ready in report["features"].items():
        if feature in report["not_on_this_system"]:
            continue
        name = f"check, paste, again and {feature}" if feature == RECORDS else feature
        yield (
            f"{'Ready' if ready else 'Not ready'}: {name}",
            "green" if ready else "red",
        )
    if report["not_on_this_system"]:
        yield "rehearse and collect work only on Linux with x86-64.", None
    else:
        yield "collect also needs separate written permission.", None
    yield (
        "This check does not test the network, the clock or disk quotas.",
        None,
    )
