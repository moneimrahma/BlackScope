"""The advisories command: keep a dated copy of public advisories for packages.

Each copy is one whole public file, the same for everybody. So the download does not say
which packages a project uses. It happens only after its exact address was confirmed.
"""

import http.client
import os
import ssl
import time
import zipfile
import zlib
from pathlib import Path

from . import console, stopping, system
from .dependency_advisories import (
    ECOSYSTEMS,
    UNUSABLE,
    compose,
    dates,
    keep,
)
from .policy import Denied, encode, now, require, timestamp

HOST = "osv-vulnerabilities.storage.googleapis.com"
FAILED = "The advisory download did not succeed"
MOST = 1024 * 1024 * 1024
SECONDS = 1800
OLD = 7
NAMES = {name.lower(): name for name in ECOSYSTEMS}
SUMMARY = "keep public advisories, so that check can compare your packages with them"
COMMANDS = {
    "show": (
        "show which advisories are kept, how old they are and where they come from",
        "",
        "Contacts nothing.",
    ),
    "update": (
        "download or read the advisories of one package index",
        "npm --confirm-download " + f"https://{HOST}/npm/all.zip",
        "Downloads one whole public file that is the same for everybody, or reads the same "
        "file from your disk. Nothing about your code or your packages is sent.",
    ),
}
FOOTER = """check compares the exact versions in lock files with these copies. Without one it
says that nothing was compared. The data comes from OSV (https://osv.dev), mostly from
the GitHub Advisory Database, the Python and Go databases (CC-BY 4.0) and OpenSSF
Malicious Packages (Apache 2.0).
"""


def address(ecosystem):
    return f"https://{HOST}/{ecosystem}/all.zip"


def register(commands):
    group = commands.add_parser("advisories", help=SUMMARY)
    group.set_defaults(run=run, summary=SUMMARY, example="blackscope advisories show")
    actions = group.add_subparsers(dest="action", required=True)
    for name, (summary, usage, details) in COMMANDS.items():
        example = f"blackscope advisories {name} {usage}".rstrip()
        command = console.add_command(actions, name, summary, example, details)
        add = command.add_argument
        if name == "show":
            add("--json", action="store_true", help="print the same as JSON")
            continue
        add(
            "index",
            type=str.lower,
            choices=[*NAMES],
            help="package index: " + ", ".join(NAMES),
        )
        add(
            "--confirm-download",
            metavar="ADDRESS",
            help="allow this one download by typing its address",
        )
        add("--file", metavar="FILE", help="use this all.zip from OSV instead")
    group.overview = console.Overview(
        "BlackScope advisories: what is publicly known about packages",
        [("Commands", tuple(COMMANDS))],
        actions.choices,
        FOOTER,
    )


def _connection():
    context = ssl.create_default_context()
    if system.MAC and not context.cert_store_stats()["x509_ca"]:
        # Python from python.org has no certificates until a script of its own has run.
        context.load_verify_locations(cafile=system.ROOTS)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return http.client.HTTPSConnection(HOST, timeout=60, context=context)


def download(ecosystem, target):
    """Fetch the one file. A redirect or any other surprise ends it."""
    deadline = time.monotonic() + SECONDS
    connection = _connection()
    try:
        stopping.check()
        connection.request("GET", f"/{ecosystem}/all.zip")
        response = connection.getresponse()
        size = response.length
        require(response.status == 200 and size and size <= MOST, FAILED)
        done = 0
        with open(target, "xb", opener=_private) as output:
            while block := response.read1(64 * 1024):
                stopping.check()
                require(time.monotonic() < deadline, FAILED)
                output.write(block)
                done += len(block)
                if done % (32 * 1024 * 1024) < len(block):
                    console.progress(f"{done >> 20} of {size >> 20} MiB")
        require(done == size, FAILED)
    except (OSError, http.client.HTTPException):
        raise Denied(FAILED) from None
    finally:
        connection.close()


def _private(path, flags):
    return os.open(path, flags | os.O_NOFOLLOW, 0o600)


def _short(ecosystem, path):
    try:
        with zipfile.ZipFile(path) as archive:
            return compose(ecosystem, archive, console.progress)
    except (
        OSError,
        zipfile.BadZipFile,
        NotImplementedError,
        EOFError,
        RuntimeError,
        zlib.error,
    ):
        raise Denied(UNUSABLE) from None


def update(args):
    from .check import workspace

    ecosystem = NAMES[args.index]
    if args.file is not None:
        require(
            args.confirm_download is None,
            "Give a file or a confirmed download, not both",
        )
        keep(ecosystem, _short(ecosystem, Path(args.file)))
    else:
        require(
            args.confirm_download is not None,
            "The advisory download needs its own confirmation",
        )
        require(
            args.confirm_download == address(ecosystem),
            "That is not the address of these advisories",
        )
        with workspace() as folder:
            target = folder / "all.zip"
            console.progress(f"Downloading {address(ecosystem)}")
            download(ecosystem, target)
            keep(ecosystem, _short(ecosystem, target))
    console.result(f"Kept the {ecosystem} advisories up to {dates()[ecosystem][:10]}.")


def show(args):
    kept = dates()
    if args.json:
        rows = {
            name: {"newest": kept.get(name), "address": address(name)}
            for name in ECOSYSTEMS
        }
        console.result(encode({"advisories": rows}).decode())
        return
    lines = []
    for name in ECOSYSTEMS:
        if name not in kept:
            lines.append(f"{name:<6} not kept, so {name} packages are not compared")
        else:
            days = max(0, (now() - timestamp(kept[name])).days)
            text = f"{name:<6} up to {kept[name][:10]}, {days} days ago"
            lines.append((text, "yellow") if days > OLD else text)
        lines.append(
            f"       blackscope advisories update {name.lower()} "
            f"--confirm-download {address(name)}"
        )
    console.styled(lines)


def run(args):
    (update if args.action == "update" else show)(args)
