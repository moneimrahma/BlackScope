"""Fixed, local-only TLS transport. No DNS, listening socket or external input."""

import os
import socket
import ssl
import subprocess
import sys
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from . import collection, stopping, system, workflow
from .policy import Denied, now, require, stamp


@contextmanager
def _channel(hardened, *, lifecycle=False):
    stopping.check()
    require(type(hardened) is bool)
    require(type(lifecycle) is bool and (not lifecycle or hardened))
    profile = "hardened" if hardened else "initial"
    require(system.complete(), "Lab requires Linux x86-64 with seccomp")
    isolated = {
        "env": {},
        "cwd": "/",
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    with (
        os.fdopen(os.memfd_create("lab-cert"), "rb") as certificate,
        os.fdopen(os.memfd_create("lab-key"), "rb") as key,
    ):
        files = certificate.fileno(), key.fileno()
        try:
            subprocess.run(
                [
                    "/usr/bin/openssl",
                    "req",
                    "-x509",
                    "-nodes",
                    "-days",
                    "1",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-256",
                    "-config",
                    "/dev/null",
                    "-subj",
                    "/CN=demo.example",
                    "-addext",
                    "subjectAltName=DNS:demo.example",
                    "-out",
                    f"/proc/self/fd/{files[0]}",
                    "-keyout",
                    f"/proc/self/fd/{files[1]}",
                ],
                pass_fds=files,
                timeout=5,
                check=True,
                **isolated,
            )
            trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            trust.minimum_version = ssl.TLSVersion.TLSv1_2
            trust.hostname_checks_common_name = False
            trust.load_verify_locations(cadata=certificate.read(8192).decode("ascii"))
            stopping.check()
            client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            with (
                client,
                server,
                subprocess.Popen(
                    [
                        sys.executable,
                        "-I",
                        "-B",
                        "-S",
                        str(Path(__file__).with_name("_workshop.py")),
                        str(server.fileno()),
                        *map(str, files),
                        "lifecycle" if lifecycle else profile,
                    ],
                    pass_fds=(server.fileno(), *files),
                    **isolated,
                ) as child,
            ):
                try:
                    server.close()
                    client.settimeout(collection.TIMEOUT)
                    yield client, trust
                    require(child.wait(timeout=2) == 0, "Lab shutdown failed")
                finally:
                    if child.poll() is None:
                        child.kill()
        except (subprocess.SubprocessError, OSError) as error:
            raise Denied("Lab unavailable or failed; no fallback") from error


@contextmanager
def application(hardened):
    with _channel(hardened) as (client, trust):
        with trust.wrap_socket(client, server_hostname="demo.example") as stream:
            yield stream


def observe(hardened, current):
    current()
    with application(hardened) as stream:
        version = stream.version()
        require(version in ("TLSv1.2", "TLSv1.3"))
        expiry = datetime.fromtimestamp(
            ssl.cert_time_to_seconds(stream.getpeercert()["notAfter"]), UTC
        )
        current()
        deadline = time.monotonic() + collection.TIMEOUT
        stopping.check()
        stream.sendall(
            b"GET / HTTP/1.1\r\nHost: demo.example\r\n"
            b"Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
        )
        fields, _ = collection.headers(stream, deadline)
        controls = collection.browser(fields)
        controls.update(https=True, certificate_valid=True, tls_modern=True)
        return controls, {"protocol": version, "certificate_expires": stamp(expiry)}


def run(*, approve_outline, progress=lambda step: None):
    require(type(approve_outline) is bool)
    require(system.complete(), "Lab requires Linux x86-64 with seccomp")
    ids = []
    hashes = []
    for hardened in (False, True):
        stage = "second, hardened" if hardened else "first, initial"
        progress(f"Starting the {stage} fictional application and reading one page")
        at = now()
        key = workflow.begin(workflow.lab_grant(at, "lab-" + uuid4().hex), "lab", at)
        workflow._capture(key, "lab", hardened=hardened)
        hashes.append(workflow.write_report(key))
        ids.append(key)
        if not hardened:
            time.sleep(1)
    progress("Comparing the two private reports")
    before, after = (workflow.review(key) for key in ids)
    changes = workflow.comparison(before, after)
    if approve_outline:
        workflow.approve(
            ids[0],
            "hsts",
            hashes[0],
            after=ids[1],
            after_sha256=hashes[1],
            **dict.fromkeys(workflow.ATTESTATIONS, True),
        )
        workflow.revalidate(before[1], after[1])
    return changes
