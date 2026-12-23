import errno
import io
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from blackscope import (
    _workshop,
    assessment,
    cli,
    collection,
    policy,
    rehearsal,
    storage,
    workflow,
)
from tests.systems import complete
from tests.test_collection import IsolatedSocket, answer


@complete
class Exercise(unittest.TestCase):
    def setUp(self):
        home = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, HOME=home))
        self.enterContext(
            patch.object(socket, "getaddrinfo", side_effect=AssertionError)
        )
        self.enterContext(patch.object(workflow, "collect", side_effect=AssertionError))

    def grant(self):
        at = policy.now()
        return workflow.lab_grant(at, "lab-" + uuid4().hex)

    def start(self):
        return workflow.begin(self.grant(), "lab", policy.now())

    def test_two_real_responses_review_and_approval(self):
        changes = rehearsal.run(approve_outline=True)
        before, after = changes["before"], changes["after"]
        self.assertNotEqual(before, after)
        self.assertEqual(workflow.compare(before, after), changes)
        improved = {"hsts", "csp", "frame_protection", "referrer_policy", "same_site"}
        for key, gaps in ((before, improved), (after, set())):
            folder, context, report = workflow.review(key)
            self.assertEqual(context["source"], "lab")
            self.assertEqual(workflow.grant_id(context["authorization"]), key)
            self.assertEqual(report["scope"], "https://demo.example/")
            self.assertEqual({i["rule"] for i in report["findings"]}, gaps)
            self.assertIn(
                f"{len(gaps)} marker gaps across {12 if gaps else 16} controls",
                report["summary"],
            )
            self.assertIn("Synthetic lab only", report["method"])
            self.assertIn("session_revocation", report["unknown_controls"])
            self.assertEqual(report, storage.load(folder / "report.json"))
            evidence = storage.load(folder / "evidence.json")
            self.assertEqual(evidence["source"], "lab")
            self.assertEqual(report["evidence_sha256"], policy.digest(evidence))
            self.assertEqual(
                evidence["attempt_sha256"],
                policy.digest(storage.load(folder / "attempt.json")),
            )
            for file in folder.iterdir():
                self.assertEqual(file.stat().st_mode & 0o777, 0o600)
                for marker in (
                    b"__Host-guest",
                    b"Sample order",
                    b"safety@",
                    b"PRIVATE KEY",
                ):
                    self.assertNotIn(marker, file.read_bytes())
            with self.assertRaises(policy.Denied):
                workflow._capture(key, "lab", hardened=True)
        for rule in improved:
            self.assertEqual(
                changes["controls"][rule]["status"], "indicator now present"
            )
        self.assertEqual(changes["controls"]["frame_restricted"]["status"], "unknown")
        folder = storage.workspace(before)
        approval = storage.load(folder / "approval.json")
        self.assertEqual(approval["source"], "lab")
        self.assertIs(approval["simulated"], True)
        self.assertEqual(approval["remediation_status"], "simulated-closure")
        self.assertEqual(approval["after"], after)
        self.assertIn("Synthetic exercise", (folder / "education.md").read_text())
        self.assertFalse((storage.workspace(after) / "education.md").exists())
        (folder / "attempt.json").write_bytes(policy.encode({}))
        with self.assertRaises(policy.Denied):
            workflow.compare(before, after)

    def test_withdrawal_after_draft_withholds_comparison_and_paths(self):
        for follow_up in (False, True):
            out, err = io.StringIO(), io.StringIO()
            withdrawn = []

            def withdraw(path, value):
                storage.save(path, value)
                if path.name == "education.md":
                    approval = storage.load(path.parent / "approval.json")
                    key = approval["after"] if follow_up else path.parent.name
                    workflow.revoke(key)
                    withdrawn.append(key)

            with (
                self.subTest(follow_up=follow_up),
                patch.object(workflow, "save", side_effect=withdraw),
                redirect_stdout(out),
                redirect_stderr(err),
            ):
                code = cli.main(["rehearse", "--approve-synthetic-outline"])
                self.assertEqual(len(withdrawn), 1)
                self.assertEqual(code, 2)
                self.assertEqual(out.getvalue(), "")
                title, *advice = err.getvalue().splitlines()
                self.assertEqual(title, "Denied: Authorization revoked")
                self.assertNotRegex(" ".join(advice), "[0-9a-f]{32}|report.md")

    def test_certificate_must_outlast_recording_second(self):
        at = policy.now()
        controls = {
            "https": True,
            "certificate_valid": True,
            "tls_modern": True,
            "hsts": False,
            "csp": False,
            "frame_protection": False,
            "referrer_policy": False,
        }
        for seconds in (-1, 0, 1):
            transport = {
                "protocol": "TLSv1.3",
                "certificate_expires": policy.stamp(at + timedelta(seconds=seconds)),
            }
            with (
                self.subTest(seconds=seconds),
                patch.object(workflow, "now", return_value=at),
                patch.object(
                    rehearsal, "observe", return_value=(controls, transport)
                ) as observe,
            ):
                key = workflow.begin(
                    workflow.lab_grant(at, "lab-" + uuid4().hex), "lab", at
                )
                folder = storage.workspace(key)
                if seconds > 0:
                    workflow._capture(key, "lab", hardened=False)
                    self.assertEqual(workflow.review(key)[2]["transport"], transport)
                else:
                    with self.assertRaises(policy.Denied):
                        workflow._capture(key, "lab", hardened=False)
                    for name in ("evidence.json", "receipt.json"):
                        self.assertFalse((folder / name).exists())
                    self.assertTrue((folder / "attempt.json").exists())
                    with self.assertRaises(FileExistsError):
                        workflow._capture(key, "lab", hardened=False)
                observe.assert_called_once()

    def test_withdrawal_at_attempt_stops_observation(self):
        key = self.start()

        def withdraw(path, value):
            storage.save(path, value)
            if path.name == "attempt.json":
                workflow.revoke(key)

        with (
            patch.object(workflow, "save", side_effect=withdraw),
            patch.object(rehearsal, "observe") as observe,
            self.assertRaises(policy.Denied),
        ):
            workflow._capture(key, "lab", hardened=False)
        observe.assert_not_called()
        self.assertTrue((storage.workspace(key) / "attempt.json").exists())

    def test_invalid_attempt_second_denied_even_if_clock_recovers(self):
        opened = policy.now()
        validate = workflow.validate
        for source in ("lab", "https"):
            for offset in (-1, 86400):
                with self.subTest(source=source, offset=offset):
                    grant = workflow.lab_grant(opened, "lab-" + uuid4().hex)
                    if source == "https":
                        grant["activities"] = ["public-https-metadata"]
                        grant["starts"] = policy.stamp(opened - timedelta(minutes=1))
                    key = workflow.begin(grant, source, opened)
                    started = opened + timedelta(seconds=offset)

                    def jump(key):
                        clock.return_value = opened
                        result = validate(key)
                        clock.return_value = started
                        return result

                    with (
                        patch.object(workflow, "now", return_value=opened) as clock,
                        patch.object(workflow, "validate", side_effect=jump),
                        patch.object(rehearsal, "observe") as observe,
                        patch.object(workflow, "collect") as collect,
                        self.assertRaises(policy.Denied),
                    ):
                        if source == "lab":
                            workflow._capture(key, source, hardened=False)
                        else:
                            workflow.collect_once(key, confirmed=True)
                    observe.assert_not_called()
                    collect.assert_not_called()
                    self.assertFalse((storage.workspace(key) / "attempt.json").exists())

    def test_no_implicit_consent(self):
        changes = rehearsal.run(approve_outline=False)
        for stage in ("before", "after"):
            folder = storage.workspace(changes[stage])
            for name in ("approval.json", "education.md"):
                self.assertFalse((folder / name).exists())
        with self.assertRaises(policy.Denied):
            cli.parse(["rehearse", "--resource", "https://other.example/"])

    def test_public_collector_parser_parity_against_application(self):
        for hardened in (False, True):
            expected, _ = rehearsal.observe(hardened, lambda: None)
            grant = assessment.demo(policy.now()) | {
                "reference": uuid4().hex,
                "activities": ["public-https-metadata"],
                "resource": "https://demo.example/",
            }
            with (
                rehearsal._channel(hardened) as (client, trust),
                patch.object(socket, "getaddrinfo", return_value=[answer()]),
                patch.object(
                    socket,
                    "socket",
                    side_effect=lambda *_: IsolatedSocket(fileno=client.detach()),
                ),
                patch.object(collection, "tls_context", return_value=trust),
            ):
                controls, transport = collection.collect(grant, lambda: None)
            self.assertEqual(controls, expected)
            self.assertIn(transport["protocol"], ("TLSv1.2", "TLSv1.3"))

    def test_grants_are_disjoint(self):
        key = self.start()
        with self.assertRaises(policy.Denied):
            workflow.collect_once(key, confirmed=True)
        with self.assertRaises(policy.Denied):
            workflow.assess(key)
        grant = self.grant()
        for source in ("operator", "https", "synthetic"):
            with self.assertRaises(policy.Denied):
                workflow.begin(grant, source, policy.now())
        for change in (
            {"status": "pending"},
            {"resource": "https://demo.example/.well-known/security.txt"},
            {"assets": ["other.example"]},
            {"activities": ["public-https-metadata"]},
            {"exclusions": ["demo.example"]},
        ):
            with self.assertRaises(policy.Denied):
                workflow.begin(grant | change, "lab", policy.now())
        with self.assertRaises(policy.Denied):
            workflow._capture(workflow.initialize(), "lab", hardened=False)
        with patch(
            "blackscope.workflow.now", return_value=policy.now() + timedelta(days=2)
        ):
            with self.assertRaises(policy.Denied):
                workflow._capture(key, "lab", hardened=False)
        workflow.revoke(key)
        with self.assertRaises(policy.Denied):
            workflow._capture(key, "lab", hardened=False)
        self.assertFalse((storage.workspace(key) / "attempt.json").exists())

    def test_failed_start_consumes_attempt_and_never_falls_back(self):
        key = self.start()
        with patch("blackscope.rehearsal.sys.platform", "unsupported"):
            with self.assertRaises(policy.Denied):
                workflow._capture(key, "lab", hardened=False)
        with self.assertRaises(FileExistsError):
            workflow._capture(key, "lab", hardened=False)
        self.assertFalse((storage.workspace(key) / "evidence.json").exists())

    def test_no_handshake_if_kernel_refuses_filter(self):
        with (
            patch.object(_workshop.resource, "setrlimit"),
            patch.object(_workshop.signal, "alarm"),
            patch.object(_workshop.ctypes, "CDLL") as libc,
            patch.object(_workshop.socket, "socket") as channel,
            patch.object(_workshop.ssl, "SSLContext") as tls,
            patch.object(os, "close"),
            patch.object(sys, "argv", ["worker", "3", "4", "5", "initial"]),
        ):
            raw = channel.return_value.__enter__.return_value
            raw.family = socket.AF_UNIX
            raw.getpeername.return_value = raw.getsockname.return_value = ""
            libc.return_value.prctl.side_effect = [0, -1]
            with self.assertRaises(RuntimeError):
                _workshop.serve()
            self.assertEqual(libc.return_value.prctl.call_count, 2)
            stream = tls.return_value.wrap_socket.return_value.__enter__.return_value
            stream.do_handshake.assert_not_called()

    def test_tls_page_and_forbidden_requests(self):
        with rehearsal.application(False) as stream:
            self.assertEqual(stream.family, socket.AF_UNIX)
            self.assertEqual(stream.getpeername(), "")
            stream.sendall(
                b"GET / HTTP/1.1\r\nHost: demo.example\r\n"
                b"Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
            )
            packet = stream.recv(4096)
            self.assertIn(b"__Host-guest=", packet)
            self.assertIn(b"Paper Workshop", packet)
            self.assertIn(b"Sharing: off", packet)
            self.assertNotIn(b"Sample order", packet)
        for request in (
            b"GET /other HTTP/1.1\r\nHost: demo.example\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: other.example\r\n\r\n",
            b"X" * 1024,
        ):
            with self.assertRaises(policy.Denied):
                with rehearsal.application(True) as stream:
                    stream.sendall(request)
                    self.assertFalse(stream.recv(1024))

    def test_shutdown_on_interruption(self):
        processes = []
        launch = subprocess.Popen

        def track(*args, **kwargs):
            self.assertEqual(kwargs["env"], {})
            self.assertTrue(kwargs["close_fds"])
            processes.append(launch(*args, **kwargs))
            return processes[-1]

        with patch.object(subprocess, "Popen", track):
            with self.assertRaises(policy.Denied):
                with rehearsal.application(True):
                    raise InterruptedError
        self.assertEqual(len(processes), 2)
        self.assertTrue(all(p.poll() is not None for p in processes))

    def test_kernel_denies_files_and_socket_creation(self):
        probe = """
import os, runpy, socket, sys
confine = runpy.run_path(sys.argv[1])['confine']
confine()
for check in (lambda: os.open(sys.argv[2], os.O_RDONLY), socket.socket, socket.socketpair):
    try:
        check()
    except PermissionError as error:
        print(error.errno)
try:
    bytearray(129 << 20)
except MemoryError:
    print("bounded")
"""
        sentinel = Path.home() / "sentinel"
        sentinel.touch()
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                "-S",
                "-c",
                probe,
                _workshop.__file__,
                sentinel,
            ],
            env={},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=True,
            timeout=10,
        )
        self.assertEqual(result.stdout, f"{errno.EPERM}\n".encode() * 3 + b"bounded\n")

    def test_no_evidence_if_revoked_during_response(self):
        key = self.start()
        parse = collection.browser

        def revoke(fields):
            workflow.revoke(key)
            return parse(fields)

        with (
            patch.object(collection, "browser", revoke),
            self.assertRaises(policy.Denied),
        ):
            workflow._capture(key, "lab", hardened=True)
        self.assertFalse((storage.workspace(key) / "evidence.json").exists())

    def test_fictional_sessions_and_privacy(self):
        app = _workshop.Workshop(False)
        guest = app.visit()
        with self.assertRaises(ValueError):
            app.set_sharing(guest, True)
        first, second = app.invites
        ivy, reed = app.visit(first), app.visit(second)
        with self.assertRaises(KeyError):
            app.visit(first)
        app.set_sharing(ivy, True)
        self.assertIn(b"Sample order A", app.page(ivy))
        self.assertIn(b"Sharing: on", app.page(ivy))
        self.assertNotIn(b"Sample order A", app.page(reed))
        self.assertIn(b"Sharing: off", app.page(reed))
        app.sign_out(ivy)
        with self.assertRaises(KeyError):
            app.page(ivy)
