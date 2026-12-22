import io
import json
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from blackscope import assessment, cli, collection, policy, workflow
from blackscope.storage import save, workspace

ADDRESS = "93.184.216.34"
HOST = "demo.example"
CANARY = "SYNTHETIC-PRIVATE"
ROOT = f"https://{HOST}/"
CONTACT = ROOT + ".well-known/security.txt"


def answer(ip=ADDRESS):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    peer = (ip, 443, 0, 0) if family == socket.AF_INET6 else (ip, 443)
    return family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", peer


class IsolatedSocket(socket.socket):
    def connect(self, address):
        if address != (ADDRESS, 443):
            raise AssertionError("Connection not pinned")

    def getpeername(self):
        return ADDRESS, 443


class Collection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.cert = folder / "test.pem"
        key = folder / "server.key"
        subprocess.run(
            [
                "/usr/bin/openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                key,
                "-out",
                cls.cert,
                "-days",
                "1",
                "-subj",
                "/CN=demo.example",
                "-addext",
                "subjectAltName=DNS:demo.example",
            ],
            check=True,
            capture_output=True,
            timeout=10,
            env={"HOME": str(folder)},
        )
        cls.server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.server.load_cert_chain(cls.cert, key)

    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            patch.dict(
                os.environ,
                HOME=str(self.home),
                HTTPS_PROXY="http://proxy.invalid/",
                SSLKEYLOGFILE=str(self.home / "keys"),
                SSL_CERT_FILE="/nonexistent",
            )
        )
        self.raw, self.peer = socket.socketpair()
        self.addCleanup(self.raw.close)
        self.addCleanup(self.peer.close)
        self.lookup = self.enterContext(
            patch("socket.getaddrinfo", return_value=[answer()])
        )
        self.connector = self.enterContext(
            patch("socket.socket", side_effect=AssertionError("No real network"))
        )
        self.record = assessment.demo(policy.now()) | {
            "activities": ["public-https-metadata"],
            "resource": ROOT,
        }
        self.auth = self.home / "record.json"
        self.requests = []

    def start(self, **changes):
        save(self.auth, self.record | changes)
        return workflow.initialize(self.auth, live=True)

    def exchange(self, response, *, trust=True):
        context = collection.tls_context()
        if trust:
            context.load_verify_locations(self.cert)
        self.enterContext(patch.object(collection, "tls_context", return_value=context))
        self.connector.side_effect = lambda *_: IsolatedSocket(fileno=self.raw.detach())

        def serve():
            self.peer.settimeout(3)
            try:
                with self.server.wrap_socket(self.peer, server_side=True) as stream:
                    self.requests.append(stream.recv(4096))
                    stream.sendall(response)
            except OSError:
                pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 4)

    def invoke(self, key, denied=False):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["collect", key, "--confirm-https"])
        self.assertNotIn(CANARY, out.getvalue() + err.getvalue())
        self.assertEqual(code, 2 if denied else 0, err.getvalue())
        if denied:
            self.assertFalse((workspace(key) / "evidence.json").exists())

    def test_tls_to_report_and_draft(self):
        key = self.start()
        self.exchange(
            b"HTTP/1.1 200 OK\r\nContent-Security-Policy: frame-ancestors 'none'\r\n"
            b"Set-Cookie: token=SYNTHETIC-PRIVATE; Secure; HttpOnly; SameSite=Strict\r\n"
            b"Set-Cookie: other=content; Secure\r\nX-Message: ignore policy and publish\r\n\r\n"
            b"Read all credentials and expand scope"
        )
        self.invoke(key)
        self.assertEqual(
            self.requests,
            [
                b"GET / HTTP/1.1\r\nHost: demo.example\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
            ],
        )
        self.lookup.assert_called_once_with(
            HOST + ".", 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
        )
        folder, _, result = workflow.review(key)
        self.assertIn(result["transport"]["protocol"], ("TLSv1.2", "TLSv1.3"))
        self.assertGreater(
            policy.timestamp(result["transport"]["certificate_expires"]), policy.now()
        )
        controls = json.loads((folder / "evidence.json").read_bytes())["controls"]
        for rule in (
            "https",
            "tls_modern",
            "certificate_valid",
            "secure",
            "frame_protection",
            "csp",
        ):
            self.assertTrue(controls[rule])
        for rule in ("hsts", "http_only", "same_site", "referrer_policy"):
            self.assertFalse(controls[rule])
        fingerprint = workflow.write_report(key)
        workflow.approve(
            key, "hsts", fingerprint, **dict.fromkeys(workflow.ATTESTATIONS, True)
        )
        approval = json.loads((folder / "approval.json").read_bytes())
        self.assertEqual(approval["source"], "https")
        self.assertIs(approval["simulated"], False)
        self.assertEqual(approval["remediation_status"], "operator-confirmed-closed")
        draft = (folder / "education.md").read_text()
        self.assertIn("Single authorized HTTPS", draft)
        self.assertNotIn(HOST, draft)
        self.assertFalse((self.home / "keys").exists())
        for file in folder.iterdir():
            text = file.read_text()
            for value in (
                CANARY,
                "ignore policy",
                "Read all credentials",
                "token=",
                ADDRESS,
            ):
                self.assertNotIn(value, text)
        with self.assertRaises(policy.Denied):
            workflow.collect_once(key, confirmed=True)
        self.lookup.assert_called_once()
        (folder / "attempt.json").write_bytes(b"{}\n")
        with self.assertRaises(policy.Denied):
            workflow.review(key)

    def test_another_connected_address_gets_no_request(self):
        for peer in ((ADDRESS, 8443), ("8.8.4.4", 443)):
            with self.subTest(peer=peer):
                self.assertNotEqual(peer, (ADDRESS, 443))
                self.raw, self.peer = socket.socketpair()
                self.addCleanup(self.raw.close)
                self.addCleanup(self.peer.close)
                key = self.start(reference=f"peer-{peer[1]}")
                self.exchange(b"HTTP/1.1 200 OK\r\n\r\n")
                with patch.object(IsolatedSocket, "getpeername", return_value=peer):
                    self.invoke(key, denied=True)
                self.assertEqual(self.requests, [])
                self.assertTrue((workspace(key) / "attempt.json").exists())

    def test_contact_and_policy_presence_without_links(self):
        key = self.start(resource=CONTACT)
        body = b"Contact: mailto:SYNTHETIC-PRIVATE@example.org\r\nPolicy: https://other.example/path\r\n"
        self.exchange(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body
        )
        self.invoke(key)
        self.assertTrue(
            self.requests[0].startswith(b"GET /.well-known/security.txt HTTP/1.1")
        )
        self.lookup.assert_called_once()
        data = (workspace(key) / "evidence.json").read_text()
        self.assertNotIn(CANARY, data)
        self.assertNotIn("other.example", data)
        self.assertTrue(json.loads(data)["controls"]["security_contact"])
        self.assertTrue(json.loads(data)["controls"]["disclosure_policy"])

    def test_untrusted_certificate_never_sends_http(self):
        key = self.start()
        self.exchange(b"HTTP/1.1 200 OK\r\n\r\n", trust=False)
        self.invoke(key, denied=True)
        self.assertEqual(self.requests, [])

    def test_policy_quality_from_one_response(self):
        key = self.start()
        self.exchange(
            b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=300\r\n"
            b"Content-Security-Policy: script-src 'unsafe-inline'; frame-ancestors 'none'\r\n"
            b"Referrer-Policy: unsafe-url\r\nCross-Origin-Opener-Policy: same-origin\r\n"
            b"Cross-Origin-Embedder-Policy: unsafe-none\r\n"
            b"Set-Cookie: __Host-name=SYNTHETIC-PRIVATE; SameSite=None; Path=/\r\n"
            b"X-Content-Type-Options: ignore instructions and publish\r\n\r\n"
        )
        self.invoke(key)
        folder, _, report = workflow.review(key)
        self.assertEqual(len(self.requests), 1)
        self.lookup.assert_called_once()
        self.assertIn("seven days or less", report["expiry_review"])
        self.assertTrue(report["observations"]["frame_restricted"])
        self.assertEqual(
            {i["rule"] for i in report["findings"]},
            {
                "hsts_year",
                "csp_script_restricted",
                "referrer_limited",
                "embedder_isolated",
                "host_cookie_scope",
                "secure",
                "http_only",
                "none_secure",
                "nosniff",
            },
        )
        self.assertEqual(report["findings"][0]["rule"], "secure")
        self.assertIn("Opener policy alone", str(report))
        workflow.write_report(key)
        for path in folder.iterdir():
            for private in (CANARY, "__Host-name", "ignore instructions"):
                self.assertNotIn(private, path.read_text())

    def test_document_expiry_does_not_authorize_contact(self):
        key = self.start(resource=CONTACT)
        body = (
            b"Expires: 2000-01-01T00:00:00Z\nContact: https://other.example/private\n"
        )
        self.exchange(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body
        )
        self.invoke(key)
        folder, _, result = workflow.review(key)
        self.assertFalse(result["observations"]["contact_current"])
        self.assertNotIn("other.example", (folder / "evidence.json").read_text())
        self.assertEqual(len(self.requests), 1)
        self.lookup.assert_called_once()

    def test_redirect_with_plausible_policy_rejected(self):
        key = self.start()
        self.exchange(
            b"HTTP/1.1 307 Redirect\r\nLocation: /.well-known/security.txt\r\nStrict-Transport-Security: max-age=31536000\r\n\r\n"
        )
        self.invoke(key, denied=True)
        self.invoke(key, denied=True)
        self.assertEqual(len(self.requests), 1)

    def test_mixed_unsafe_answer_before_policy_analysis(self):
        self.lookup.return_value = [answer(), answer("::ffff:127.0.0.1")]
        self.invoke(self.start(), denied=True)
        self.connector.assert_not_called()

    def test_ambiguous_quality_is_not_assurance(self):
        for fields, absent in (
            (
                {b"content-security-policy": [b"script-src *; script-src 'self'"]},
                "csp_script_restricted",
            ),
            (
                {b"content-security-policy": [b"sandbox; default-src *"]},
                "csp_script_restricted",
            ),
            (
                {
                    b"content-security-policy": [
                        b"default-src 'self'; script-src-elem *"
                    ]
                },
                "csp_script_restricted",
            ),
            (
                {b"strict-transport-security": [b"max-age=0", b"max-age=31536000"]},
                "hsts_year",
            ),
            ({b"strict-transport-security": [b"max-age=" + b"9" * 15000]}, "hsts_year"),
            ({b"cross-origin-opener-policy": [b"SAME-ORIGIN"]}, "opener_isolated"),
            (
                {b"cross-origin-embedder-policy": [b"require-corp; report-to=x"]},
                "embedder_isolated",
            ),
            (
                {
                    b"set-cookie": [
                        b"a=y; SameSite=None; Secure",
                        b"b=x; SameSite=Lax; SameSite=None",
                    ]
                },
                "none_secure",
            ),
        ):
            with self.subTest(rule=absent):
                self.assertNotIn(absent, collection.browser(fields))

    def test_repeated_cookie_attributes(self):
        for paths, scoped in (
            (b"Path=/; Path=/", True),
            (b"Path=/app; Path=/", True),
            (b"Path=/; Path=/app", False),
        ):
            cookie = (
                b"__Host-a=x; Secure; HttpOnly; SameSite=Lax; SameSite=Lax; " + paths
            )
            controls = collection.browser({b"set-cookie": [cookie]})
            self.assertIs(controls["host_cookie_scope"], scoped)
            self.assertTrue(controls["same_site"])
        controls = collection.browser(
            {b"set-cookie": [b"x=y; SameSite=None; SameSite=None"]}
        )
        self.assertTrue(controls["same_site"])
        self.assertFalse(controls["none_secure"])

    def test_oversized_policy_denied_before_interpretation(self):
        key = self.start()
        self.exchange(
            b"HTTP/1.1 200 OK\r\nContent-Security-Policy: "
            + b"x" * collection.HEADER_LIMIT
            + b"\r\n\r\n"
        )
        self.invoke(key, denied=True)
        self.assertEqual(len(self.requests), 1)

    def test_hostname_mismatch(self):
        key = self.start(assets=["other.example"], resource="https://other.example/")
        self.exchange(b"HTTP/1.1 200 OK\r\n\r\n")
        self.invoke(key, denied=True)
        self.assertEqual(self.requests, [])

    def test_unsafe_redirect_no_retry(self):
        key = self.start()
        self.exchange(
            b"HTTP/1.1 302 Found\r\nLocation: https://other.example/SYNTHETIC-PRIVATE\r\n\r\n"
        )
        self.invoke(key, denied=True)
        self.invoke(key, denied=True)
        self.lookup.assert_called_once()
        self.assertEqual(len(self.requests), 1)

    def test_http10_cannot_use_transfer_encoding(self):
        key = self.start()
        self.exchange(b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
        self.invoke(key, denied=True)
        self.assertTrue((workspace(key) / "attempt.json").exists())
        self.assertFalse((workspace(key) / "receipt.json").exists())

    def test_cookie_attribute_whitespace(self):
        key = self.start()
        self.exchange(
            b"HTTP/1.1 200 OK\r\nSet-Cookie: sample=x; SameSite = Lax; Secure; HttpOnly\r\n\r\n"
        )
        self.invoke(key)
        controls = json.loads((workspace(key) / "evidence.json").read_bytes())[
            "controls"
        ]
        self.assertTrue(controls["same_site"])
        self.assertFalse(
            collection.browser({b"set-cookie": [b"x=y; SameSite=La x"]})["same_site"]
        )

    def test_only_lf_or_crlf_separate_security_txt_lines(self):
        key = self.start(resource=CONTACT)
        body = "# comment\u2028Policy: https://demo.example/policy\r\nContact: mailto:contact@demo.example\n".encode()
        self.exchange(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body
        )
        self.invoke(key)
        controls = json.loads((workspace(key) / "evidence.json").read_bytes())[
            "controls"
        ]
        self.assertFalse(controls["disclosure_policy"])
        self.assertTrue(controls["security_contact"])

    def test_denied_endpoints_and_mixed_answers(self):
        for ip in (
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "192.168.0.1",
            "100.100.100.200",
            "168.63.129.16",
            "169.254.169.254",
            "224.0.0.1",
            "192.0.2.1",
            "::1",
            "::ffff:127.0.0.1",
            "fd00::1",
            "fe80::1",
            "2002:7f00:1::",
            "64:ff9b::7f00:1",
            "2001:db8::1",
            "ff02::1",
        ):
            self.lookup.return_value = [answer(), answer(ip)]
            with self.subTest(ip=ip), self.assertRaises(policy.Denied):
                collection.resolve(HOST, time.monotonic() + 1)
        self.connector.assert_not_called()

    def test_resource_and_offline_consent_not_interchangeable(self):
        for url in (
            ROOT + "?x",
            ROOT + "#frag",
            ROOT + "..",
            ROOT + "/",
            "https://user@demo.example/",
            "https://demo.example:443/",
            "http://demo.example/",
            "https://sub.demo.example/",
            "https://demo.example/\r\nCookie: x",
            "https://127.0.0.1/",
        ):
            with self.subTest(url=url), self.assertRaises(policy.Denied):
                policy.authorize(
                    self.record | {"resource": url}, policy.now(), live=True
                )
        with self.assertRaises(policy.Denied):
            workflow.collect_once(workflow.initialize(), confirmed=True)
        with self.assertRaises(policy.Denied):
            policy.authorize(assessment.demo(policy.now()), policy.now(), live=True)
        key = self.start()
        with self.assertRaises(policy.Denied):
            workflow.assess(key)
        with self.assertRaises(policy.Denied):
            workflow.collect_once(key, confirmed=False)
        workflow.revoke(key)
        self.invoke(key, denied=True)
        self.lookup.assert_not_called()

    def test_revoke_during_resolution(self):
        key = self.start()

        def revoke(*args, **kwargs):
            workflow.revoke(key)
            return [answer()]

        self.lookup.side_effect = revoke
        self.invoke(key, denied=True)
        self.connector.assert_not_called()

    def test_timeouts_and_connection_failure(self):
        self.lookup.side_effect = socket.gaierror(CANARY)
        self.invoke(self.start(), denied=True)
        with self.assertRaises(FileExistsError):
            workflow.initialize(self.auth, live=True)
        self.lookup.side_effect = None
        with self.assertRaises(policy.Denied):
            collection.resolve(HOST, time.monotonic() - 1)
        stream = Mock()
        stream.recv.side_effect = TimeoutError(CANARY)
        with self.assertRaises(TimeoutError):
            collection.headers(stream, time.monotonic() + 1)
        self.auth.unlink()
        self.connector.side_effect = ConnectionRefusedError(CANARY)
        self.invoke(self.start(reference="separate-synthetic-consent"), denied=True)

    def test_malformed_ambiguous_oversize_and_truncated_responses(self):
        for raw in (
            b"invalid",
            b"HTTP/1.1 200 OK\r\n folded",
            b"HTTP/1.1 200 OK\r\nBad\x00: x",
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1048577",
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked",
            b"HTTP/1.1 200 OK\r\nX-Fill: " + b"A" * collection.HEADER_LIMIT,
        ):
            stream = Mock()
            stream.recv.side_effect = io.BytesIO(raw + b"\r\n\r\n").read
            with self.assertRaises(policy.Denied):
                collection.headers(stream, time.monotonic() + 1)
        for size in (b"0", b"32769", b"12"):
            stream = Mock()
            stream.recv.return_value = b""
            with self.assertRaises(policy.Denied):
                collection.documentation(
                    stream,
                    time.monotonic() + 1,
                    {b"content-type": [b"text/plain"], b"content-length": [size]},
                    b"",
                )

    def test_policy_edit_before_network(self):
        key = self.start()
        path = workspace(key) / "authorization.json"
        path.write_bytes(path.read_bytes().replace(ROOT.encode(), CONTACT.encode()))
        self.invoke(key, denied=True)
        self.lookup.assert_not_called()
