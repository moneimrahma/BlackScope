"""First-party conformance on the private Paper Workshop worker only."""

import socket
import subprocess
import unittest
from contextlib import contextmanager
from enum import Enum
from http.client import HTTPResponse
from unittest.mock import patch

from blackscope import policy, rehearsal
from tests.systems import complete


class Action(Enum):
    LOGIN = "POST /sign-in"
    IVY = "GET /orders/ivy"
    REED = "GET /orders/reed"
    FERN = "GET /orders/fern"
    PINE = "GET /summary/pine"
    OAK = "GET /summary/oak"
    ENABLE = "POST /sharing/on"
    DISABLE = "POST /sharing/off"
    LOGOUT = "POST /sign-out"


@complete
class WorkshopTests(unittest.TestCase):
    @contextmanager
    def workshop(self):
        with (
            rehearsal._channel(True, lifecycle=True) as (client, trust),
            trust.wrap_socket(
                client, server_hostname="demo.example", suppress_ragged_eofs=False
            ) as stream,
        ):
            self.assertEqual(stream.family, socket.AF_UNIX)
            self.assertEqual(stream.getpeername(), "")
            self.stream = stream
            with stream.makefile("rb") as bootstrap:
                invitations = bootstrap.read(48)
                self.assertEqual(len(invitations), 48)
            self.ivy, self.reed, self.fern = (
                invitations[i : i + 16].hex() for i in range(0, 48, 16)
            )
            yield
            self.assertFalse(stream.recv(1))

    def check(self, action, identity=None, status=200, *, close=False, at_limit=False):
        self.assertIsInstance(action, Action)
        connection = "close" if close else "keep-alive"
        auth = ""
        if identity:
            self.assertTrue(len(identity) == 32 and identity.isalnum())
            if action == Action.LOGIN:
                auth = f"Authorization: Invitation {identity}\r\n"
            else:
                auth = f"Cookie: __Host-member={identity}\r\n"
        self.stream.sendall(
            (
                f"{action.value} HTTP/1.1\r\nHost: demo.example\r\n"
                f"Origin: https://demo.example\r\n{auth}"
                f"Content-Length: 0\r\nConnection: {connection}\r\n\r\n"
            ).encode("ascii")
        )
        with HTTPResponse(self.stream) as response:
            response.begin()
            self.assertEqual(response.status, status)
            self.assertEqual(response.getheader("Cache-Control"), "no-store")
            self.assertEqual(
                response.getheader("Connection"), "close" if at_limit else connection
            )
            self.assertTrue(0 < response.length < 1024)
            body = response.read()
            cookie = response.getheader("Set-Cookie")
            if status == 200 and action == Action.LOGIN:
                self.assertEqual(body, b"Signed in")
                value, _, flags = cookie.partition("; ")
                self.assertEqual(flags, "Path=/; Secure; HttpOnly; SameSite=Strict")
                self.assertTrue(value.startswith("__Host-member="))
                return value.split("=")[1]
            if status == 200 and action == Action.LOGOUT:
                self.assertEqual(body, b"Signed out")
                self.assertTrue(
                    cookie
                    == "__Host-member=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Strict"
                )
            else:
                self.assertIsNone(cookie)
            if status == 401:
                self.assertEqual(body, b"Sign-in required")
            if status == 403:
                self.assertEqual(body, b"Access denied")
            return body

    def test_records_and_permissions(self):
        with self.workshop():
            self.check(Action.IVY, status=401)
            ivy = self.check(Action.LOGIN, self.ivy)
            reed = self.check(Action.LOGIN, self.reed)
            fern = self.check(Action.LOGIN, self.fern)
            self.assertEqual(len({ivy, reed, fern}), 3)
            for action, token, order in (
                (Action.IVY, ivy, b"A"),
                (Action.REED, reed, b"B"),
                (Action.FERN, fern, b"C"),
            ):
                page = self.check(action, token)
                self.assertIn(b"Sample order " + order, page)
                self.assertEqual(page.count(b"Sample order"), 1)
                self.assertIn(b"Sharing: off", page)
            self.check(Action.FERN, ivy, 403)
            self.check(Action.REED, ivy, 403)
            self.assertEqual(self.check(Action.PINE, ivy), b"pine: 2 orders")
            self.assertEqual(self.check(Action.OAK, reed), b"oak: 1 orders")
            self.check(Action.PINE, fern, 403)
            self.check(Action.OAK, ivy, 403, close=True)

    def test_sign_in_privacy_and_sign_out(self):
        with self.workshop():
            self.check(Action.ENABLE, status=401)
            ivy = self.check(Action.LOGIN, self.ivy)
            self.assertTrue(ivy != self.ivy)
            self.check(Action.LOGIN, self.ivy, 401)
            fern = self.check(Action.LOGIN, self.fern)
            self.assertIn(b"Sharing: on", self.check(Action.ENABLE, ivy))
            self.assertIn(b"Sharing: on", self.check(Action.IVY, ivy))
            self.assertIn(b"Sharing: off", self.check(Action.FERN, fern))
            self.assertIn(b"Sharing: off", self.check(Action.DISABLE, ivy))
            self.assertIn(b"Sharing: off", self.check(Action.IVY, ivy))
            self.check(Action.LOGOUT, ivy)
            self.check(Action.IVY, ivy, 401)
            self.check(Action.ENABLE, ivy, 401)
            self.assertIn(b"Sample order C", self.check(Action.FERN, fern, close=True))

    def test_request_limit_and_new_worker(self):
        with self.workshop():
            old = self.check(Action.LOGIN, self.ivy)
            for _ in range(22):
                self.check(Action.IVY, old)
            self.check(Action.IVY, old, at_limit=True)
        with self.workshop():
            self.check(Action.IVY, old, 401, close=True)

    def test_interrupted_session_reaped(self):
        children = []
        launch = subprocess.Popen

        def track(*args, **kwargs):
            children.append(launch(*args, **kwargs))
            return children[-1]

        with patch.object(subprocess, "Popen", track), self.assertRaises(policy.Denied):
            with self.workshop():
                self.check(Action.LOGIN, self.ivy)
                raise InterruptedError
        self.assertEqual(len(children), 2)
        self.assertTrue(all(child.returncode is not None for child in children))
        self.assertEqual(self.stream.fileno(), -1)

    def test_requires_hardened_profile_and_exact_framing(self):
        with self.assertRaises(policy.Denied):
            with rehearsal._channel(False, lifecycle=True):
                self.fail()
        with self.assertRaises(policy.Denied):
            with self.workshop():
                self.stream.sendall(
                    b"POST /sharing/on HTTP/1.1\r\nHost: demo.example\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                )
