"""One-shot fictional application. Run only through the rehearsal supervisor."""

import ctypes
import errno
import os
import re
import resource
import signal
import socket
import ssl
import sys
import termios
from contextlib import suppress


def confine():
    """Linux x86-64 seccomp: memory, time, entropy, existing FD I/O and exit."""
    if sys.platform != "linux" or os.uname().machine != "x86_64" or sys.maxsize < 2**32:
        raise RuntimeError
    for kind, limit in (
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_FSIZE, 0),
        (resource.RLIMIT_AS, 128 << 20),
        (resource.RLIMIT_NOFILE, 16),
        (resource.RLIMIT_CPU, 3),
    ):
        resource.setrlimit(kind, (limit, limit))
    signal.alarm(8)

    class Instruction(ctypes.Structure):
        _fields_ = [
            ("code", ctypes.c_ushort),
            ("yes", ctypes.c_ubyte),
            ("no", ctypes.c_ubyte),
            ("value", ctypes.c_uint32),
        ]

    class Program(ctypes.Structure):
        _fields_ = [
            ("length", ctypes.c_ushort),
            ("instructions", ctypes.POINTER(Instruction)),
        ]

    load, equal, ret = 0x20, 0x15, 0x06
    allow, deny, kill = 0x7FFF0000, 0x50000 | errno.EPERM, 0x80000000
    rules = [
        (load, 0, 0, 4),
        (equal, 1, 0, 0xC000003E),
        (ret, 0, 0, kill),
        (load, 0, 0, 0),
    ]
    io = (0, 1, 3)
    memory = (9, 10, 11, 12, 25, 28)
    runtime = (15, 39, 60, 202, 228, 231, 318)
    for syscall in (*io, *memory, *runtime):
        rules.extend([(equal, 0, 1, syscall), (ret, 0, 0, allow)])
    ioctl, second_argument = 16, 24
    rules.extend(
        [
            (equal, 0, 3, ioctl),
            (load, 0, 0, second_argument),
            (equal, 0, 1, termios.FIONBIO),
            (ret, 0, 0, allow),
            (ret, 0, 0, deny),
        ]
    )
    instructions = (Instruction * len(rules))(*rules)
    program = Program(len(rules), instructions)
    prctl = ctypes.CDLL(None).prctl
    no_new_privs, set_seccomp, filter_mode = 38, 22, 2
    if prctl(no_new_privs, 1, 0, 0, 0) or prctl(
        set_seccomp, filter_mode, ctypes.byref(program), 0, 0
    ):
        raise RuntimeError
    for probe in (lambda: os.open("/", os.O_RDONLY), socket.socket):
        try:
            probe()
        except PermissionError as error:
            if error.errno == errno.EPERM:
                continue
        raise RuntimeError


def read_request(stream):
    request = bytearray()
    while not request.endswith(b"\r\n\r\n"):
        if len(request) >= 1024:
            raise ValueError
        part = stream.recv(1024 - len(request))
        if not part:
            raise ValueError
        request.extend(part)
    return request


class Workshop:
    customers = {"ivy": "Sample order A", "reed": "Sample order B"}
    policy = "Report concerns privately to safety@demo.example. No testing authorized."

    def __init__(self, hardened):
        self.hardened = hardened
        self.sessions = {}
        self.invites = {os.urandom(16): name for name in self.customers}
        self.sharing = set()

    def visit(self, invite=None):
        account = None if invite is None else self.invites.pop(invite)
        session = os.urandom(16).hex()
        self.sessions[session] = account
        return session

    def set_sharing(self, session, enabled):
        account = self.sessions[session]
        if account is None or type(enabled) is not bool:
            raise ValueError
        if enabled:
            self.sharing.add(account)
        else:
            self.sharing.discard(account)

    def sign_out(self, session):
        del self.sessions[session]

    def page(self, session):
        account = self.sessions[session]
        if account is None:
            content = "<h2>Guest</h2><p>Sign-in by single-use invitation only.</p>"
        else:
            content = f"<h2>{account}</h2><p>{self.customers[account]}</p>"
        setting = "on" if account in self.sharing else "off"
        return (
            "<!doctype html><title>Paper Workshop</title><h1>Paper Workshop</h1>"
            f"{content}<p>Sharing: {setting}. Session data discarded at shutdown.</p>"
            f"<h2>Security policy</h2><p>{self.policy}</p>"
        ).encode()

    def respond(self, stream):
        if read_request(stream) != (
            b"GET / HTTP/1.1\r\nHost: demo.example\r\n"
            b"Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
        ):
            raise ValueError
        session = self.visit()
        cookie = f"__Host-guest={session}; Path=/; Secure; HttpOnly"
        if self.hardened:
            cookie += "; SameSite=Lax"
        self.send(stream, "200 OK", self.page(session), cookie, True)
        self.sign_out(session)

    def send(self, stream, status, page, cookie, close):
        headers = [
            f"HTTP/1.1 {status}",
            "Connection: close" if close else "Connection: keep-alive",
            "Content-Type: text/html; charset=utf-8",
            f"Content-Length: {len(page)}",
            "Cache-Control: no-store",
            "X-Content-Type-Options: nosniff",
        ]
        if cookie:
            headers.append(f"Set-Cookie: {cookie}")
        if status == "401 Unauthorized":
            headers.append('WWW-Authenticate: Invitation realm="Paper Workshop"')
        if self.hardened:
            headers.extend(
                [
                    "Strict-Transport-Security: max-age=31536000",
                    "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'",
                    "Referrer-Policy: no-referrer",
                ]
            )
        stream.sendall(("\r\n".join(headers) + "\r\n\r\n").encode() + page)


class MemberWorkshop(Workshop):
    customers = {**Workshop.customers, "fern": "Sample order C"}
    tenants = {"ivy": "pine", "reed": "oak", "fern": "pine"}
    stewards = {"ivy", "reed"}
    limit = 24
    request = re.compile(
        rb"(POST /sign-in|GET /orders/(?:ivy|reed|fern)|GET /summary/(?:pine|oak)"
        rb"|POST /sharing/(?:on|off)|POST /sign-out) HTTP/1.1\r\n"
        rb"Host: demo\.example\r\nOrigin: https://demo\.example\r\n"
        rb"(?:Authorization: Invitation ([0-9a-f]{32})\r\n"
        rb"|Cookie: __Host-member=([0-9a-f]{32})\r\n)?"
        rb"Content-Length: 0\r\nConnection: (close|keep-alive)\r\n\r\n"
    )
    attributes = "; Path=/; Secure; HttpOnly; SameSite=Strict"

    def dispatch(self, route, invite, token):
        unauthorized = ("401 Unauthorized", b"Sign-in required", None)
        forbidden = ("403 Forbidden", b"Access denied", None)
        if route == "POST /sign-in":
            if not invite:
                return unauthorized
            try:
                session = self.visit(bytes.fromhex(invite))
            except KeyError:
                return unauthorized
            return "200 OK", b"Signed in", f"__Host-member={session}{self.attributes}"

        account = self.sessions.get(token)
        if not account:
            return unauthorized
        if route == "POST /sign-out":
            self.sign_out(token)
            return (
                "200 OK",
                b"Signed out",
                f"__Host-member=; Max-Age=0{self.attributes}",
            )
        if route.startswith("GET /summary/"):
            tenant = self.tenants[account]
            if account not in self.stewards or route != f"GET /summary/{tenant}":
                return forbidden
            count = list(self.tenants.values()).count(tenant)
            return "200 OK", f"{tenant}: {count} orders".encode(), None
        if route in ("POST /sharing/on", "POST /sharing/off"):
            self.set_sharing(token, route == "POST /sharing/on")
        elif route != f"GET /orders/{account}":
            return forbidden
        return "200 OK", self.page(token), None

    def respond(self, stream):
        stream.sendall(b"".join(self.invites))
        for index in range(self.limit):
            match = self.request.fullmatch(read_request(stream))
            if not match:
                raise ValueError
            route, invite, token, connection = (
                value.decode("ascii") if value else None for value in match.groups()
            )
            close = connection == "close" or index + 1 == self.limit
            self.send(stream, *self.dispatch(route, invite, token), close)
            if close:
                return


def serve():
    _, channel, certificate, key, profile = sys.argv
    if profile not in ("initial", "hardened", "lifecycle"):
        raise ValueError
    with socket.socket(fileno=int(channel)) as raw:
        if raw.family != socket.AF_UNIX or raw.getpeername() or raw.getsockname():
            raise ValueError
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(
            f"/proc/self/fd/{int(certificate)}", f"/proc/self/fd/{int(key)}"
        )
        os.close(int(certificate))
        os.close(int(key))
        with context.wrap_socket(
            raw, server_side=True, do_handshake_on_connect=False
        ) as stream:
            confine()
            stream.do_handshake()
            if profile == "lifecycle":
                MemberWorkshop(True).respond(stream)
            else:
                Workshop(profile == "hardened").respond(stream)
            with suppress(OSError):  # The client may leave first.
                stream.unwrap()


if __name__ == "__main__":
    serve()
