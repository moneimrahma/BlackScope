"""One-shot fictional application. Run only through the rehearsal supervisor."""

import ctypes
import errno
import os
import resource
import signal
import socket
import ssl
import sys
import termios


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
        request = bytearray()
        while not request.endswith(b"\r\n\r\n"):
            part = stream.recv(1024 - len(request))
            if not part:
                raise ValueError
            request.extend(part)
        if request != (
            b"GET / HTTP/1.1\r\nHost: demo.example\r\n"
            b"Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
        ):
            raise ValueError
        session = self.visit()
        page = self.page(session)
        headers = [
            "HTTP/1.1 200 OK",
            "Connection: close",
            "Content-Type: text/html; charset=utf-8",
            f"Content-Length: {len(page)}",
            "Cache-Control: no-store",
            "X-Content-Type-Options: nosniff",
            f"Set-Cookie: __Host-guest={session}; Path=/; Secure; HttpOnly"
            + ("; SameSite=Lax" if self.hardened else ""),
        ]
        if self.hardened:
            headers.extend(
                [
                    "Strict-Transport-Security: max-age=31536000",
                    "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'",
                    "Referrer-Policy: no-referrer",
                ]
            )
        stream.sendall(("\r\n".join(headers) + "\r\n\r\n").encode() + page)
        self.sign_out(session)


def serve():
    _, channel, certificate, key, profile = sys.argv
    if profile not in ("initial", "hardened"):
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
            Workshop(profile == "hardened").respond(stream)


if __name__ == "__main__":
    serve()
