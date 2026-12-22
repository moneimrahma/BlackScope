"""One explicitly authorized HTTPS response. No redirects, retries or sessions."""

import ipaddress
import queue
import re
import socket
import ssl
import threading
import time
from datetime import UTC, datetime

from . import stopping
from .markers import cookie_markers, expiry, policies
from .policy import Denied, authorize, now, require, stamp

TIMEOUT = 10
HEADER_LIMIT = 16384
BODY_LIMIT = 32768
BLOCKED = tuple(
    ipaddress.ip_network(network)
    for network in (
        "168.63.129.16/32",
        "192.0.0.0/24",
        "192.88.99.0/24",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "2001::/23",
        "2002::/16",
        "3fff::/20",
    )
)


def remaining(deadline):
    stopping.check()
    seconds = deadline - time.monotonic()
    require(seconds > 0, "HTTPS deadline exceeded")
    return seconds


def resolve(asset, deadline):
    answers = queue.Queue(maxsize=1)

    def lookup():
        try:
            result = socket.getaddrinfo(
                asset + ".", 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
            )
        except OSError:
            result = []
        answers.put(result)

    stopping.check()
    threading.Thread(target=lookup, daemon=True).start()
    try:
        result = answers.get(timeout=remaining(deadline))
    except queue.Empty:
        raise Denied("DNS deadline exceeded") from None
    require(0 < len(result) <= 32, "No bounded DNS result")
    candidates = []
    for family, _, _, _, address in result:
        require(family in (socket.AF_INET, socket.AF_INET6) and address[1] == 443)
        ip = ipaddress.ip_address(address[0])
        require(
            ip.is_global
            and not ip.is_multicast
            and not ip.is_reserved
            and not any(ip in block for block in BLOCKED),
            "Nonpublic destination denied",
        )
        if family == socket.AF_INET:
            require(ip.version == 4)
            candidates.append(str(ip))
        else:
            require(
                ip.version == 6
                and ip.ipv4_mapped is None
                and not ip.is_site_local
                and not ip.scope_id
                and not address[3],
                "Unsafe IPv6 answer",
            )
    require(candidates, "A public IPv4 destination is required")
    return candidates[0]


def tls_context():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.hostname_checks_common_name = False
    context.load_verify_locations(cafile="/etc/ssl/certs/ca-certificates.crt")
    return context


def receive(stream, deadline, size):
    stream.settimeout(remaining(deadline))
    data = stream.recv(size)
    stopping.check()
    require(data, "Truncated HTTPS response")
    return data


def headers(stream, deadline):
    buffer = bytearray()
    while b"\r\n\r\n" not in buffer:
        require(len(buffer) < HEADER_LIMIT, "Response headers too large")
        buffer.extend(receive(stream, deadline, min(4096, HEADER_LIMIT - len(buffer))))
    head, _, body = bytes(buffer).partition(b"\r\n\r\n")
    status, *lines = head.split(b"\r\n")
    require(
        re.fullmatch(rb"HTTP/1\.[01] 200 [ -~]*", status),
        "Expected HTTP 200; redirects and errors denied",
    )
    require(len(lines) <= 100, "Too many response headers")
    fields = {}
    for line in lines:
        require(
            re.fullmatch(rb"[!#$%&'*+.^_`|~A-Za-z0-9-]+:[\t -~]*", line),
            "Malformed response header",
        )
        name, value = line.split(b":", 1)
        fields.setdefault(name.lower(), []).append(value.strip())
    for name in (
        b"content-length",
        b"content-type",
        b"content-encoding",
        b"transfer-encoding",
    ):
        require(len(fields.get(name, [])) <= 1, "Ambiguous response metadata")
    require(
        b"transfer-encoding" not in fields
        or (
            status.startswith(b"HTTP/1.1 ")
            and b"content-length" not in fields
            and fields[b"transfer-encoding"][0].lower() == b"chunked"
        ),
        "Ambiguous response framing",
    )
    if b"content-length" in fields:
        require(re.fullmatch(rb"[0-9]{1,12}", fields[b"content-length"][0]))
        require(
            int(fields[b"content-length"][0]) <= 1048576, "Declared response too large"
        )
    return fields, body


def documentation(stream, deadline, fields, body):
    require(
        fields.get(b"content-type", [b""])[0].split(b";")[0].strip().lower()
        == b"text/plain"
        and b"content-length" in fields
        and b"transfer-encoding" not in fields
        and fields.get(b"content-encoding", [b"identity"]) == [b"identity"],
        "Expected length-delimited plain security.txt",
    )
    size = int(fields[b"content-length"][0])
    require(len(body) <= size <= BODY_LIMIT and size > 0, "Invalid security.txt size")
    data = bytearray(body)
    while len(data) < size:
        data.extend(receive(stream, deadline, size - len(data)))
    lines = re.split(r"\r?\n", data.decode("utf-8"))
    return {
        **expiry(lines, now()),
        "security_contact": any(
            re.fullmatch(r"Contact:[ \t]+(?:mailto:|https://)\S+", line, re.I)
            for line in lines
        ),
        "disclosure_policy": any(
            re.fullmatch(r"Policy:[ \t]+https://\S+", line, re.I) for line in lines
        ),
    }


def browser(fields):
    controls = {
        **policies(fields),
        "hsts": any(value for value in fields.get(b"strict-transport-security", [])),
        "csp": any(value for value in fields.get(b"content-security-policy", [])),
        "referrer_policy": any(value for value in fields.get(b"referrer-policy", [])),
        "frame_protection": any(fields.get(b"x-frame-options", []))
        or any(
            re.search(rb"(?:^|;)\s*frame-ancestors\s+\S", value, re.I)
            for value in fields.get(b"content-security-policy", [])
        ),
    }
    cookies = []
    for value in fields.get(b"set-cookie", []):
        pair, *flags = value.split(b";")
        require(b"=" in pair and pair.split(b"=", 1)[0].strip(), "Malformed Set-Cookie")
        cookies.append(
            (
                pair.partition(b"=")[0].strip().lower(),
                [
                    b"=".join(part.strip().lower() for part in flag.split(b"=", 1))
                    for flag in flags
                ],
            )
        )
    if cookies:
        controls.update(cookie_markers(cookies))
    return controls


def collect(record, current):
    authorize(record, now(), live=True)
    asset = record["assets"][0]
    path = record["resource"].removeprefix(f"https://{asset}")
    deadline = time.monotonic() + TIMEOUT
    current()
    address = resolve(asset, deadline)
    current()
    context = tls_context()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
        current()
        raw.settimeout(remaining(deadline))
        authorize(record, now(), live=True)
        stopping.check()
        raw.connect((address, 443))
        require(raw.getpeername() == (address, 443), "Peer did not match resolved IP")
        current()
        raw.settimeout(remaining(deadline))
        with context.wrap_socket(raw, server_hostname=asset) as stream:
            version = stream.version()
            require(version in ("TLSv1.2", "TLSv1.3"))
            expiry = datetime.fromtimestamp(
                ssl.cert_time_to_seconds(stream.getpeercert()["notAfter"]), UTC
            )
            request = (
                f"GET {path} HTTP/1.1\r\nHost: {asset}\r\n"
                "Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
            )
            current()
            stream.settimeout(remaining(deadline))
            authorize(record, now(), live=True)
            stopping.check()
            stream.sendall(request.encode("ascii"))
            fields, body = headers(stream, deadline)
            controls = {"https": True, "tls_modern": True, "certificate_valid": True}
            controls.update(
                browser(fields)
                if path == "/"
                else documentation(stream, deadline, fields, body)
            )
            remaining(deadline)
            return controls, {"protocol": version, "certificate_expires": stamp(expiry)}
