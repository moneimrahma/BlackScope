"""Single non-streaming chat completion over a private Linux Unix socket."""

import json
import os
import re
import socket
import stat
import struct
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from . import console
from .policy import Denied, encode, exact, require

TIMEOUT = 10
MAX_TOKENS = 64
MAX_HEADER = 4096
MAX_BODY = 8192


def _endpoint():
    directory = Path.home() / ".blackscope-inference"
    endpoint = directory / "chat.sock"
    require(directory.is_absolute() and directory.resolve(strict=True) == directory)
    for path, mode in (
        (directory, stat.S_IFDIR | 0o700),
        (endpoint, stat.S_IFSOCK | 0o600),
    ):
        info = path.lstat()
        require(info.st_uid == os.geteuid() and info.st_mode == mode)
    return str(endpoint)


def _request(projection):
    return packet(
        "Select the most useful explanation for this unverified "
        "hardening observation: impact (business relevance), "
        "condition (when it matters), or limits (missing evidence). "
        'Return only JSON {"rule":"<same rule>","choice":"<one choice>"}.',
        encode(projection).decode(),
        tokens=MAX_TOKENS,
        limit=1024,
    )


class TooLarge(Denied):
    """The request does not fit. It is never cut to fit."""


def packet(instruction, data, *, tokens, limit):
    """Return the complete request, so a caller can show it before sending."""
    body = encode(
        {
            "model": "local",
            "stream": False,
            "temperature": 0,
            "max_tokens": tokens,
            "messages": [
                {"role": "system", "content": instruction},
                {"role": "user", "content": data},
            ],
        }
    )
    if len(body) > limit:
        raise TooLarge("The local request is too large")
    return (
        b"POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\n"
        b"Content-Type: application/json\r\nConnection: close\r\n"
        + f"Content-Length: {len(body)}\r\n\r\n".encode()
        + body
    )


def _length(header):
    lines = header.split(b"\r\n")
    require(len(header) <= MAX_HEADER and lines[0] == b"HTTP/1.1 200 OK")
    fields = {}
    for line in lines[1:]:
        require(re.fullmatch(rb"[A-Za-z-]+: [ -~]+", line))
        name, value = line.lower().split(b": ", 1)
        require(name not in fields)
        fields[name] = value
    require(
        fields.keys()
        <= {b"date", b"server", b"connection", b"content-type", b"content-length"}
        and fields.get(b"content-type")
        in (b"application/json", b"application/json; charset=utf-8")
        and fields.get(b"connection", b"close") == b"close"
    )
    length = fields.get(b"content-length", b"")
    require(re.fullmatch(rb"[1-9][0-9]{0,3}", length) and int(length) <= MAX_BODY)
    return int(length)


class AuthorizationChanged(Denied):
    """Permission failure, never a provider failure."""


UNCHECKED = "The record could not be checked"


class Delivery:
    """Remember whether a request left, for every way a command can end."""

    def __init__(self):
        self.tried = self.sent = False

    def note(self):
        if self.sent:
            return (
                "The request was already sent to the local service, which may keep it"
            )
        return "Nothing was sent to the local service"

    def after(self, reason):
        """The reason for a refusal, then what had left by then."""
        return f"{reason}. {self.note()}"

    @contextmanager
    def told(self):
        """Add the note to a denial or an interruption after an attempt."""
        try:
            yield
        except KeyboardInterrupt:
            if self.tried:
                console.message(f"{self.note()}.")
            raise
        except (Denied, OSError, ValueError, RuntimeError, OverflowError) as error:
            if not self.tried:
                raise
            reason = str(error) if isinstance(error, Denied) else UNCHECKED
            raise Denied(self.after(reason)) from None


def _exchange(packet, current, seconds, delivery):
    require(sys.platform == "linux" and hasattr(socket, "SO_PEERCRED"))
    endpoint = _endpoint()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        deadline = time.monotonic() + seconds

        def budget():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            client.settimeout(remaining)

        budget()
        client.connect(endpoint)
        peer = client.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII")
        )
        require(struct.unpack("iII", peer)[1] == os.geteuid())
        try:
            current()
        except (Denied, OSError, ValueError, RuntimeError, OverflowError) as error:
            raise AuthorizationChanged(
                "Authorization unavailable before disclosure"
            ) from error
        budget()
        delivery.sent = True
        client.sendall(packet)
        response = bytearray()
        while True:
            budget()
            chunk = client.recv(4096)
            if not chunk:
                break
            response.extend(chunk)
            require(len(response) <= MAX_HEADER + 4 + MAX_BODY)
        header, separator, body = bytes(response).partition(b"\r\n\r\n")
        require(separator and len(body) == _length(header))
        return body


def complete(projection, current, delivery):
    return converse(
        _request(projection),
        current,
        delivery,
        seconds=TIMEOUT,
        characters=256,
        prompt_tokens=1024,
        tokens=MAX_TOKENS,
    )


def converse(packet, current, delivery, *, seconds, characters, prompt_tokens, tokens):
    """Send one request once. Return the message text and reported tokens."""
    delivery.tried = True

    def unique(pairs):
        record = dict(pairs)
        require(len(record) == len(pairs))
        return record

    data = json.loads(
        _exchange(packet, current, seconds, delivery).decode(), object_pairs_hook=unique
    )
    exact(data, ("id", "object", "created", "model", "choices", "usage"))
    require(
        data["object"] == "chat.completion"
        and data["model"] == "local"
        and type(data["created"]) is int
        and 0 <= data["created"] < 10**11
        and type(data["id"]) is str
        and re.fullmatch("[a-zA-Z0-9_-]{1,128}", data["id"])
        and type(data["choices"]) is list
        and len(data["choices"]) == 1
    )
    choice = data["choices"][0]
    exact(choice, ("index", "finish_reason", "message"))
    require(
        type(choice["index"]) is int
        and choice["index"] == 0
        and choice["finish_reason"] == "stop"
    )
    message = choice["message"]
    exact(message, ("role", "content"))
    require(
        message["role"] == "assistant"
        and type(message["content"]) is str
        and len(message["content"]) <= characters
    )
    usage = data["usage"]
    exact(usage, ("prompt_tokens", "completion_tokens", "total_tokens"))
    require(
        all(type(value) is int and value > 0 for value in usage.values())
        and usage["prompt_tokens"] <= prompt_tokens
        and usage["completion_tokens"] <= tokens
        and usage["total_tokens"] == usage["prompt_tokens"] + usage["completion_tokens"]
    )
    return message["content"], usage["total_tokens"]
