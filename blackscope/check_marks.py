"""Short marks for the lines of a file, to find a place again after the file changed.

A mark says only whether two lines look the same. Quoted text, long words, what stands
after a word such as password, and the values of settings are left out before it is made,
and it is cut to 16 bits. So a mark never tells what a secret is.
"""

import re
from bisect import bisect_left
from collections import Counter
from zlib import crc32

from .crypto_analysis import MAX_SOURCE
from .weakness_code import language

MAX_LINES = 50_000
QUOTED = re.compile(rb"\"(?:[^\"\\]|\\.)*+\"?|'(?:[^'\\]|\\.)*+'?|`(?:[^`\\]|\\.)*+`?")
PRIVATE = re.compile(rb"(?i)pass|pwd|secret|token|credential|psk|api.?key")
LONG = re.compile(rb"[A-Za-z0-9+/=_-]{24,}+")
VALUE = re.compile(rb"[:=]")
EMPTY = 0


def _mark(line, code):
    line = QUOTED.sub(b"'", line)
    if not code and (value := VALUE.search(line)):
        line = line[: value.end()]
    if private := PRIVATE.search(line):
        line = line[: private.end()]
    line = b"".join(LONG.sub(b"~", line).split())
    return (crc32(line) & 0xFFFF or 1) if line else EMPTY


def marks(path, content):
    """Four characters for each line, or "" if the file is not made of lines."""
    if len(content) > MAX_SOURCE or b"\0" in content:
        return ""
    lines = content.split(b"\n")
    if len(lines) > MAX_LINES:
        return ""
    code = language(path, content[:4096]) is not None
    return "".join(f"{_mark(line, code):04x}" for line in lines)


def numbers(text):
    return [int(text[at : at + 4], 16) for at in range(0, len(text), 4)]


def _rising(pairs):
    """The longest part of the pairs in which the second number rises as well."""
    ends, chain = [], []
    for place, (_, new) in enumerate(pairs):
        at = bisect_left(ends, new, key=lambda end: pairs[end][1])
        chain.append(ends[at - 1] if at else None)
        ends[at : at + 1] = [place]
    result, place = [], ends[-1] if ends else None
    while place is not None:
        result.append(pairs[place])
        place = chain[place]
    return result[::-1]


def _anchors(old, new):
    """Two lines in a row that both versions have exactly once."""
    olds, news = [*zip(old, old[1:], strict=False)], [*zip(new, new[1:], strict=False)]
    seen, known = Counter(olds), Counter(news)
    place = {pair: at for at, pair in enumerate(news)}
    return _rising(
        [
            (at, place[pair])
            for at, pair in enumerate(olds)
            if seen[pair] == 1 and known[pair] == 1
        ]
    )


class Lines:
    """Where the lines of an older version of a file are in the newer one."""

    def __init__(self, old, new):
        self.old, self.new = numbers(old), numbers(new)
        old, new = self.old, self.new
        self.to = to = [None] * len(old)
        first, last = 0, 0
        shorter = min(len(old), len(new))
        while first < shorter and old[first] == new[first]:
            to[first] = first
            first += 1
        while last < shorter - first and old[-1 - last] == new[-1 - last]:
            last += 1
            to[-last] = len(new) - last
        at, there = first - 1, first - 1
        ends = len(old) - last, len(new) - last
        for a, b in _anchors(old[first : ends[0]], new[first : ends[1]]):
            a, b = a + first, b + first
            if a <= at or b <= there:
                continue
            back = 0
            while a - back > at and b - back > there and old[a - back] == new[b - back]:
                to[a - back] = b - back
                back += 1
            at, there = a, b
            while (
                at + 1 < ends[0]
                and there + 1 < ends[1]
                and old[at + 1] == new[there + 1]
            ):
                at, there = at + 1, there + 1
                to[at] = there
        self.back = {new: old for old, new in enumerate(to) if new is not None}

    def now(self, line):
        """(first, last) line where an old line is now. If it was changed, these are the
        lines that stand in its place, and first is behind last if there are none."""
        return self._place(line, self.to.__getitem__, len(self.old), len(self.new))

    def before(self, line):
        """The same for a new line, in the old version."""
        return self._place(line, self.back.get, len(self.new), len(self.old))

    @staticmethod
    def _place(line, find, count, others):
        at = min(max(line - 1, 0), count - 1)
        if (same := find(at)) is not None:
            return same + 1, same + 1
        above, below = at, at
        while above >= 0 and find(above) is None:
            above -= 1
        while below < count and find(below) is None:
            below += 1
        first = find(above) + 2 if above >= 0 else 1
        last = find(below) if below < count else others
        return first, last

    def kept(self, line):
        """Whether an old line is still there."""
        return 0 < line <= len(self.old) and self.to[line - 1] is not None

    def known(self, line):
        """Whether a new line was there before."""
        return line - 1 in self.back


def around(lines, line):
    """The marks of a line and of its two neighbors on each side."""
    return [
        lines[n] if 0 <= n < len(lines) else None for n in range(line - 3, line + 2)
    ]


def alike(one, two):
    """How much two files have in common, from 0 to 1. Empty lines do not count."""
    most = max(one.total(), two.total())
    return (one & two).total() / most if most else 0


def counted(text):
    count = Counter(numbers(text))
    del count[EMPTY]
    return count
