"""Read the files of one directory without following links or trusting their names.

Every file ends up in exactly one place: examined, partly examined or skipped with a
reason. Folders and files are opened one step at a time from an open parent folder, so
that a name which turns into a link during the scan leads nowhere.
"""

import os
import re
import stat
import time
import unicodedata
from collections import Counter

from . import crypto_registry, stopping
from .crypto_analysis import MAX_SOURCE as MAX_SOURCE
from .crypto_analysis import UNSUPPORTED

HEAD = 4096
MAX_FILES = 200_000
MAX_FOLDERS = 64
MAX_LEVELS = 200
MAX_PATH = 1000
MAX_SECONDS = 900
MAX_LISTED = 2000
MAX_LISTED_OTHER = 200
OTHER = "not-code-or-settings"
# Left out on purpose, because it is not code or settings that people of this project
# write. Every other reason means that something was not read that belongs to it.
ON_PURPOSE = {
    OTHER,
    "dependency-folder",
    "version-control",
    "cache-folder",
    "private-records",
    "generated",
    "minified",
    "binary",
    "symbolic-link",
    "special-file",
}
FOLDERS = {
    **dict.fromkeys(
        (
            *("node_modules", "bower_components", "jspm_packages", "vendor"),
            *("vendored", "_vendor", "third_party", "third-party", "thirdparty"),
            *("site-packages", "dist-packages", "__pypackages__", "Godeps", "Pods"),
            *(".venv", "venv", "virtualenv", ".tox", ".nox", ".eggs", ".m2"),
        ),
        "dependency-folder",
    ),
    **dict.fromkeys((".git", ".hg", ".svn", ".bzr"), "version-control"),
    **dict.fromkeys(
        (
            *("__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache"),
            *(".gradle", ".next", ".nuxt", ".cache", ".parcel-cache", ".turbo"),
        ),
        "cache-folder",
    ),
}
LANGUAGES = frozenset(
    "c h cc cpp cxx hh hpp hxx m mm cs vb fs fsx rs rb erb php phtml swift kt kts scala "
    "sc groovy gradle clj cljs ex exs erl hrl hs lhs ml mli lua pl pm t r jl dart zig nim "
    "d pas ada adb ads f f90 f95 for cob cbl asm s sol vy move cairo sh bash zsh fish ps1 "
    "psm1 bat cmd awk tcl sql vue svelte astro coffee elm ipynb pyx pxd proto tf hcl "
    "wat properties cu cl v sv vhd vhdl abap apex cls trigger jsp jspx asp aspx cfm".split()
)
MINIFIED = re.compile(r"(?i).*(?:[.-]min|\.bundle|\.chunk)\.[cm]?js")
GENERATED = re.compile(
    rb"(?i)[ \t]*(?:#|//|/?\*+|<!--|--|\"\"\"|''')?.{0,200}?"
    rb"(?:@generated\b|\bgenerated\b.{0,200}\bdo not (?:edit|modify)\b|"
    rb"\bdo not (?:edit|modify)\b.{0,200}\bgenerated\b|"
    rb"\b(?:auto-?generated|automatically generated) (?:by|from|file|code)\b)"
)
COMMENT = (b"#", b"//", b"/*", b"*", b"<!--", b'"""', b"'''")
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def shown(text):
    """A name with every character that could act on a terminal or hide written out."""
    if text.isascii() and text.isprintable() and "\\" not in text:
        return text
    parts = []
    for char in text:
        code = ord(char)
        if char == "\\":
            parts.append("\\\\")
        elif code < 0x7F and char.isprintable():
            parts.append(char)
        elif code < 0x100 and not char.isprintable():
            parts.append(f"\\x{code:02x}")
        elif char.isprintable() and unicodedata.category(char) not in (
            "Lm",
            "Mn",
            "Me",
        ):
            parts.append(char)
        else:
            parts.append(f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}")
    return "".join(parts)


def generated(content):
    """Whether a comment near the top says that a program wrote this file."""
    lines = content[:HEAD].split(b"\n")[:30]
    return any(
        line.lstrip().startswith(COMMENT) and GENERATED.match(line) for line in lines
    )


def minified(path, content):
    if MINIFIED.fullmatch(path):
        return True
    if not path.lower().endswith((".js", ".mjs", ".cjs")) or len(content) < 5000:
        return False
    return len(content) / (content.count(b"\n") + 1) > 400


def _same(info):
    return info.st_ino, info.st_dev, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _utf8(content):
    """UTF-16, as some Windows programs write it, becomes UTF-8."""
    if content[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return content.decode("utf-16", "replace").encode("utf-8", "replace")
    return content


class Changed(Exception):
    """The file was written to while it was read."""


class Walk:
    """One pass over a directory. Results are counted here as they come."""

    def __init__(self, root, private=None, registry=crypto_registry):
        self.root = root
        self.registry = registry
        # Such code runs like any other, and anybody can write that comment.
        self.reads_generated = getattr(registry, "GENERATED", False)
        self.private = private
        self.found = self.examined = self.partly = self.total = 0
        self.waiting = 0  # Files that were handed out and are counted later.
        self.counts = Counter()
        self.entries = []
        self.not_listed = self.others = 0
        self.ended = True
        self.stop = None
        self.deadline = time.monotonic() + MAX_SECONDS

    @property
    def complete(self):
        """Whether all code and settings of the project were read to their end."""
        return self.ended and not self.partly and self.counts.keys() <= ON_PURPOSE

    def skip(self, path, reason, files=1):
        self.found += files
        self.counts[reason] += files
        limit = MAX_LISTED_OTHER if reason == OTHER else MAX_LISTED
        listed = self.others if reason == OTHER else len(self.entries) - self.others
        if listed >= limit:
            self.not_listed += 1
            return
        self.others += reason == OTHER
        if len(path) > MAX_PATH:
            path = path[:MAX_PATH] + "..."
        self.entries.append({"path": path, "reason": reason, "files": files})

    def partial(self, path, reason):
        """Part of the file was examined. It is listed, but not counted as skipped."""
        self.found += 1
        self.partly += 1
        if len(self.entries) - self.others >= MAX_LISTED:
            self.not_listed += 1
            return
        self.entries.append({"path": path, "reason": reason, "files": 1})

    def add(self, left_out):
        """Count what was already left out before this walk, in the same form."""
        self.counts.update(left_out["counts"])
        self.found += sum(left_out["counts"].values())
        self.entries += left_out["entries"]
        self.not_listed += left_out["not_listed"]

    def limit(self, reason):
        """From here on files are only counted, with this reason."""
        self.ended = False
        self.stop = self.stop or reason

    def files(self):
        """Yield (path, analyzer, content) in a fixed order."""
        fd = os.open(self.root, DIRECTORY)
        try:
            yield from self._folder(fd, "", 0)
        finally:
            os.close(fd)

    def _names(self, fd):
        found = []
        with os.scandir(fd) as entries:
            for entry in entries:
                found.append((entry.name, entry))
                if self.found + self.waiting + len(found) > MAX_FILES:
                    self.limit("file-limit")
                    break
        return sorted(found, key=lambda pair: pair[0])

    def _folder(self, fd, prefix, depth):
        try:
            names = self._names(fd)
        except OSError:
            self.skip(prefix.rstrip("/") or ".", "unreadable")
            return
        if prefix and any(name == "pyvenv.cfg" for name, _ in names):
            self.skip(prefix.rstrip("/"), "dependency-folder", self._count(fd))
            return
        for name, entry in names:
            stopping.check()
            if self.found + self.waiting >= MAX_FILES:
                self.limit("file-limit")
                self.skip(prefix + shown(name), "file-limit")
                return
            path = prefix + shown(name)
            try:
                if len(path) > MAX_PATH:
                    self.ended = False
                    self.skip(path, "too-deep")
                elif entry.is_symlink():
                    self.skip(path, "symbolic-link")
                elif entry.is_dir(follow_symlinks=False):
                    yield from self._enter(fd, name, path, depth)
                elif not entry.is_file(follow_symlinks=False):
                    self.skip(path, "special-file")
                elif self.stop or time.monotonic() > self.deadline:
                    self.limit("time-limit")
                    self.skip(path, self.stop)
                else:
                    yield from self._file(fd, name, path)
            except OSError:
                self.skip(path, "unreadable")

    def _enter(self, parent, name, path, depth):
        fd = os.open(name, DIRECTORY, dir_fd=parent)
        try:
            reason = FOLDERS.get(name)
            if self.private and os.path.samestat(os.fstat(fd), self.private):
                reason = "private-records"
            elif not reason and depth + 1 >= MAX_FOLDERS:
                reason = "too-deep"
                self.ended = False
            if reason:
                self.skip(path, reason, self._count(fd))
            else:
                yield from self._folder(fd, path + "/", depth + 1)
        finally:
            os.close(fd)

    def _count(self, start):
        """Count files below a folder by name only. No file is opened.

        One folder is open at each level, however many lie side by side.
        """
        total, levels = 0, []

        def enter(name, parent):
            fd = os.open(name, DIRECTORY, dir_fd=parent)
            try:
                levels.append((fd, os.scandir(fd)))
            except OSError:
                os.close(fd)

        def leave():
            fd, entries = levels.pop()
            entries.close()
            os.close(fd)

        try:
            enter(".", start)
            while levels and self.found + self.waiting + total < MAX_FILES:
                stopping.check()
                fd, entries = levels[-1]
                try:
                    entry = next(entries, None)
                    if entry is None:
                        leave()
                    elif not entry.is_dir(follow_symlinks=False):
                        total += 1
                    elif len(levels) < MAX_LEVELS:
                        enter(entry.name, fd)
                    else:
                        self.ended = False
                except OSError:
                    continue
        except OSError:
            return total
        finally:
            while levels:
                leave()
        return total

    def _read(self, fd, name, path):
        """Return the analyzer and the content, or a reason to skip the file."""
        handle = os.open(name, FILE, dir_fd=fd)
        with os.fdopen(handle, "rb", buffering=0) as stream:
            before = os.fstat(handle)
            if not stat.S_ISREG(before.st_mode):
                return None, "special-file"
            head = stream.read(HEAD)
            analyzer = self.registry.choose(path, _utf8(head))
            if analyzer is None:
                suffix = path.rpartition("/")[2].lower().rpartition(".")
                known = suffix[1] and suffix[2] in LANGUAGES
                return None, UNSUPPORTED if known else OTHER
            if before.st_size > self.registry.largest(path, analyzer):
                return None, "too-large"
            parts = [head]
            while (size := sum(map(len, parts))) <= before.st_size and parts[-1]:
                parts.append(stream.read(before.st_size - size + 1))
            content = b"".join(parts)
            if (
                _same(before) != _same(os.fstat(handle))
                or len(content) != before.st_size
            ):
                raise Changed
        return analyzer, content

    def _file(self, fd, name, path):
        for _ in range(2):
            try:
                analyzer, content = self._read(fd, name, path)
                break
            except Changed:
                continue
        else:
            self.skip(path, "changed-during-scan")
            return
        if analyzer is None:
            self.skip(path, content)
            return
        content = _utf8(content)
        if not self.registry.raw(path, analyzer):
            if b"\0" in content:
                self.skip(path, "binary")
                return
            if minified(path, content):
                self.skip(path, "minified")
                return
            if generated(content) and not self.reads_generated:
                self.skip(path, "generated")
                return
        yield path, analyzer, content.removeprefix(b"\xef\xbb\xbf")
