"""Copy one GitHub repository for a scan, without checking it out.

git only downloads and reads objects, into a folder without the repository's settings.
BlackScope writes the files itself. So attributes, filters, hooks, submodules, links and
settings in the repository are data that nothing acts on.
"""

import errno
import os
import re
import shutil
import tempfile
from collections import Counter
from contextlib import closing
from pathlib import Path

from . import programs, stopping, weakness_registry
from .crypto_walk import shown
from .policy import Denied, require

HOST = "https://github.com/"
OWNER = "[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})"
NAME = "[A-Za-z0-9._-]{1,100}"
ADDRESS = re.compile(f"https://github[.]com/({OWNER})/({NAME})/?")
REMOTE = re.compile(r"[^/]*://|[^/]*@[^/]*:|(?i:git|ssh|https?|file|ext):")
BRANCH = re.compile("[A-Za-z0-9_][A-Za-z0-9_.+#=@%,/-]{0,199}")
COMMIT = re.compile("[0-9a-f]{40}")
ENTRY = re.compile(rb"([0-7]{6}) (blob|commit) ([0-9a-f]{40})\t(.+)", re.S)

OLDEST = (2, 34)
FILE = 1024 * 1024
DOWNLOAD = 512 * 1024 * 1024
UNPACKED = 1024 * 1024 * 1024
FILES = 100_000
BLOCK = 4096
LISTING = 64 * 1024 * 1024
SPARE = 256 * 1024 * 1024
FETCH_SECONDS = 600
READ_SECONDS = 300
DEEP = 64
LISTED = 1000
MORE = 200
COPY = "refs/blackscope/copy"
PLAIN = "[core]\n\trepositoryformatversion = 0\n\tbare = true\n"
POINTER = b"version https://git-lfs.github.com/spec/"

LARGE = "too-large"
LINK = "symbolic-link"
SUBMODULE = "submodule"
LFS = "large-file-pointer"
UNUSABLE = "unusable-name"

# For git's own login helpers and the user's proxy.
LOGIN = (
    "XDG_CONFIG_HOME",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "GH_CONFIG_DIR",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "https_proxy",
    "HTTPS_PROXY",
    "no_proxy",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
)
# These win over the user's own settings. Hooks and helpers other than for the login
# stay off, and nothing the server suggests is fetched from another place.
SETTINGS = (
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "core.askPass=",
    "credential.interactive=false",
    # Or the server takes files that were left out for ones that are here already.
    "fetch.negotiationAlgorithm=noop",
    "fetch.recurseSubmodules=false",
    "fetch.uriProtocols=",
    "fetch.writeCommitGraph=false",
    "gc.auto=0",
    "maintenance.auto=false",
    "protocol.allow=never",
    "protocol.https.allow=always",
    "transfer.bundleURI=false",
)
NO_BRANCH = "That branch is not in the repository"
# What git says, in the order to look for it. The text itself is never shown.
MESSAGES = (
    (b"unable to update url base from redirection", "The repository has moved"),
    (b"requested URL returned error: 30", "The repository has moved"),
    (b"couldn't find remote ref", NO_BRANCH),
    (b"not our ref", "That commit is not in the repository"),
    (b"could not read Username", "The repository was not found, or needs a login"),
    (b"Authentication failed", "The repository was not found, or needs a login"),
    (b"not found", "The repository was not found, or needs a login"),
    (b"requested URL returned error: 40", "GitHub refused the login"),
    (b"Could not resolve", "GitHub could not be reached"),
    (b"Failed to connect", "GitHub could not be reached"),
    (b"Couldn't connect", "GitHub could not be reached"),
    (b"timed out", "GitHub could not be reached"),
)


def arguments(add):
    add(
        "--confirm-download",
        metavar="ADDRESS",
        help="for a GitHub address: repeat it to allow this one download",
    )
    add("--branch", metavar="NAME", help="for a GitHub address: this branch")
    add("--commit", metavar="HASH", help="for a GitHub address: this full commit")


def parse(text):
    """Return the address in its one accepted form, or None for a local directory."""
    if not REMOTE.match(text):
        return None
    found = ADDRESS.fullmatch(text)
    require(found, "That address is not accepted")
    name = found[2].removesuffix(".git")
    require(name not in ("", ".", ".."), "That address is not accepted")
    return f"{HOST}{found[1]}/{name}"


def require_none(args):
    require(
        args.confirm_download is None and args.branch is None and args.commit is None,
        "Download options need a GitHub address",
    )


def _reference(branch, commit):
    """What to ask for. A branch always gets its full name, so it is never an option."""
    require(branch is None or commit is None, "Give a branch or a commit, not both")
    if commit is not None:
        require(COMMIT.fullmatch(commit), "The commit must be a full hash")
        return commit
    if branch is None:
        return "HEAD"
    require(
        BRANCH.fullmatch(branch)
        and not re.search(r"\.\.|//|/\.|@\{|[/.]$|\.lock(?:/|$)", branch),
        "That branch name is not accepted",
    )
    return f"refs/heads/{branch}"


def _room(folder, needed=0):
    if shutil.disk_usage(folder).free < needed + SPARE:
        raise programs.Failed("space")


class _Git:
    def __init__(self, folder):
        self.program = programs.find("git")
        require(self.program, "Git is not installed")
        self.folder = folder
        self.store = folder / "objects.git"

    def options(self, online=False):
        """Offline, git sees no settings of the user and may use no transport at all."""
        fixed = {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_ALLOW_PROTOCOL": "none",
            "GIT_NO_LAZY_FETCH": "1",
        }
        if online:
            fixed = {"GIT_ALLOW_PROTOCOL": "https", "GCM_INTERACTIVE": "never"}
        return {
            "env": programs.environment(
                LOGIN if online else (),
                GIT_TERMINAL_PROMPT="0",
                GIT_ASKPASS="",
                GIT_NO_REPLACE_OBJECTS="1",
                GIT_OPTIONAL_LOCKS="0",
                **fixed,
            ),
            "cwd": self.folder,
            "file_size": DOWNLOAD,
        }

    def command(self, *words, settings=()):
        pairs = [part for setting in settings for part in ("-c", setting)]
        return [self.program, f"--git-dir={self.store}", *pairs, *words]

    def read(self, *words, output=4096):
        code, out, _ = programs.run(
            self.command(*words), seconds=READ_SECONDS, output=output, **self.options()
        )
        require(code == 0, "The downloaded copy cannot be read")
        return out

    def check_version(self):
        code, out, _ = programs.run(
            [self.program, "--version"], seconds=30, output=4096, **self.options()
        )
        found = re.match(rb"git version ([0-9]{1,4})\.([0-9]{1,4})", out)
        require(code == 0 and found, "Git does not work")
        require((int(found[1]), int(found[2])) >= OLDEST, "Git is too old")

    def _space(self):
        used = 0
        for path, _, names in os.walk(self.store):
            for name in names:
                try:
                    used += os.lstat(os.path.join(path, name)).st_size
                except FileNotFoundError:
                    continue
        if used > DOWNLOAD:
            raise programs.Failed("space")
        _room(self.folder)

    def fetch(self, address, wanted, *extra):
        """The only step that uses the network."""
        settings = (
            *SETTINGS,
            # The longest match wins, so no setting can send this address elsewhere.
            f"url.{address}.insteadOf={address}",
            f"http.{address}.sslVerify=true",
            f"http.{address}.followRedirects=false",
        )
        options = self.options(online=True)
        code, out, _ = programs.run(
            self.command("ls-remote", "--get-url", address, settings=settings),
            seconds=30,
            output=4096,
            **options,
        )
        require(
            code == 0 and out == f"{address}\n".encode(),
            "Your git settings send this address elsewhere",
        )
        code, _, errors = programs.run(
            self.command(
                "fetch",
                "--quiet",
                "--no-tags",
                "--no-recurse-submodules",
                *extra,
                "--",
                address,
                *wanted,
                settings=settings,
            ),
            seconds=FETCH_SECONDS,
            output=65536,
            watch=self._space,
            **options,
        )
        if code:
            reason = next(
                (text for mark, text in MESSAGES if mark in errors),
                "The download did not succeed",
            )
            raise Denied(reason)
        self._space()
        # Forget where the copy came from, so that reading it cannot download more.
        (self.store / "config").write_text(PLAIN)

    def copy(self, address, reference):
        """Download one state of the files, without history and large files."""
        size = f"--filter=blob:limit={FILE + 1}"
        try:
            self.fetch(address, [f"{reference}:{COPY}"], "--depth=1", size)
        except Denied as error:
            if reference == "HEAD" and str(error) == NO_BRANCH:
                raise Denied("The repository is empty") from None
            raise

    def entries(self, commit):
        """Yield (mode, kind, hash, path as bytes) for each entry of the commit."""
        listing = self.command("ls-tree", "-r", "-z", "--full-tree", commit)
        size, rest, count = 0, b"", 0
        with programs.started(listing, **self.options()) as child:
            for data in programs.chunks(child, READ_SECONDS):
                size += len(data)
                *lines, rest = (rest + data).split(b"\0")
                count += len(lines)
                require(size <= LISTING and count <= FILES, "The repository is too big")
                for line in lines:
                    found = ENTRY.fullmatch(line)
                    require(found, "The downloaded copy cannot be read")
                    yield found.groups()
        require(
            child.returncode == 0 and not rest, "The downloaded copy cannot be read"
        )

    def objects(self, hashes, *words):
        """Start cat-file for these objects. They come from a file, so nothing waits."""
        with tempfile.TemporaryFile(dir=self.folder) as wanted:
            wanted.write(b"".join(name + b"\n" for name in hashes))
            wanted.seek(0)
            command = self.command("cat-file", *words, "--buffer")
            with programs.started(command, stdin=wanted, **self.options()) as child:
                yield from programs.chunks(child, READ_SECONDS)
        require(child.returncode == 0, "The downloaded copy cannot be read")

    def sizes(self, hashes):
        """Map each object to its size. One that was too large to download has none."""
        result = {}
        text = b"".join(self.objects(hashes, "--batch-check"))
        for line in text.splitlines():
            name, kind, *size = line.split(b" ")
            if kind == b"blob" and len(size) == 1:
                result[name] = int(size[0])
        return result

    def contents(self, hashes, sizes):
        """Yield the content of each object in turn."""
        held = bytearray()
        with closing(self.objects(hashes, "--batch")) as stream:
            for name in hashes:
                head = b"%s blob %d\n" % (name, sizes[name])
                length = len(head) + sizes[name] + 1
                while len(held) < length:
                    data = next(stream, None)
                    require(data is not None, "The downloaded copy cannot be read")
                    held += data
                require(
                    held.startswith(head) and held[length - 1] == 10,
                    "The downloaded copy cannot be read",
                )
                yield bytes(held[len(head) : length - 1])
                del held[:length]
            require(not held and not list(stream), "The downloaded copy cannot be read")


def _usable(path):
    parts = path.split(b"/")
    return (
        len(parts) <= DEEP
        and len(path) <= 2048
        and all(part not in (b"", b".", b"..") and len(part) <= 255 for part in parts)
        and not any(part.lower() == b".git" for part in parts)
    )


# Two names that are one here, a name in letters this disk does not take, or a long path.
REFUSED = {
    *(errno.EEXIST, errno.ENOTDIR, errno.EISDIR),
    *(errno.EILSEQ, errno.ENAMETOOLONG),
}


class _LeftOut:
    def __init__(self):
        self.counts, self.entries, self.not_listed = Counter(), [], 0

    def add(self, path, reason):
        self.counts[reason] += 1
        if len(self.entries) < LISTED:
            name = shown(path.decode("utf-8", "surrogateescape"))
            self.entries.append({"path": name, "reason": reason, "files": 1})
        else:
            self.not_listed += 1

    def result(self):
        return {
            "counts": dict(sorted(self.counts.items())),
            "entries": sorted(self.entries, key=lambda e: (e["path"], e["reason"])),
            "not_listed": self.not_listed,
        }


def _write(folder, path, content, seen):
    """Create one ordinary file. No link is ever created here, so none can be followed.

    seen: the folders so far, and which one each name of the disk stands for. On macOS a
    name in other letters can be the same folder. Code would then lie in node_modules,
    for example, and be left out of the scan."""
    target = os.path.join(os.fsencode(folder), path)
    os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
    above = b""
    for part in path.split(b"/")[:-1]:
        above = os.path.join(above, part)
        if above not in seen:
            info = os.lstat(os.path.join(os.fsencode(folder), above))
            if seen.setdefault((info.st_dev, info.st_ino), above) != above:
                raise FileExistsError(errno.EEXIST, "Two names of one folder")
            seen[above] = above
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(target, flags, 0o600), "wb") as stream:
        stream.write(content)


def _largest(path):
    """The size up to which a file is read. Lists of packages are often large."""
    name = path.decode("utf-8", "surrogateescape")
    detectors = weakness_registry.choose(name, b"")
    return max(FILE, weakness_registry.largest(name, detectors) if detectors else 0)


def _fetch_more(git, address, files, sizes):
    """Download the large files that are read all the same, by their hashes."""
    wanted = [n for n, path in files if n not in sizes and _largest(path) > FILE]
    if not wanted:
        return {}
    wanted = list(dict.fromkeys(name.decode() for name in wanted))[:MORE]
    try:
        git.fetch(address, wanted)
    except Denied:
        return {}  # They are then listed as too large.
    return git.sizes([name.encode() for name in wanted])


def _unpack(git, address, commit, folder):
    left, files = _LeftOut(), []
    with closing(git.entries(commit)) as entries:
        for mode, kind, name, path in entries:
            if kind == b"commit":
                left.add(path, SUBMODULE)
            elif mode == b"120000":
                left.add(path, LINK)
            elif not _usable(path):
                left.add(path, UNUSABLE)
            else:
                files.append((name, path))
    sizes = git.sizes([name for name, _ in files])
    sizes |= _fetch_more(git, address, files, sizes)
    kept = []
    for name, path in files:
        if name not in sizes or sizes[name] > _largest(path):
            left.add(path, LARGE)
        else:
            kept.append((name, path))
    total = sum(sizes[name] for name, _ in kept)
    require(total <= UNPACKED, "The repository is too big")
    _room(folder, total + BLOCK * len(kept))
    seen = {}
    with closing(git.contents([name for name, _ in kept], sizes)) as contents:
        for (_, path), content in zip(kept, contents, strict=True):
            stopping.check()
            if content.startswith(POINTER):
                left.add(path, LFS)
                continue
            # Folders and small files take more room than their content.
            _room(folder)
            try:
                _write(folder, path, content, seen)
            except OSError as error:
                if error.errno not in REFUSED:
                    raise
                left.add(path, UNUSABLE)
    return left.result()


LIMITS = {
    "time": "The download took too long",
    "output": "The downloaded copy cannot be read",
    "space": "The repository is too big",
    "missing": "Git does not work",
}


def fetch(address, workspace, args, progress):
    """Copy the repository into the private folder workspace. git's group is ended."""
    require(
        args.confirm_download is not None, "The download needs its own confirmation"
    )
    require(
        parse(args.confirm_download) == address,
        "The confirmed address is a different one",
    )
    reference = _reference(args.branch, args.commit)
    workspace = Path(workspace)
    git = _Git(workspace)
    folder = workspace / "repository" / address.rpartition("/")[2]
    try:
        git.check_version()
        folder.mkdir(mode=0o700, parents=True)
        git.read("init", "--quiet", "--bare", "--template=")
        progress(f"Downloading {address} with git")
        git.copy(address, reference)
        progress("Unpacking the files without running anything")
        found = git.read("rev-parse", "--verify", f"{COPY}^{{commit}}")
        commit = found.decode("ascii", "replace").strip()
        require(COMMIT.fullmatch(commit), "The downloaded copy cannot be read")
        require(args.commit in (None, commit), "That commit is not in the repository")
        left = _unpack(git, address, commit, folder)
    except BaseException as error:
        with stopping.held():
            shutil.rmtree(folder.parent, ignore_errors=True)
        if isinstance(error, programs.Failed):
            raise Denied(LIMITS[error.kind]) from None
        raise
    finally:
        with stopping.held():
            shutil.rmtree(git.store, ignore_errors=True)
    return {
        "directory": folder,
        "repository": address,
        "ref": args.branch,
        "commit": commit,
        "left_out": left,
    }
