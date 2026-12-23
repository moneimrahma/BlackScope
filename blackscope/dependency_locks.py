"""Read which exact package versions a project's lock files name.

Everything here is untrusted text. Nothing is installed, resolved or looked up. A reader
says for each package whether only development needs it, if the files show that.
"""

import json
import posixpath
import re
import tomllib
from collections import deque
from dataclasses import dataclass, field

from .crypto_settings_manifests import MAX_DEPTH, XML
from .dependency_versions import order

NPM, PYPI, GO, MAVEN = "npm", "PyPI", "Go", "Maven"
BROKEN = "broken-syntax"
NESTED = "nested-too-deeply"
UNSUPPORTED = "unsupported-lock-file"
MAX_PACKAGES = 50_000
# Values in one pom.xml, and names looked up in all of them together.
MAX_POM = 100_000
MAX_LOOKED_UP = 5_000_000
NPM_NAME = re.compile(r"(?:@[A-Za-z0-9._~-]{1,100}/)?[A-Za-z0-9._~-]{1,214}")
PYTHON_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,200}[A-Za-z0-9])?")
GO_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~/-]{0,300}")
MAVEN_NAME = re.compile(r"[A-Za-z0-9_.-]{1,150}:[A-Za-z0-9_.-]{1,150}")
NAMES = {NPM: NPM_NAME, PYPI: PYTHON_NAME, GO: GO_NAME, MAVEN: MAVEN_NAME}
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.!+_-]{0,100}")
# Groups that by their name do not go live. Of any other group nothing is said.
DEVELOPMENT = re.compile(
    r"(?:dev|develop|development|tests?|testing|lint(?:ing)?|linters?|format(?:ting)?|"
    r"docs?|documentation|typing|types|type-?check(?:ing)?|mypy|ci|coverage|cov|"
    r"pre-?commit|bench(?:mark)?s?|examples?|notebooks?|jupyter)",
    re.IGNORECASE,
)


class Broken(ValueError):
    """The file does not have the form that its name promises."""


@dataclass(slots=True)
class Package:
    """One version in one file. development and direct are None if it is not known."""

    ecosystem: str
    name: str
    version: str
    line: int
    development: bool | None = None
    direct: bool | None = None
    patched: bool = False
    # From Git or another address, so it may differ from the version in the index.
    foreign: bool = False
    # go.sum also lists versions that are not used in the end.
    guess: bool = False
    # Only a profile of pom.xml asks for it, and not in every build.
    optional: bool = False
    # (what the project asks for, what needs this one in the end, whether there are more ways)
    through: tuple | None = None


@dataclass(slots=True)
class Graph:
    """Who needs whom, for a lock file that does not say what the project asks for.

    answers: what is asked for, as (name, range), to the numbers of the blocks that can be
    meant. It is one if the file says which version was chosen. needs: what
    each block asks for. places: where each block stands in Lock.packages, or None.
    rated: whether the file itself says what development needs.
    """

    answers: dict = field(default_factory=dict)
    needs: list = field(default_factory=list)
    places: list = field(default_factory=list)
    rated: bool = False


@dataclass(slots=True)
class Lock:
    packages: list = field(default_factory=list)
    graph: Graph | None = None
    # Packages that are not the project's own and have no name or version to compare.
    unread: int = 0
    # What the file asks for without naming one version.
    loose: int = 0
    # go.mod names every module since Go 1.17. Before, go.sum has to help.
    whole: bool = True
    problem: str | None = None


class _Lines:
    """The line of each name, looked for in the order in which the names come."""

    def __init__(self, text):
        self.text, self.position, self.counted, self.number = text, 0, 0, 1
        self.missing = 0

    def at(self, position):
        if position < self.counted:
            self.counted, self.number = 0, 1
        self.number += self.text.count("\n", self.counted, position)
        self.counted = position
        return self.number

    def value(self, name):
        """The next place where the name is a value."""
        if self.missing >= 20:
            return self.number
        found = self.text.find(f'"{name}"', self.position)
        if found < 0:
            self.missing += 1
            return self.number
        self.position = found + len(name)
        return self.at(found)

    def key(self, name):
        """The next place where the name is the key of an object or a list."""
        quoted, start = json.dumps(name, ensure_ascii=False), self.position
        # A name that is written in another way is not found. Do not look for ever.
        for _ in range(20 if self.missing < 20 else 0):
            found = self.text.find(quoted, start)
            if found < 0:
                self.missing += 1
                break
            start = found + len(quoted)
            rest = self.text[start : start + 20].lstrip()
            if rest[:1] == ":" and rest[1:].lstrip()[:1] in ("{", "["):
                self.position = start
                return self.at(found)
        return self.number


def _object(value):
    return value if isinstance(value, dict) else {}


def _list(value):
    return value if isinstance(value, list) else []


def _text(value):
    return value if isinstance(value, str) else ""


def _json(text):
    try:
        value = json.loads(text)
    except ValueError:
        raise Broken from None
    if not isinstance(value, dict):
        raise Broken
    return value


def _toml(text):
    try:
        return tomllib.loads(text)
    except ValueError:
        raise Broken from None


def _reach(starts, following):
    """Everything that can be reached from the starts."""
    seen, waiting = set(starts), list(starts)
    while waiting:
        for name in following(waiting.pop()):
            if name not in seen:
                seen.add(name)
                waiting.append(name)
    return seen


def _lead(packages, places, groups, following):
    """Say for each package how the project gets it: the shortest way from what it asks for.

    places: {name of a node: its place in packages, or None}. groups: the nodes that the
    project asks for, those for the program first.
    """
    direct, ways = set().union(*groups), {}
    for group in groups:
        waiting = deque(sorted(group))
        while waiting:
            node = waiting.popleft()
            for other in following(node):
                if other in direct or other == node:
                    continue
                if other in ways:
                    ways[other][2] |= ways[other][1] != node
                else:
                    ways[other] = [ways[node][0] if node in ways else node, node, False]
                    waiting.append(other)
    for way in ways.values():
        # What needs it stands before it, and may itself come in more ways.
        way[2] |= way[1] in ways and ways[way[1]][2]
    names = {
        node: packages[place].name
        for node, place in places.items()
        if place is not None
    }
    for node in names:
        package = packages[places[node]]
        if node in direct:
            package.direct = True
        elif node in ways:
            first, last, more = ways[node]
            way, old = (names.get(first), names.get(last)), package.through
            package.direct = package.direct or False
            package.through = (
                (*old[:2], True) if old and old[:2] != way else (*way, more)
            )


class _Found:
    """Collect packages. The same version twice in one file is one package."""

    def __init__(self, ecosystem):
        self.ecosystem, self.lock, self.known = ecosystem, Lock(), {}

    def add(
        self,
        name,
        version,
        line,
        *,
        development=None,
        direct=None,
        patched=False,
        foreign=False,
        optional=False,
    ):
        name, version = _text(name), _text(version)
        if not NAMES[self.ecosystem].fullmatch(name) or not VERSION.fullmatch(version):
            self.lock.unread += 1
            return None
        if self.ecosystem == PYPI:
            name = _normal(name)
        old, place = self.known.get((name, version), (None, None))
        if old is None:
            if len(self.known) >= MAX_PACKAGES:
                raise MemoryError
            old = Package(
                self.ecosystem,
                name,
                version,
                line,
                development,
                direct,
                patched,
                foreign,
                optional=optional,
            )
            self.known[name, version] = old, len(self.lock.packages)
            self.lock.packages.append(old)
            return len(self.lock.packages) - 1
        # One place that goes live is enough, and one unknown place leaves it unknown.
        if False in (old.development, development):
            old.development = False
        elif None in (old.development, development):
            old.development = None
        old.direct = old.direct or direct
        old.patched = old.patched and patched
        old.foreign = old.foreign and foreign
        old.optional = old.optional and optional
        return place


# --- npm ----------------------------------------------------------------------------

LIVE = ("dependencies", "optionalDependencies", "peerDependencies")
ELSEWHERE = re.compile(
    r"(?:git|github|gitlab|bitbucket|file|link|portal|workspace|exec)(?:\+[a-z]+)?:|"
    r"git@|https?://(?:[^/]*@)?(?:codeload\.)?(?:github|gitlab)\.com/",
    re.IGNORECASE,
)
# A packed file is a release that somebody made, also if it lies in the project.
PACKED = r"\.(?:tgz|whl|zip|tar(?:\.[a-z0-9]{1,4})?)(?![^#:?&(;\s])"
IS_PACKED = re.compile(PACKED, re.IGNORECASE)
# Folders of the project. Their packages are its own, whatever they are called.
OWN = re.compile(
    rf"(?:file|link|portal|workspace):(?!.*{PACKED})", re.IGNORECASE | re.DOTALL
)
MODULES = "node_modules/"


def _outside(address):
    """Whether a package was fetched from somewhere that is no package index.

    Every index of npm packages has /-/ in the address of a file.
    """
    return bool(ELSEWHERE.match(address)) or (
        address.startswith(("http:", "https:")) and "/-/" not in address
    )


def _aliased(name, version):
    """npm:other@1.2.3 is a package that is installed under another name."""
    if version.startswith("npm:"):
        other, _, version = version[4:].rpartition("@")
        return (other or name), version
    return name, version


def package_lock(text):
    content = _json(text)
    found, lines = _Found(NPM), _Lines(text)
    if isinstance(content.get("packages"), dict):
        _npm_packages(content["packages"], found, lines)
    else:
        _npm_tree(_object(content.get("dependencies")), found, lines)
    return found.lock


def _npm_packages(packages, found, lines):
    live, development, places = set(), set(), {}
    for place, entry in packages.items():
        if MODULES in place:
            continue
        for kind in (*LIVE, "devDependencies"):
            chosen = development if kind == "devDependencies" else live
            for name in _object(_object(entry).get(kind)):
                inner = f"{place}/{MODULES}{name}"
                chosen.add(inner if place and inner in packages else MODULES + name)
    direct = live | development

    def following(place):
        for kind in LIVE:
            for name in _object(_object(packages.get(place)).get(kind)):
                around = place if len(place) < 2000 else ""
                while around and f"{around}/{MODULES}{name}" not in packages:
                    around = around[: max(around.rfind(MODULES) - 1, 0)]
                yield f"{around}/{MODULES}{name}" if around else MODULES + name

    for place, entry in packages.items():
        entry = _object(entry)
        if MODULES not in place:
            continue
        line, source = lines.key(place), _text(entry.get("resolved"))
        if entry.get("link"):
            # The folder that a link leads to stands in the file as well.
            found.lock.unread += not source or source not in packages
            continue
        places[place] = found.add(
            entry.get("name") or place.rpartition(MODULES)[2],
            entry.get("version"),
            line,
            development=entry.get("dev") is True,
            direct=place in direct,
            foreign=_outside(source),
        )
    _lead(found.lock.packages, places, (live, development), following)


def _npm_tree(tree, found, lines):
    """The form before npm 7. Each package can hold its own packages."""
    levels = [iter(tree.items())]
    while levels:
        step = next(levels[-1], None)
        if step is None:
            levels.pop()
            continue
        name, entry = step[0], _object(step[1])
        line, version = lines.key(name), _text(entry.get("version"))
        if not OWN.match(version):
            found.add(
                *_aliased(name, version),
                line,
                development=entry.get("dev") is True,
                foreign=_outside(_text(entry.get("resolved"))),
            )
        levels.append(iter(_object(entry.get("dependencies")).items()))


# --- pnpm ---------------------------------------------------------------------------


def _yaml(text):
    """Yield (line, names above, name, value) for the plain YAML that tools write.

    Lists, long texts and anything else that is no "name: value" line are passed over.
    """
    above = []
    for number, line in enumerate(text.split("\n"), 1):
        if line.startswith("---"):
            above = []
            continue
        if line.startswith(": "):
            line = "  " + line[2:]
        body = line.lstrip(" ")
        depth, complex_key = len(line) - len(body), body.startswith("? ")
        if complex_key:
            body = body[2:]
        if not body or body[0] in "#-":
            continue
        if body[0] in "'\"":
            end = body.find(body[0], 1)
            name, rest = body[1:end], body[end + 1 :].lstrip()
            if end < 0 or not (rest.startswith(":") or complex_key):
                continue
            value = rest[1:].strip()
        elif complex_key:
            name, value = body.strip(), ""
        else:
            name, mark, value = body.partition(": ")
            if not mark:
                if not body.rstrip().endswith(":"):
                    continue
                name = body.rstrip()[:-1]
            value = value.strip()
        while above and above[-1][0] >= depth:
            above.pop()
        if len(above) > 50:
            raise RecursionError
        yield number, tuple(entry[1] for entry in above), name, value.strip("'\"")
        above.append((depth, name))


PNPM_PEERS = re.compile(r"/((?:@[^/@()]+/)?[^/@()]+)/([^/()]+)")
KINDS = [(kind,) for kind in LIVE[:2]]
PNPM_OLD = re.compile(r"/((?:@[^/@()]+/)?[^/@()]+)/([^/_()]+)(?:_.*)?")
PNPM_KEY = re.compile(r"/?((?:@[^/@()]+/)?[^/@()]+)@([^()]+)(\(.*)?")


def _pnpm_key(key):
    """(name, version, whether it was changed by a patch) or None."""
    if match := PNPM_OLD.fullmatch(key):
        return match[1], match[2], False
    if (match := PNPM_KEY.fullmatch(key)) and ":" not in match[2]:
        return match[1], match[2], "(patch_hash=" in (match[3] or "")
    return None


def _pnpm_target(name, version):
    """The key in snapshots that a dependency leads to."""
    if old := PNPM_OLD.fullmatch(version):
        return f"{old[1]}@{old[2]}"
    version = version.removeprefix("/")
    plain = version.partition("(")[0]
    if "@" in plain[1:]:
        return version
    # Before pnpm 8 the peers came after an underscore.
    return f"{name}@{version if '(' in version else version.partition('_')[0]}"


def _pnpm_plain(key):
    parts = _pnpm_key(key)
    return f"{parts[0]}@{parts[1]}" if parts else key.partition("(")[0]


def _pnpm_node(key, name=None):
    """One name for a package with its peers, for a key or for what a name leads to."""
    if match := PNPM_PEERS.fullmatch(key):
        return f"{match[1]}@{match[2]}"
    key = key.removeprefix("/")
    whole = name is None or "@" in key.partition("(")[0][1:]
    return key if whole else f"{name}@{key}"


def pnpm_lock(text):
    found, links, stands, asks = _Found(NPM), {}, {}, ([], [])
    plains = {}
    flags, places, needs, versions = {}, {}, {}, {}
    starts, development, direct, layout = set(), set(), set(), None
    for line, above, name, value in _yaml(text):
        if not above:
            if name == "lockfileVersion":
                layout = value
            continue
        section = above[0]
        if section == "packages" and len(above) == 1:
            places[name] = line
        elif section == "packages" and len(above) == 2 and name == "dev":
            flags[above[1]] = value == "true"
        elif section == "packages" and len(above) == 2 and name == "version":
            versions[above[1]] = value
        elif section == "snapshots" and len(above) == 1:
            needs.setdefault(name, set())
        elif section in ("snapshots", "packages") and above[2:] in KINDS:
            target = _pnpm_target(name, value)
            node, other = _pnpm_node(above[1]), _pnpm_node(value, name)
            links.setdefault(node, []).append(other)
            plains[node], plains[other] = _pnpm_plain(above[1]), _pnpm_plain(target)
            if section == "snapshots":
                needs.setdefault(above[1], set()).add(target)
        else:
            # importers has a level for each project, older files have none.
            kinds = above[2:] if section == "importers" else above
            if not kinds or kinds[0] not in (*LIVE, "devDependencies"):
                continue
            if len(kinds) == 1 and value and not value.startswith("{"):
                target = value
            elif len(kinds) == 2 and name == "version":
                name, target = kinds[1], value
            else:
                continue
            node, target = _pnpm_node(target, name), _pnpm_target(name, target)
            asks[kinds[0] == "devDependencies"].append(node)
            plains[node] = _pnpm_plain(target)
            direct.add(target)
            (development if kinds[0] == "devDependencies" else starts).add(target)
    if layout is None:
        raise Broken
    live = _reach(starts, lambda key: needs.get(key, ()))
    known = _reach(development, lambda key: needs.get(key, ())) | live
    short = {key.partition("(")[0] for key in live}
    reached = {key.partition("(")[0] for key in known}
    named = {key.partition("(")[0] for key in direct}
    patches = {key.partition("(")[0] for key in needs if "(patch_hash=" in key}
    for key, line in places.items():
        parts = _pnpm_key(key)
        if parts is None:
            match = YARN_NAME.fullmatch(key)
            if not OWN.match(match[2] if match else key):
                name = match[1] if match else ""
                found.add(name, versions.get(key), line, foreign=True)
            continue
        name, version, patched = parts
        plain = f"{name}@{version}"
        if key in flags:
            only = flags[key]
        elif needs and plain in reached:
            only = plain not in short
        else:
            only = None
        stands[plain] = found.add(
            name,
            version,
            line,
            development=only,
            direct=plain in named or None,
            patched=patched or plain in patches,
        )
    stands = {node: stands.get(plain) for node, plain in plains.items()}
    _lead(found.lock.packages, stands, asks, lambda node: links.get(node, ()))
    return found.lock


# --- Yarn ---------------------------------------------------------------------------

YARN_NAME = re.compile(r"((?:@[^/@\s]+/)?[^/@\s]+)@(.*)")


def _yarn_blocks(text):
    """Yield (line, asked names, fields, needed) for each block, in both forms."""
    block = None
    for number, line in enumerate(text.split("\n"), 1):
        line = line.rstrip("\r")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line[0] != " ":
            if block:
                yield block
            block = None
            if line.endswith(":") and not line.startswith("__metadata"):
                asked = [part.strip(' "') for part in line[:-1].split(",")]
                block, group = (number, asked, {}, []), None
            continue
        if block is None:
            continue
        depth = len(line) - len(line.lstrip(" "))
        body = line.strip()
        if body[0] == '"':
            name, _, value = body[1:].partition('"')
        else:
            name, _, value = body.partition(" ")
            name = name.removesuffix(":")
        value = value.lstrip(": ").strip('"')
        if depth == 2:
            group = name
            block[2][name] = value
        elif depth == 4 and group in ("dependencies", "optionalDependencies"):
            block[3].append((name, value))
    if block:
        yield block


def yarn_lock(text):
    found, graph = _Found(NPM), Graph()
    blocks = list(_yarn_blocks(text))
    if not blocks and "yarn lockfile" not in text and "__metadata" not in text:
        raise Broken
    for index, (line, asked, fields, needed) in enumerate(blocks):
        for match in filter(None, map(YARN_NAME.fullmatch, asked)):
            graph.answers[match[1], match[2].removeprefix("npm:")] = [index]
        graph.needs.append([(n, asks.removeprefix("npm:")) for n, asks in needed])
        graph.places.append(_yarn_package(found, line, asked[0], fields))
    found.lock.graph = graph
    return found.lock


def _yarn_package(found, line, asked, fields):
    resolution = fields.get("resolution", "")
    match = YARN_NAME.fullmatch(resolution or asked)
    if not match:
        found.lock.unread += 1
        return None
    name, source = match.groups()
    if OWN.match(source):
        return None
    patched = source.startswith("patch:")
    foreign = bool(resolution) and not patched and not source.startswith("npm:")
    if not resolution:
        foreign = bool(ELSEWHERE.match(source) or _outside(fields.get("resolved", "")))
        if source.startswith("npm:"):
            name = _aliased(name, source)[0]
    # Yarn itself brings some patches along. They repair no weakness.
    patched = patched and "builtin<" not in source
    return found.add(
        name, fields.get("version", ""), line, patched=patched, foreign=foreign
    )


# --- Bun ----------------------------------------------------------------------------

BUN_TOKEN = re.compile(
    r"(?P<text>\"(?:[^\"\\\n]|\\.)*+\"?)|(?P<comment>//[^\n]*+|/\*(?:[^*]|\*(?!/))*+\*/)|"
    r"(?P<comma>,(?=\s*+[\]}]))"
)


def _bun_parents(key):
    """The key itself, then what lies around it: a/@b/c, a, and at last nothing."""
    parts = re.findall(r"@[^/]+/[^/]+|[^/]+", key)
    for size in range(len(parts), 0, -1):
        yield "/".join(parts[:size]) + "/"
    yield ""


def bun_lock(text):
    content = _json(
        BUN_TOKEN.sub(lambda match: match["text"] if match["text"] else "", text)
    )
    packages = _object(content.get("packages"))
    found, lines = _Found(NPM), _Lines(text)

    def target(key, name):
        for place in _bun_parents(key):
            if place + name in packages:
                return place + name
        return None

    def following(key):
        for part in _list(packages[key])[1:]:
            for kind in LIVE:
                for name in _object(_object(part).get(kind)):
                    if place := target(key, name):
                        yield place

    live, development = set(), set()
    for entry in _object(content.get("workspaces")).values():
        entry = _object(entry)
        for kind in (*LIVE, "devDependencies"):
            for name in _object(entry.get(kind)):
                place = target(_text(entry.get("name")), name)
                if place:
                    (development if kind == "devDependencies" else live).add(place)
    goes_live = _reach(live, following)
    only_development = _reach(development, following)
    patched, places = _object(content.get("patchedDependencies")), {}
    for key, entry in packages.items():
        line = lines.key(key)
        full = _text((_list(entry) or [""])[0])
        match = YARN_NAME.fullmatch(full)
        name, version = match.groups() if match else ("", "")
        if OWN.match(version):
            continue
        places[key] = found.add(
            name,
            version,
            line,
            development=(
                False if key in goes_live else True if key in only_development else None
            ),
            direct=True if key in live | development else None,
            patched=full in patched,
        )
    _lead(found.lock.packages, places, (live, development), following)
    return found.lock


# --- Python -------------------------------------------------------------------------

NAMED = re.compile(r"\s*+([A-Za-z0-9][A-Za-z0-9._-]*+)(?:\s*+\[([^\]]*+)\])?")
TABLE = re.compile(r"^\[\[[ \t]*packages?[ \t]*\]\]", re.MULTILINE)


def _tables(text, entries):
    """Each package with the line on which its table begins."""
    lines = _Lines(text)
    starts = [lines.at(match.start()) for match in TABLE.finditer(text)]
    if len(starts) != len(entries):
        starts = [1] * len(entries)
    return zip(starts, map(_object, entries), strict=True)


def _by_group(groups, main):
    """Whether only development needs it, judged by the names of its groups."""
    groups = [_text(group) for group in _list(groups)]
    if main in groups:
        return False
    if groups and all(DEVELOPMENT.fullmatch(group) for group in groups):
        return True
    return None


def _normal(name):
    return re.sub(r"[-_.]+", "-", _text(name)).lower()


def poetry_lock(text):
    entries, found = _list(_toml(text).get("package")), _Found(PYPI)
    graph = found.lock.graph = Graph(rated=True)
    for index, (line, entry) in enumerate(_tables(text, entries)):
        graph.answers.setdefault((_normal(entry.get("name")), ""), []).append(index)
        needed = _object(entry.get("dependencies"))
        graph.needs.append([(_normal(name), "") for name in needed])
        graph.places.append(None)
        source = _object(entry.get("source")).get("type")
        if source == "directory":
            continue
        if "groups" in entry:
            only = _by_group(entry["groups"], "main")
        elif "category" in entry:
            only = {"dev": True, "main": False}.get(_text(entry["category"]))
        else:
            # Poetry 1.5 to 1.8 say nothing here, so pyproject.toml has to.
            only, graph.rated = None, False
        place = found.add(
            entry.get("name"),
            entry.get("version"),
            line,
            development=only,
            foreign=source in ("git", "file", "url"),
        )
        graph.places[index] = place
    return found.lock


def _extras(names):
    return ",".join(
        sorted(filter(None, (_normal(_text(name).strip()) for name in names)))
    )


def pdm_lock(text):
    entries, found = _list(_toml(text).get("package")), _Found(PYPI)
    graph = found.lock.graph = Graph(rated=True)
    for index, (line, entry) in enumerate(_tables(text, entries)):
        key = _normal(entry.get("name")), _extras(_list(entry.get("extras")))
        graph.answers.setdefault(key, []).append(index)
        needed = map(NAMED.match, map(_text, _list(entry.get("dependencies"))))
        graph.needs.append(
            [(_normal(m[1]), _extras((m[2] or "").split(","))) for m in needed if m]
        )
        graph.places.append(None)
        packed = IS_PACKED.search(_text(entry.get("path")))
        if "path" in entry and not packed:
            continue
        graph.places[index] = found.add(
            entry.get("name"),
            entry.get("version"),
            line,
            development=_by_group(entry.get("groups"), "default"),
            foreign=bool(packed or entry.keys() & {"git", "url", "hg", "svn", "bzr"}),
        )
    return found.lock


def pylock(text):
    entries, found = _list(_toml(text).get("packages")), _Found(PYPI)
    for line, entry in _tables(text, entries):
        if "directory" in entry:
            continue
        foreign = bool(entry.keys() & {"vcs", "archive"})
        found.add(entry.get("name"), entry.get("version"), line, foreign=foreign)
    return found.lock


def uv_lock(text):
    entries = [_object(entry) for entry in _list(_toml(text).get("package"))]
    found, named = _Found(PYPI), {}
    for index, entry in enumerate(entries):
        named.setdefault(_text(entry.get("name")), []).append(index)

    def targets(wanted):
        for need in map(_object, _list(wanted)):
            for index in named.get(_text(need.get("name")), ()):
                if need.get("version") in (None, entries[index].get("version")):
                    yield index

    def following(index):
        entry = entries[index]
        yield from targets(entry.get("dependencies"))
        for wanted in _object(entry.get("optional-dependencies")).values():
            yield from targets(wanted)

    own = [
        index
        for index, entry in enumerate(entries)
        if _object(entry.get("source")).keys() & {"editable", "virtual", "directory"}
    ]
    live, development, unclear = set(), set(), set()
    for index in own:
        live.update(following(index))
        groups = _object(entries[index].get("dev-dependencies"))
        for group, wanted in groups.items():
            chosen = development if DEVELOPMENT.fullmatch(group) else unclear
            chosen.update(targets(wanted))
    goes_live = _reach(live, following)
    not_clear, places = _reach(unclear, following), {}
    only_development = _reach(development, following)
    for index, (line, entry) in enumerate(_tables(text, entries)):
        if index in own:
            continue
        if index in goes_live:
            only = False
        else:
            only = True if index in only_development - not_clear else None
        places[index] = found.add(
            entry.get("name"),
            entry.get("version"),
            line,
            development=only,
            direct=index in live | development | unclear if own else None,
            foreign="registry" not in _object(entry.get("source")),
        )
    if own:
        _lead(found.lock.packages, places, (live, unclear, development), following)
    return found.lock


def pipfile_lock(text):
    content, found, lines = _json(text), _Found(PYPI), _Lines(text)
    for section, only in (("default", False), ("develop", True)):
        for name, entry in _object(content.get(section)).items():
            line, version = lines.key(name), _text(_object(entry).get("version"))
            if version.startswith("=="):
                found.add(name, version.lstrip("= "), line, development=only)
            else:
                path = _object(entry).get("path")
                found.lock.unread += path is None or bool(IS_PACKED.search(_text(path)))
    return found.lock


PINNED = re.compile(
    r"\s*+([A-Za-z0-9][A-Za-z0-9._-]*+)\s*+(?:\[[^\]]*+\])?\s*+={2,3}\s*+"
    r"([A-Za-z0-9][A-Za-z0-9.!+_-]*+)\s*+(?:;.*|--.*|\#.*|\\)?"
)


LOOSE = re.compile(
    r"\s*+[A-Za-z0-9][A-Za-z0-9._-]*+\s*+(?:\[[^\]]*+\]\s*+)?(?:[<>=!~;#@]|\Z)"
)


ADDRESS = re.compile(
    r"\s*+(?:(?:-e|--editable)[\s=]++|[a-z0-9][a-z0-9._-]*+\s*+(?:\[[^\]]*+\]\s*+)?@\s*+)?"
    r"(?:[a-z]++\+)?[a-z]++://|"
    rf"\s*+[^\s#-][^\s#]*?{PACKED}",
    re.IGNORECASE,
)


def requirements(text):
    """pip's requirements format. Only a line that allows one version names it."""
    found = _Found(PYPI)
    for number, line in enumerate(text.split("\n"), 1):
        if match := PINNED.fullmatch(line.rstrip()):
            found.add(match[1], match[2], number)
        elif ADDRESS.match(line):
            found.lock.unread += 1
        elif LOOSE.match(line):
            found.lock.loose += 1
    return found.lock


# --- Go -----------------------------------------------------------------------------

GO_VERSION = re.compile(r"go\s++1\.([0-9]{1,4})")
GO_SUM = re.compile(r"(\S++) (v[^\s/]++) h1:\S++")


def go_mod(text):
    """The versions that Go chose. replace puts another module in the place of one."""
    found, section = _Found(GO), None
    needed, replaced, language = [], {}, 0
    for number, line in enumerate(text.split("\n"), 1):
        code, _, remark = line.partition("//")
        words = [word.strip('"`') for word in code.split()]
        if not words:
            continue
        if match := GO_VERSION.match(code.strip()):
            language = int(match[1])
        if words[-1] == "(":
            section = words[0]
            continue
        if words == [")"]:
            section = None
            continue
        kind, words = (section, words) if section else (words[0], words[1:])
        if kind == "require" and len(words) == 2:
            needed.append((number, *words, "indirect" not in remark))
        elif kind == "replace" and "=>" in words:
            middle = words.index("=>")
            replaced[tuple(words[:middle])] = words[middle + 1 :]
    if not language and not needed and "module" not in text:
        raise Broken
    for number, name, version, direct in needed:
        other = replaced.get((name, version), replaced.get((name,)))
        if other is not None and len(other) != 2:
            continue
        name, version = other or (name, version)
        found.add(name, version.removeprefix("v"), number, direct=direct)
    found.lock.whole = language >= 17
    return found.lock


def go_sum(text):
    """The highest version of each module. Go most likely uses it, but not surely."""
    found, last = _Found(GO), {}
    for number, line in enumerate(text.split("\n"), 1):
        if match := GO_SUM.match(line):
            version = match[2].removeprefix("v")
            place = order(GO, version)
            if place and (match[1] not in last or last[match[1]][0] < place):
                last[match[1]] = place, version, number
    for name, (_, version, number) in last.items():
        found.add(name, version, number)
    for package in found.lock.packages:
        package.guess = True
    return found.lock


# --- Java ---------------------------------------------------------------------------

GRADLE_LINE = re.compile(r"([^\s:#=]++:[^\s:=]++):([^\s:=]++)(?:=(\S*+))?\s*+")
GRADLE_TOOLS = re.compile(
    r"test.*|.*Test[A-Z].*|(?:.*[a-z])?(?:checkstyle|pmd|spotbugs|jacoco|ktlint|detekt|"
    r"errorprone|spotless)[a-zA-Z]*|.*annotationProcessor|.*AnnotationProcessor|classpath",
)


def gradle_lock(text):
    """Every line names the configurations that a version belongs to."""
    found = _Found(MAVEN)
    for number, line in enumerate(text.split("\n"), 1):
        if not (match := GRADLE_LINE.fullmatch(line)):
            continue
        places = [place for place in (match[3] or "").split(",") if place]
        only = None
        if places:
            only = all(GRADLE_TOOLS.fullmatch(place) for place in places)
        found.add(match[1], match[2], number, development=only)
    return found.lock


PURL = re.compile(r"pkg:maven/([^/@?]++)/([^/@?]++)@([^/@?]++)(?:\?.*+)?")


def maven_lock(text):
    """lockfile.json of the Maven Lockfile plugin. Other files have this name as well."""
    try:
        content = _json(text)
    except Broken:
        return Lock()
    found, lines = _Found(MAVEN), _Lines(text)
    if not isinstance(content.get("dependencies"), list) or "groupId" not in text:
        return found.lock
    waiting = [(entry, None) for entry in reversed(content["dependencies"])]
    while waiting:
        entry, way = waiting.pop()
        entry = _object(entry)
        if match := PURL.fullmatch(_text(entry.get("artifact"))):
            line, group = lines.value(match[0]), match[1]
            name, version = match[2], match[3]
        else:
            name, group = _text(entry.get("artifactId")), _text(entry.get("groupId"))
            line, version = lines.value(name), entry.get("version")
        name = f"{group}:{name}"
        if entry.get("included") is not False:
            place = found.add(
                name,
                version,
                line,
                development=entry.get("scope") == "test",
                direct=way is None,
            )
            if place is not None and way:
                package = found.lock.packages[place]
                package.through = package.through or (*way, False)
        way = (way[0] if way else name), name
        waiting += [(child, way) for child in reversed(_list(entry.get("children")))]
    return found.lock


# --- What a project asks for ----------------------------------------------------------


@dataclass(slots=True)
class Asked:
    """What a manifest asks for, as (name, range): for the program and for development."""

    live: set = field(default_factory=set)
    development: set = field(default_factory=set)


def package_json(text):
    content, asked = _json(text), Asked()
    for kind in (*LIVE, "devDependencies"):
        chosen = asked.development if kind == "devDependencies" else asked.live
        for name, version in _object(content.get(kind)).items():
            if isinstance(version, str):
                chosen.add((name, version.removeprefix("npm:")))
    return asked


def pyproject(text):
    content, asked = _toml(text), Asked()
    project = _object(content.get("project"))
    poetry = _object(_object(content.get("tool")).get("poetry"))
    groups = [(True, project.get("dependencies"))]
    groups += [
        (True, g) for g in _object(project.get("optional-dependencies")).values()
    ]
    groups += [(True, list(_object(poetry.get("dependencies"))))]
    groups += [(False, list(_object(poetry.get("dev-dependencies"))))]
    for name, group in _object(content.get("dependency-groups")).items():
        groups.append((not DEVELOPMENT.fullmatch(name), group))
    for name, group in _object(poetry.get("group")).items():
        needed = list(_object(_object(group).get("dependencies")))
        groups.append((not DEVELOPMENT.fullmatch(name), needed))
    for live, names in groups:
        for match in map(NAMED.match, filter(None, map(_text, _list(names)))):
            if match and match[1].lower() != "python":
                chosen = asked.live if live else asked.development
                chosen.add((_normal(match[1]), ""))
    return asked


GRADLE_ASKS = re.compile(
    r"^[ \t]*+(?:\w*[iI]mplementation|\w*[aA]pi|compile|runtime|\w*[oO]nly)\b[ (]",
    re.MULTILINE,
)


@dataclass(slots=True)
class Pom(Asked):
    """What one pom.xml, or one profile in it, says itself. See maven_project."""

    # groupId, artifactId and version, of the file and of its parent.
    own: dict = field(default_factory=dict)
    parent: dict = field(default_factory=dict)
    properties: dict = field(default_factory=dict)
    # (groupId, artifactId, type, classifier): the entry in dependencyManagement
    managed: dict = field(default_factory=dict)
    # Those of them whose key has a ${name}, as (key, entry).
    unnamed: list = field(default_factory=list)
    # (entry with its line, whether only the build has it, its profile or None)
    needed: list = field(default_factory=list)
    # Whether a profile is active: None without the option -P, "default" or "maybe".
    active: str | None = None
    count: int = 0  # values in the file


def _pom_key(entry):
    kind, classifier = entry.get("type") or "jar", entry.get("classifier", "")
    return entry.get("groupId"), entry.get("artifactId"), kind, classifier


def pom_xml(text):
    """No entity is ever expanded, and nothing is fetched."""
    pom, position, lines, count = Pom(), 0, _Lines(text), 0
    above, starts, entry, profiles = [], [], {}, []
    while match := XML.search(text, position):
        position = match.end()
        if match["name"] is None:
            end = "-->" if match["comment"] is not None else "]]>"
            position = text.find(end, position) + len(end)
            if position < len(end):
                raise Broken
            continue
        name = match["name"]
        if not match["end"]:
            if name == "dependency":
                entry = {"line": lines.at(match.start())}
            elif name == "profile" and above == ["project", "profiles"]:
                profiles.append(Pom(own=pom.own, parent=pom.parent))
            if match["rest"].endswith("/"):
                if above == ["project", "parent"]:
                    pom.parent[name] = ""
                continue
            above.append(name)
            starts.append(position)
            if len(above) > MAX_DEPTH:
                raise RecursionError
            continue
        if not above or above.pop() != name:
            raise Broken
        start = starts.pop()
        value = (
            text[start : match.start()].strip() if match.start() - start < 300 else ""
        )
        profile = profiles[-1] if above[:3] == PROFILE and profiles else None
        chosen, inner = profile or pom, above[3:] if profile else above[1:]
        if above == ["project", "parent"]:
            pom.parent[name] = value
        elif above == ["project"] and name in ("groupId", "artifactId", "version"):
            pom.own[name] = value
        elif profile and inner == ["activation"]:
            if name != "activeByDefault":
                profile.active = profile.active or "maybe"
            elif value == "true":
                profile.active = "default"
        elif inner == ["properties"]:
            chosen.properties[name] = value
        elif above[-1:] == ["dependency"]:
            entry[name] = value
        elif inner == ["dependencyManagement", "dependencies"]:
            chosen.managed.setdefault(_pom_key(entry), entry)
        elif name == "dependency" and "dependencyManagement" not in above:
            pom.needed.append((entry, "plugin" in above, profile))
        else:
            continue
        count += 1
        if count > MAX_POM:
            raise MemoryError
    if above:
        raise Broken
    _pom_profiles(pom, profiles)
    pom.count = count
    if pom.needed:
        pom.live.add(("", ""))
    return pom


def _pom_profiles(pom, profiles):
    """Put in what profiles change without being asked for. None is an unknown value.

    One that is active by default is so only if no other one of the file is active.
    """
    sure = all(profile.active != "maybe" for profile in profiles)
    for profile in profiles:
        if profile.active:
            for name, value in profile.properties.items():
                if pom.properties.get(name) != value:
                    pom.properties[name] = value if sure else None
            for key, entry in profile.managed.items():
                if pom.managed.get(key, {}).get("version") != entry.get("version"):
                    pom.managed[key] = entry if sure else {**entry, "version": None}
        if not sure:
            profile.active = profile.active and "maybe"
    for each in (pom, *profiles):
        each.unnamed = [
            (key, entry)
            for key, entry in each.managed.items()
            if any("${" in (part or "") for part in key)
        ]


PROFILE = ["project", "profiles", "profile"]
PLACE = ("groupId", "artifactId", "version")
POM_VALUE = re.compile(r"\$\{([^${}]{1,200})\}")
POM_OWN = re.compile(r"(?:project\.|pom\.)?(parent\.)?(groupId|artifactId|version)")
# Maven asks the repository for these, and they are another version every time.
MOVING = re.compile(r"LATEST|RELEASE|.*-SNAPSHOT", re.IGNORECASE)


class _Poms:
    """All pom.xml files of a project together."""

    def __init__(self, poms):
        self.poms, self.left = poms, MAX_LOOKED_UP
        self.keys = {}  # {(file or profile, profile): entries whose key had a ${name}}

    def chain(self, path):
        """The file and its parents that stand in the project, the nearest first."""
        chain, seen = [], set()
        while path in self.poms and path not in seen and len(chain) < 20:
            pom = self.poms[path]
            if chain and any(
                chain[-1].parent.get(part) != self.own(part, pom) for part in PLACE
            ):
                break
            chain.append(pom)
            seen.add(path)
            place = pom.parent.get("relativePath", "../pom.xml") if pom.parent else ""
            if not place:
                break
            path = posixpath.normpath(posixpath.join(posixpath.dirname(path), place))
            if path not in self.poms:
                path = posixpath.join(path, "pom.xml")
        return chain

    @staticmethod
    def own(part, pom):
        value = pom.own.get(part)
        return value or (None if part == "artifactId" else pom.parent.get(part))

    def value(self, name, chain):
        """What ${name} stands for, or None. The nearest file decides."""
        self.left -= len(chain)
        if self.left < 0:
            raise MemoryError
        for pom in chain:
            if name in pom.properties:
                return pom.properties[name]
        if found := POM_OWN.fullmatch(name):
            if found[1]:
                return chain[0].parent.get(found[2])
            return self.own(found[2], chain[0])
        return None

    def filled(self, text, chain):
        """The text with the values of its ${names}, or "" if one is not known."""
        text = text or ""
        for _ in range(10):
            if "${" not in text:
                return text
            values = [self.value(name, chain) for name in POM_VALUE.findall(text)]
            if not values or None in values or len(text) > 300:
                break
            values = iter(values)
            text = POM_VALUE.sub(lambda match: next(values), text)
        return ""

    def key(self, key, chain):
        return tuple(self.filled(part, chain) or part for part in key)

    def lock(self, chain, own):
        found, self.keys = _Found(MAVEN), {}
        for entry, build, profile in chain[0].needed:
            nearest = [profile, *chain] if profile else chain
            if not build:
                entry = {**self.managed(entry, nearest), **entry}
            place = [self.filled(entry.get(part), nearest) for part in PLACE]
            group, name, version = place
            if tuple(place) in own or MOVING.fullmatch(version):
                continue
            if NAMES[MAVEN].fullmatch(f"{group}:{name}") and VERSION.fullmatch(version):
                found.add(
                    f"{group}:{name}",
                    version,
                    entry["line"],
                    development=build or entry.get("scope") == "test",
                    direct=True,
                    foreign=entry.get("scope") == "system",
                    optional=bool(profile and profile.active != "default"),
                )
        return found.lock

    def managed(self, entry, chain):
        """The entry of dependencyManagement for a dependency. The nearest one counts
        as a whole."""
        key = self.key(_pom_key(entry), chain)
        for pom in chain:
            if key in pom.managed:
                return pom.managed[key]
            place = id(pom), id(chain[0])
            if place not in self.keys:
                known = self.keys[place] = {}
                for other, managed in pom.unnamed:
                    known.setdefault(self.key(other, chain), managed)
            if key in self.keys[place]:
                return self.keys[place][key]
        return {}


def maven_project(poms):
    """(path, Lock) with the versions that the files name for what they ask for.

    Maven takes exactly these. What those packages bring along stands in no file. The Lock
    is None if the names in a file refer to each other too often.
    """
    project, own = _Poms(poms), set()
    chains = {path: project.chain(path) for path in poms}
    for path in sorted(poms, key=lambda path: (len(poms[path].needed), path)):
        try:
            place = (project.own(part, poms[path]) for part in PLACE)
            own.add(tuple(project.filled(part, chains[path]) for part in place))
        except MemoryError:
            break
    project.left = MAX_LOOKED_UP
    for path in sorted(poms, key=lambda path: (len(poms[path].needed), path)):
        try:
            yield path, project.lock(chains[path], own)
        except MemoryError:
            yield path, None


def gradle(text):
    return Asked({("", "")} if GRADLE_ASKS.search(text) else set())


def settle(lock, manifests):
    """Work out what the project asks for itself and what only development needs, with
    the manifests of the same project."""
    graph = lock.graph
    if graph is None or not any(asked.live | asked.development for asked in manifests):
        return

    def numbers(pairs, sure=False):
        chosen = (graph.answers.get(pair, ()) for pair in pairs)
        return {
            index for each in chosen if not sure or len(each) == 1 for index in each
        }

    def reach(starts):
        return _reach(starts, lambda index: numbers(graph.needs[index]))

    asked = [
        {pair for each in manifests for pair in each.live},
        {pair for each in manifests for pair in each.development},
    ]
    _lead(
        lock.packages,
        dict(enumerate(graph.places)),
        [numbers(pairs, sure=True) for pairs in asked],
        lambda index: sorted(numbers(graph.needs[index], sure=True)),
    )
    if graph.rated:
        return
    live, tools = map(numbers, asked)
    goes_live = reach(live)
    known = goes_live | reach(tools)
    answers = {}
    for index, place in enumerate(graph.places):
        if place is not None:
            only = index not in goes_live if index in known else None
            answers.setdefault(place, []).append(only)
    for place, only in answers.items():
        lock.packages[place].development = (
            False if False in only else None if None in only else True
        )


# --- Files --------------------------------------------------------------------------

FILES = {
    "package-lock.json": package_lock,
    "npm-shrinkwrap.json": package_lock,
    "pnpm-lock.yaml": pnpm_lock,
    "yarn.lock": yarn_lock,
    "bun.lock": bun_lock,
    "poetry.lock": poetry_lock,
    "uv.lock": uv_lock,
    "pdm.lock": pdm_lock,
    "pipfile.lock": pipfile_lock,
    "go.mod": go_mod,
    "go.sum": go_sum,
    "gradle.lockfile": gradle_lock,
    "buildscript-gradle.lockfile": gradle_lock,
    "lockfile.json": maven_lock,
}
PYLOCK = re.compile(r"pylock(?:\.[^./]+)?\.toml")
REQUIREMENTS = re.compile(
    r"(?:.*/)?(?:[^/]*requirements[^/]*\.txt|requirements/[^/]+\.txt)"
)
# Its content is binary, so it can only be named.
UNREADABLE = "bun.lockb"
MANIFESTS = {
    "package.json": package_json,
    "pyproject.toml": pyproject,
    "pom.xml": pom_xml,
    "build.gradle": gradle,
    "build.gradle.kts": gradle,
}


def reader(path):
    path = path.lower()
    name = path.rpartition("/")[2]
    if PYLOCK.fullmatch(name):
        return pylock
    if REQUIREMENTS.fullmatch(path):
        return requirements
    return FILES.get(name)


def _for_development(path):
    """requirements-dev.txt says in its name what it is for."""
    words = re.split(r"[-_./]+", path.lower().removesuffix(".txt"))
    return any(DEVELOPMENT.fullmatch(word) for word in words[-3:])


def read(path, text):
    """Return the Lock of a lock file or the Asked of a manifest."""
    name = path.lower().rpartition("/")[2]
    if name == UNREADABLE:
        return Lock(problem=UNSUPPORTED)
    if name in MANIFESTS:
        try:
            return MANIFESTS[name](text)
        except (Broken, RecursionError):
            return Asked({("", "")} if "<dependency>" in text else set())
    chosen = reader(path)
    try:
        lock = chosen(text)
    except Broken:
        return Lock(problem=BROKEN)
    except RecursionError:
        return Lock(problem=NESTED)
    if chosen is requirements and _for_development(path) or name.startswith("buildscr"):
        for package in lock.packages:
            package.development = True
    return lock
