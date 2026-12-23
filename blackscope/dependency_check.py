"""Compare the versions in a project's lock files with published advisories, offline.

A result names a package only if an advisory names it too. All other words are fixed text
of BlackScope, because advisories and lock files are written by strangers.
"""

import pickle
import re
import zlib
from collections import Counter
from dataclasses import dataclass

from . import dependency_locks as locks
from .crypto_analysis import COMPLEX
from .dependency_advisories import (
    CRITICAL,
    HIGH,
    LEVELS,
    LOW,
    MALICIOUS,
    MODERATE,
    UNRATED,
    UNSURE,
    Advisories,
    TooMuch,
    dates,
)
from .dependency_versions import major
from .guidance import many
from .weakness import CHECK, FOUND, MAX_SUBJECT, Weakness
from .weakness_recommend import ordinary
from .workers import plain

NAME = "dependencies"
RULE = "known-vulnerable-dependency"
LARGEST = 32 * 1024 * 1024
NO_LOCK = "no-lock-file"
NO_DATA = "no-advisory-data"
NOT_READ = "package-not-compared"
# For all lock files of a project. Fifty real ones together have about 34,000.
MOST_PACKAGES = 500_000
MOST_VALUES = 1_500_000  # in all pom.xml files
MOST_IDS = 5
# Packages for Python that allow only some versions of each other.
TOGETHER = ("fastapi", "starlette"), ("flask", "werkzeug")

# What an attacker can do, by weakness number. The first one that fits is named.
CODE = 94, 95, 77, 78, 88, 434, 502, 829, 913, 1336
EFFECTS = (
    (CODE, "run code or commands"),
    ((1321, 915), "change properties of objects that the program relies on"),
    (
        (287, 288, 289, 290, 294, 306, 307, 345, 346, 347, 384, 613, 798),
        "get past a sign-in or identity check",
    ),
    ((269, 276, 284, 285, 639, 668, 732, 862, 863), "reach what they may not"),
    ((89, 943), "change database commands"),
    ((22, 23, 24, 29, 35, 36, 59, 73, 611), "reach files that they should not"),
    ((918, 441), "make the server send requests to other addresses"),
    ((79, 80, 83, 87, 116), "put script into a page"),
    ((444, 93, 113, 74), "smuggle content into requests or answers"),
    ((352, 1385), "act through a signed-in visitor's browser"),
    ((601,), "send visitors to another site"),
    (
        (200, 201, 203, 209, 212, 312, 359, 497, 522, 524, 532),
        "read private information",
    ),
    (
        (295, 310, 311, 326, 327, 328, 330, 331, 338, 354),
        "weaken encryption or signatures",
    ),
    (
        (119, 120, 121, 122, 125, 190, 415, 416, 787, 824, 843, 908),
        "damage the program's memory",
    ),
    (
        (
            400,
            401,
            404,
            405,
            407,
            409,
            476,
            617,
            674,
            770,
            772,
            789,
            834,
            835,
            1050,
            1333,
        ),
        "slow the program down or stop it",
    ),
)
# The program that wrote a lock file. It decides how a version is raised.
TOOLS = {
    "package-lock.json": "npm",
    "npm-shrinkwrap.json": "npm",
    "pnpm-lock.yaml": "pnpm",
    "yarn.lock": "yarn",
    "bun.lock": "bun",
    "bun.lockb": "bun",
    "poetry.lock": "poetry",
    "uv.lock": "uv",
    "pdm.lock": "pdm",
    "pipfile.lock": "pipenv",
    "go.mod": "go",
    "go.sum": "go",
    "gradle.lockfile": "gradle",
    "buildscript-gradle.lockfile": "gradle",
    "lockfile.json": "maven",
    "pom.xml": "maven",
}
# npm puts this empty package in the place of a malicious one that it removed.
HOLDING = re.compile(r"0\.0\.1-security(?:\.[0-9]+)?")
NPM_TOOLS = ("npm", "pnpm", "yarn", "bun")
INDEXES = {
    **dict.fromkeys(NPM_TOOLS, locks.NPM),
    "go": locks.GO,
    "gradle": locks.MAVEN,
    "maven": locks.MAVEN,
}
PYTHON_TOOLS = ("poetry", "uv", "pdm", "pipenv", "pip")
# Which lock files answer for a manifest.
ANSWERS = {
    "package.json": NPM_TOOLS,
    "pyproject.toml": PYTHON_TOOLS,
    "pom.xml": ("maven",),
    "build.gradle": ("gradle",),
    "build.gradle.kts": ("gradle",),
}
RATED = {
    MALICIOUS: "malicious",
    CRITICAL: "advisory-critical",
    HIGH: "advisory-high",
    MODERATE: "advisory-moderate",
    LOW: "advisory-low",
}
PATCHED = (
    "Does the project's own patch of this package repair what the advisories name?"
)
DISAGREE = "The advisory databases disagree about this version. Is it affected?"
FOREIGN = "This package came from another address and not from the package index. Is it the same code as this version there?"
PROFILE = (
    "Only a profile in pom.xml asks for this package. Do you build with that profile?"
)
GUESSED = "Is this version part of the program? go list -m all shows it."
NOT_COMPARED = "The advisory gives its versions in a form that Go cannot compare. Is this one affected?"


def _file(path):
    return path.lower().rpartition("/")[2]


def _folder(path):
    return path.rpartition("/")[0]


def _around(folder):
    """The folder and all around it, up to the project itself."""
    yield folder
    while folder:
        folder = _folder(folder)
        yield folder


def _tool(path):
    return TOOLS.get(_file(path), "pip")


@dataclass(slots=True)
class Held:
    """A Lock kept small, because all lock files of a project wait for each other."""

    data: bytes
    count: int
    loose: int
    unread: int
    whole: bool
    problem: str | None

    def lock(self):
        return plain(zlib.decompress(self.data))


@dataclass(slots=True)
class HeldPom:
    """A Pom kept small, for the same reason."""

    data: bytes
    count: int
    live: frozenset
    development: frozenset = frozenset()

    def pom(self):
        return pickle.loads(zlib.decompress(self.data))  # noqa: S301


def _poms(project, facts):
    """The pom.xml files up to the limit, the small ones first."""
    held = {path: fact for path, fact in facts.items() if isinstance(fact, HeldPom)}
    result, count = {}, 0
    for path, fact in sorted(held.items(), key=lambda pair: (pair[1].count, pair[0])):
        count += fact.count
        if count > MOST_VALUES:
            project.partial(path, COMPLEX)
        else:
            result[path] = fact.pom()
    return result


def _held(lock):
    return Held(
        zlib.compress(pickle.dumps(lock), 1),
        len(lock.packages),
        lock.loose,
        lock.unread,
        lock.whole,
        lock.problem,
    )


def indexes(paths):
    """The package indexes of the lock files among paths."""
    tools = {_tool(path) for path in paths if locks.reader(path) is not None}
    return {INDEXES.get(tool, locks.PYPI) for tool in tools}


def ages(paths):
    """{package index: day of the newest advisory kept} for the lock files among paths."""
    wanted = indexes(paths)
    return {name: day[:10] for name, day in dates().items() if name in wanted}


def wants(path, head):
    name = _file(path)
    return (
        name in locks.MANIFESTS
        or name == locks.UNREADABLE
        or locks.reader(path) is not None
    )


def read(file):
    content = file.content
    if content[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = content.decode("utf-16", "replace")
    else:
        text = content.removeprefix(b"\xef\xbb\xbf").decode("utf-8", "replace")
    found = locks.read(file.path, text.replace("\r\n", "\n"))
    if isinstance(found, locks.Pom):
        data = zlib.compress(pickle.dumps(found), 1)
        return HeldPom(data, found.count, frozenset(found.live))
    return _held(found) if isinstance(found, locks.Lock) else found


def effect(weaknesses, level):
    # Who rates it low does not mean that anybody can run code through it.
    for numbers, words in EFFECTS[level == LOW :]:
        if not set(numbers).isdisjoint(weaknesses):
            return words
    return None


def _what(hits):
    level = hits[0][0][2]
    if level == MALICIOUS:
        return "This version of the package was published to do harm."
    text = "This version of the package has a published advisory"
    if len(hits) > 1:
        text = f"This version of the package has {len(hits)} published advisories"
    rated = "" if level == UNRATED else f", rated {level}"
    if len(hits) > 1 and rated:
        rated = f". The most serious is rated {level}"
    words = next(
        (w for r, _, _ in hits if r[2] == level and (w := effect(r[3], level))), None
    )
    return f"{text}{rated}." + (f" An attacker could {words}." if words else "")


def _way(package):
    """How the project gets a package. Only ordinary names of others are repeated."""
    first, last, more = package.through or (None, None, False)
    if not (first and last and ordinary(first) and ordinary(last)):
        if package.ecosystem == locks.GO:
            return "Another package brings it in. go mod why -m shows which one."
        return "Another package brings it in."
    text = f"It comes with {first}, which the project asks for itself"
    text += "." if first == last else f", through {last}."
    return text + (" It comes in other ways too." if more else "")


def _family(package):
    """What packages that are made for each other have in common, or None."""
    if package.ecosystem == locks.PYPI:
        return next((names for names in TOGETHER if package.name in names), None)
    if package.ecosystem != locks.NPM or package.name.startswith("@types/"):
        return None
    name = package.name.removeprefix("@").partition("/")[0]
    return "react" if name == "react-dom" else name


def _together(package, names):
    """Name the others of the family that need an update in the same lock file."""
    names = [name for name in names[: MOST_IDS + 1] if name != package.name]
    if not names:
        return ""
    return (
        f" It belongs together with {', '.join(names)}, also in this list. Raise them in "
        "one step, and start the app before you go on. The tests alone may not show a "
        "mismatch."
    )


def _note(package, hits, repaired):
    level, parts = hits[0][0][2], []
    if level == MALICIOUS:
        parts.append(
            "Remove it. Replace every password, key and token on computers that installed it."
        )
    elif repaired is None:
        parts.append("No version is named that repairs everything.")
    else:
        parts.append(f"The lowest version without a known advisory is {repaired}.")
        parts.append(
            "That is a small update."
            if major(package.version) == major(repaired)
            else "That is a new main version, so read what changed first."
        )
    if package.development:
        parts.append("Only development needs this package.")
    if package.direct:
        parts.append("The project asks for it itself.")
    elif package.direct is False:
        parts.append(_way(package))
    if level != MALICIOUS:
        parts.append("Whether the project uses the weak part was not checked.")
    named = [
        f"{record[0]} ({record[1]})" if record[1] else record[0]
        for record, _, _ in hits
    ]
    more = len(named) - MOST_IDS
    named = ", ".join(named[:MOST_IDS])
    parts.append(f"See {named}" + (f" and {many(more, 'other')}." if more > 0 else "."))
    return " ".join(parts)


def _question(package, hits):
    if package.patched:
        return PATCHED
    if package.foreign:
        return FOREIGN
    if package.optional:
        return PROFILE
    if package.guess:
        return GUESSED
    if any(doubt is None for _, _, doubt in hits):
        return None
    return NOT_COMPARED if hits[0][2] == UNSURE else DISAGREE


def _weakness(path, package, hits, repaired, together=""):
    hits = sorted(hits, key=lambda hit: (LEVELS.index(hit[0][2]), hit[0][0]))
    question = _question(package, hits)
    clear = [hit for hit in hits if hit[2] is None]
    doubtful = len(hits) - len(clear) if clear else 0
    hits = clear or hits
    facts = [RATED[hits[0][0][2]]] if hits[0][0][2] in RATED else []
    if package.development:
        facts.append("development-only")
    return Weakness(
        RULE,
        path,
        package.line,
        CHECK if question else FOUND,
        _what(hits),
        api=TOOLS.get(_file(path), "pip"),
        question=question,
        facts=tuple(facts),
        subject=f"{package.name} {package.version}"[:MAX_SUBJECT],
        note=_note(package, hits, repaired)
        + (f" It is unclear whether {doubtful} more apply." if doubtful else "")
        + together,
    )


def _manifests(facts, files):
    """{folder of a lock file: what the package.json files say that it speaks for}.

    That is the nearest lock file for npm packages, in the same folder or around it.
    """
    folders = {_folder(path) for path in files if _tool(path) in NPM_TOOLS}
    result = {}
    for path, asked in facts.items():
        if _file(path) == "package.json":
            near = next((f for f in _around(_folder(path)) if f in folders), None)
            if near is not None:
                result.setdefault(near, []).append(asked)
    return result


def _without_lock(facts, files):
    """Files that ask for packages while nothing says which versions came."""
    said = {p: held for p, held in files.items() if held.count or held.problem}
    exact = Counter(
        _folder(path)
        for path, held in said.items()
        if _tool(path) in PYTHON_TOOLS and not held.loose
    )
    said |= {path: held for path, held in files.items() if held.loose or held.unread}
    folders = {
        name: {_folder(path) for path in said if _tool(path) in tools}
        for name, tools in ANSWERS.items()
    }
    for path, held in files.items():
        if held.loose and not exact[_folder(path)]:
            yield path
    for path, asked in facts.items():
        if path not in files and asked.live | asked.development:
            if folders[_file(path)].isdisjoint(_around(_folder(path))):
                yield path


def _opened(path, files):
    """The Lock of one file. go.sum counts only where go.mod does not name everything."""
    lock = files[path].lock()
    chosen = files.get(path[: -len("go.sum")] + "go.mod")
    if _file(path) == "go.sum" and chosen:
        named = {package.name for package in chosen.lock().packages}
        lock.packages = [
            package
            for package in lock.packages
            if not chosen.whole and package.name not in named
        ]
    return lock


def _advisories(files):
    """{ecosystem: Advisories, or None if there is no copy} for all packages at once."""
    wanted = {}
    for path in files:
        for package in _opened(path, files).packages:
            wanted.setdefault(package.ecosystem, set()).add(package.name)
    result = {}
    for ecosystem, names in wanted.items():
        try:
            result[ecosystem] = Advisories(ecosystem, names)
        except FileNotFoundError:
            result[ecosystem] = None
    return result


def _few(project, files):
    """The files up to the limit. Those with very many packages take nothing from others."""
    kept, count = {}, 0
    for path, held in sorted(files.items(), key=lambda pair: (pair[1].count, pair[0])):
        count += held.count
        if count > MOST_PACKAGES:
            project.partial(path, COMPLEX)
        else:
            kept[path] = held
    return kept


def _compared(path, lock, known):
    results, families, stopped = [], {}, False
    try:
        results.extend(_affected(lock, known))
    except TooMuch:
        stopped = True
    for package, _, repaired in results:
        if repaired and package.direct is not False and ordinary(package.name):
            families.setdefault(_family(package), set()).add(package.name)
    families.pop(None, None)
    families = {family: sorted(names) for family, names in families.items()}
    for package, hits, repaired in results:
        names = families.get(_family(package), ())
        together = _together(package, names if package.name in names else ())
        yield _weakness(path, package, hits, repaired, together)
    if stopped:
        raise TooMuch


def _affected(lock, known):
    for package in lock.packages:
        advisories = known[package.ecosystem]
        if advisories is None:
            continue
        if package.ecosystem == locks.NPM and HOLDING.fullmatch(package.version):
            continue
        if hits := advisories.matching(package.name, package.version):
            yield package, hits, advisories.repaired(package.name, package.version)


def connect(project):
    facts = project.facts(NAME)
    files = {path: held for path, held in facts.items() if isinstance(held, Held)}
    missing = {*_without_lock(facts, files)}
    manifests = _manifests(facts, files)
    for path, lock in locks.maven_project(_poms(project, facts)):
        if lock is None:
            project.partial(path, COMPLEX)
        elif path in missing and lock.packages:
            files[path] = _held(lock)
    files = _few(project, files)
    known = _advisories(files)
    for path, held in files.items():
        lock, folder = _opened(path, files), _folder(path)
        if lock.graph and _tool(path) in NPM_TOOLS:
            locks.settle(lock, manifests.get(folder, ()))
        elif lock.graph and (
            asked := facts.get(f"{folder}/pyproject.toml".lstrip("/"))
        ):
            locks.settle(lock, [asked])
        if any(known[package.ecosystem] is None for package in lock.packages):
            project.partial(path, NO_DATA)
        if held.unread:
            project.partial(path, NOT_READ)
        try:
            yield from _compared(path, lock, known)
        except TooMuch:
            project.partial(path, COMPLEX)
    # The first reason counts, so one that says more came before.
    for path in sorted(missing):
        project.partial(path, NO_LOCK)
