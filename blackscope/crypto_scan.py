"""Examine a directory with the analyzers and put the results into the report's form."""

import json
import os
import re
from hashlib import sha256

from . import crypto_project, crypto_registry, stopping
from .crypto_analysis import BESIDE, FAILED
from .crypto_catalog import (
    CLASSES,
    EXCHANGE,
    OUTDATED,
    POST_QUANTUM,
    PURPOSES,
    VULNERABLE,
)
from .crypto_recommend import recommend
from .crypto_walk import MAX_PATH, Walk, shown
from .doctor import version
from .policy import stamp

SCHEMA = "blackscope-crypto/1"
FOUND = "found-in-code"
MAX_USES = 20_000
MAX_HINTS = 2000
MAX_PLACES = 100
MAX_SIZE = 20_000_000
TEST = re.compile(
    r"(?i)(?:^|.*/)(?:tests?|testing|__tests__|spec|specs|testdata|e2e)/.*|"
    r"(?:.*/)?(?:test_[^/]*|[^/]*_test\.(?:py|go)|conftest\.py|"
    r"[^/]*\.(?:test|spec)\.[cm]?[jt]sx?)"
)
JAVA_TEST = re.compile(
    r"(?:.*/)?(?:Test[A-Z][^/]*|[^/]*(?:Test|Tests|TestCase|IT))\.java"
)
# Where Maven and Gradle keep the code of the application, whatever its names say.
JAVA_MAIN = re.compile(r"(?:^|/)src/main/(?:java|kotlin|resources)/")
LIMITS = (
    "This scan looks at the use of cryptography only. It is not a check for other vulnerabilities.",
    "Each result is an observation by BlackScope, not a confirmed vulnerability. A person has to decide.",
    "A post-quantum algorithm is listed when the code names it. Whether the installed library can use it was not tried.",
    "Nothing found does not mean that nothing is there. Skipped files were not looked at.",
    "Names are followed from file to file in Python, JavaScript, TypeScript and Java, but not through everything, and in Go only inside a file. An algorithm chosen by a setting or at run time is not seen, or is listed as unknown.",
    "Code that calls cryptography through a library or a framework without a rule here is not seen.",
    "Hints are packages and imports without a visible use. They are not results.",
    "A result that is missing from a later scan is not present in that scan. That does not show that it was fixed.",
)


def limits(texts, alone):
    """The limits, and how many files were not followed with all that belongs to them."""
    if not alone:
        return list(texts)
    many = "1 file belongs" if len(alone) == 1 else f"{len(alone)} files belong"
    return [
        *texts,
        f"{many} to more code than cryptography is followed through. An algorithm or a size that comes from another file can be missing there.",
    ]


def is_test(path):
    if main := JAVA_MAIN.search(path):
        return bool(TEST.fullmatch(path[: main.start() + 1]))
    return bool(TEST.fullmatch(path) or JAVA_TEST.fullmatch(path))


def items(path, analysis):
    """One entry for each use, in the order of the file, with an ID that lasts."""
    seen, result = {}, []
    modern = any(
        POST_QUANTUM in use.classes() and use.settled() == EXCHANGE
        for use in analysis.uses
    )
    for use in sorted(
        analysis.uses, key=lambda u: (u.line, u.column, u.api, u.algorithm)
    ):
        algorithm = use.shown()
        same = path, use.api, algorithm
        seen[same] = seen.get(same, 0) + 1
        name = "\0".join((*same, str(seen[same])))
        classes, purpose, note = use.classes(), use.settled(), use.remark()
        if modern and VULNERABLE in classes and purpose == EXCHANGE:
            note = note or BESIDE
        result.append(
            {
                "id": "C-" + sha256(name.encode()).hexdigest()[:16],
                "path": path,
                "line": use.line,
                "column": use.column,
                "language": analysis.language,
                "api": use.api,
                "algorithm": algorithm,
                "parameters": dict(sorted(use.parameters.items())),
                "classes": classes,
                "purpose": purpose,
                "certainty": FOUND,
                "test_code": is_test(path),
                "note": note,
            }
        )
    return result


def _hints(path, analysis):
    return [
        {
            "path": path,
            "line": hint.line,
            "language": analysis.language,
            "name": hint.name,
            "kind": hint.kind,
            "certainty": "hint",
            "note": hint.note,
        }
        for hint in analysis.hints
    ]


def written(path, analysis):
    """Return (entries, hints, problem). What cannot be written down is a problem."""
    try:
        found = items(path, analysis), _hints(path, analysis)
        json.dumps(found, ensure_ascii=False).encode()
        return *found, analysis.problem
    except Exception:
        return [], [], FAILED


def examine(path, content):
    """Return (entries, hints, problem) for one file that an analyzer wants."""
    analyzer = crypto_registry.choose(path, content[:4096])
    analysis = crypto_registry.analyze(analyzer, path, content)
    return written(path, analysis)


def inventory(entries):
    """Everything that was seen, by algorithm, including what is not a finding."""
    result = {}
    for entry in entries:
        name = entry["algorithm"], tuple(entry["classes"])
        row = result.setdefault(
            name,
            {
                "algorithm": name[0],
                "classes": list(name[1]),
                "uses": 0,
                "places": [],
            },
        )
        row["uses"] += 1
        if len(row["places"]) < MAX_PLACES:
            row["places"].append(
                {
                    field: entry[field]
                    for field in ("path", "line", "column", "api", "note")
                }
            )
    return [result[name] for name in sorted(result)]


class Hints:
    """The hints of each file. All are counted, but only MAX_HINTS are kept."""

    def __init__(self):
        self.kept, self.told, self.held = {}, {}, 0

    def set(self, path, hints):
        self.held -= len(self.kept.get(path, ()))
        self.kept[path] = hints[: MAX_HINTS - self.held]
        self.held += len(self.kept[path])
        self.told[path] = len(hints)

    def all(self):
        return [hint for kept in self.kept.values() for hint in kept]

    def count(self):
        return sum(self.told.values())


class _Results:
    """What was found so far. A file that would make it too large is cut and said so."""

    def __init__(self, walk):
        self.walk, self.size, self.count = walk, 0, 0
        self.entries, self.hints = {}, Hints()

    def add(self, path, analysis):
        walk = self.walk
        found, hints, problem = self._kept(*written(path, analysis))
        if problem and not found:
            walk.skip(path, problem)
        elif problem:
            walk.partial(path, problem)
        else:
            walk.found += 1
            walk.examined += 1
        self.entries[path] = found
        self.hints.set(path, hints)

    def _kept(self, found, hints, problem):
        for count, entry in enumerate(found):
            self.size += len(json.dumps(entry)) + 200
            self.count += 1
            if self.count > MAX_USES or self.size > MAX_SIZE:
                self.walk.limit("result-limit")
                return found[:count], hints, "result-limit"
        return found, hints, problem

    def change(self, path, analysis):
        """Replace what a file showed alone by what it shows together with others."""
        found, hints, problem = written(path, analysis)
        if problem == FAILED:
            return
        old = self.entries.get(path, ())
        self.count -= len(old)
        self.size -= sum(len(json.dumps(entry)) + 200 for entry in old)
        self.entries[path], *_ = self._kept(found, hints, None)
        self.hints.set(path, hints)


class Links:
    """What files say about each other, by kind, until all of them are read."""

    def __init__(self):
        self.held, self.size, self.alone = {}, 0, []

    def add(self, path, shown, size):
        """Keep what crypto_project.shows gave. Too much, and the file stays alone."""
        self.size += size
        if self.size < crypto_project.MAX_KEPT:
            self.held.setdefault(shown[0], {})[path] = shown[1]
        else:
            self.alone.append(path)

    def languages(self):
        return [name for name in self.held if name in crypto_project.LANGUAGES]

    def known(self, language):
        """What settings say about the names in this language."""
        if language != "javascript":
            return {}
        found = self.held.get(crypto_project.SETTINGS, {})
        return {path: value for path, value in found.items() if value}


def scan(directory, *, private=None, left_out=None, progress=lambda text: None):
    """Read one directory and return what was found, without a record."""
    walk = Walk(directory, private)
    if left_out:
        walk.add(left_out)
    results, together, held, links = _Results(walk), {}, 0, Links()
    for count, (path, analyzer, content) in enumerate(walk.files(), 1):
        stopping.check()
        analysis = crypto_registry.analyze(analyzer, path, content)
        if hasattr(analyzer, "connect"):
            # Settings files can include each other, so they are judged together.
            together.setdefault(analyzer, {})[path] = analysis
            held += len(analysis.uses) + len(analysis.hints)
            if held > MAX_USES:
                walk.limit("result-limit")
        else:
            results.add(path, analysis)
        shown, problem = crypto_registry.guarded(
            lambda p=path, a=analysis, c=content: crypto_project.shows(p, a, c)
        )
        if shown:
            links.add(path, shown, len(content))
        elif problem:
            links.alone.append(path)
        if count % 500 == 0:
            progress(f"Read {count} files of code and settings")
    for language in links.languages():
        changed, cut = crypto_project.connect(
            language,
            [*links.held[language].values()],
            links.known(language),
            crypto_registry.guarded,
            crypto_project.one_by_one(crypto_registry.guarded, stopping.check),
            is_test,
        )
        links.alone += cut
        for file in changed:
            results.change(file.path, file.analysis)
    for analyzer, analyses in together.items():
        try:
            analyzer.connect(analyses)
        except Exception:
            for analysis in analyses.values():
                analysis.problem = analysis.problem or FAILED
        for path, analysis in analyses.items():
            results.add(path, analysis)
    entries = [entry for found in results.entries.values() for entry in found]
    entries.sort(key=lambda e: (e["path"], e["line"], e["column"]))
    return {
        "complete": walk.complete,
        "entries": entries,
        "hints": results.hints.all(),
        "hint_count": results.hints.count(),
        "alone": sorted(links.alone),
        "files": {
            "found": walk.found,
            "examined": walk.examined,
            "partly_examined": walk.partly,
            "skipped": walk.counts.total(),
        },
        "skipped": {
            "counts": dict(sorted(walk.counts.items())),
            "entries": walk.entries,
            "not_listed": walk.not_listed,
        },
    }


def report(at, directory, result, *, source=None):
    """The complete report, still without a record ID. The rest is written from it."""
    entries = result["entries"]
    found = [entry for entry in entries if entry["classes"]]
    recommendations, sources = recommend(found)
    wanted = {}
    for entry in recommendations:
        for item in entry["items"]:
            wanted.setdefault(item, []).append(entry["id"])
    found = [item | {"recommendations": wanted.get(item["id"], [])} for item in found]
    return {
        "schema": SCHEMA,
        "date": stamp(at),
        "tool": {"name": "blackscope", "version": version()},
        "directory": shown(os.path.basename(directory))[:MAX_PATH] or "/",
        "source": source,
        "complete": result["complete"],
        "summary": {
            "files": result["files"],
            "findings": sum(
                VULNERABLE in item["classes"] or OUTDATED in item["classes"]
                for item in found
            ),
            "classes": {
                name: sum(name in item["classes"] for item in found) for name in CLASSES
            },
            "purposes": {
                name: sum(name == item["purpose"] for item in found)
                for name in PURPOSES
            },
            "in_test_code": sum(item["test_code"] for item in found),
            "hints": result["hint_count"],
        },
        "recommendations": recommendations,
        "items": found,
        "inventory": inventory(entries),
        "hints": result["hints"],
        "skipped": result["skipped"],
        "general": None,
        "sources": sources,
        "limits": limits(LIMITS, result["alone"]),
    }
