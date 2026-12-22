"""Examine a directory with the analyzers and put the results into the report's form."""

import json
import os
import re
from hashlib import sha256

from . import crypto_project, crypto_registry, stopping, weakness_names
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
from .weakness import File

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
LIMITS = (
    "This scan looks at the use of cryptography only. It is not a check for other vulnerabilities.",
    "Each result is an observation by BlackScope, not a confirmed vulnerability. A person has to decide.",
    "A post-quantum algorithm is listed when the code names it. Whether the installed library can use it was not tried.",
    "Nothing found does not mean that nothing is there. Skipped files were not looked at.",
    "Names are followed inside one file. An algorithm chosen in another file, by a setting or at run time is not seen, or is listed as unknown.",
    "Code that calls cryptography through a library or a framework without a rule here is not seen.",
    "Hints are packages and imports without a visible use. They are not results.",
    "A result that is missing from a later scan is not present in that scan. That does not show that it was fixed.",
)


def is_test(path):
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


def _written(path, analysis):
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
    return _written(path, analysis)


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


class _Results:
    """What was found so far. A file that would make it too large is cut and said so."""

    def __init__(self, walk):
        self.walk, self.size, self.count = walk, 0, 0
        self.entries, self.hints = {}, {}

    def add(self, path, analysis):
        walk = self.walk
        found, hints, problem = self._kept(*_written(path, analysis))
        if problem and not found:
            walk.skip(path, problem)
        elif problem:
            walk.partial(path, problem)
        else:
            walk.found += 1
            walk.examined += 1
        self.entries[path], self.hints[path] = found, hints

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
        found, hints, problem = _written(path, analysis)
        if problem == FAILED:
            return
        old = self.entries.get(path, ())
        self.count -= len(old)
        self.size -= sum(len(json.dumps(entry)) + 200 for entry in old)
        self.entries[path], self.hints[path], _ = self._kept(found, hints, None)


def _names(path, content):
    """What package.json or tsconfig.json says about names, or None."""
    file = File(path, content, None)
    return crypto_registry.guarded(lambda: weakness_names.read(file))[0]


def scan(directory, *, private=None, left_out=None, progress=lambda text: None):
    """Read one directory and return what was found, without a record."""
    walk = Walk(directory, private)
    if left_out:
        walk.add(left_out)
    results, together, held = _Results(walk), {}, 0
    files, settings, modules, alone, size = [], {}, {}, [], 0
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
        if analysis.outline is not None:
            file, problem = crypto_registry.guarded(
                lambda p=path, a=analysis, c=content: crypto_project.File(p, a, c)
            )
            size += len(file.packed) if file else 0
            if file and size < crypto_project.MAX_KEPT:
                files.append(file)
            else:
                alone.append(path)
        elif path.rpartition("/")[2] == "go.mod":
            if name := crypto_project.name_of(content):
                modules[path] = name
        elif weakness_names.wants(path, b""):
            settings[path] = _names(path, content)
        if count % 500 == 0:
            progress(f"Read {count} files of code and settings")
    for analyzer, analyses in together.items():
        try:
            analyzer.connect(analyses)
        except Exception:
            for analysis in analyses.values():
                analysis.problem = analysis.problem or FAILED
        for path, analysis in analyses.items():
            results.add(path, analysis)
    changed, cut = crypto_project.connect(
        files, settings, modules, crypto_registry.guarded, stopping.check
    )
    for file in changed:
        results.change(file.path, file.analysis)
    entries = [entry for found in results.entries.values() for entry in found]
    entries.sort(key=lambda e: (e["path"], e["line"], e["column"]))
    hints = [hint for found in results.hints.values() for hint in found]
    return {
        "complete": walk.complete,
        "entries": entries,
        "hints": hints[:MAX_HINTS],
        "hint_count": len(hints),
        "alone": sorted({*alone, *cut}),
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


def report(at, directory, result, *, source=None, general=None):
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
        "general": general,
        "sources": sources,
        "limits": list(LIMITS),
    }
