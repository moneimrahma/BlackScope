"""The whole scan of `check`: one walk, several processes, one list of results.

The parent process opens the files, one after another. Other processes read their
content for cryptography and for weaknesses, each file alone. Then what was learned
from all files is judged together.
"""

from collections import Counter

from . import (
    crypto_registry,
    crypto_settings,
    stopping,
    weakness_registry,
    weakness_scan,
    workers,
)
from .crypto_analysis import FAILED, MAX_SOURCE
from .crypto_scan import MAX_HINTS, MAX_USES, written
from .crypto_walk import OTHER, Walk

LIMIT = "result-limit"
BATCH_FILES = 16
BATCH_BYTES = 128 * 1024
EVERY = 500


class _Both:
    """Chooses for both kinds of analyzers, so that every file is opened only once."""

    @staticmethod
    def choose(path, head):
        chosen = (
            crypto_registry.choose(path, head),
            weakness_registry.choose(path, head),
        )
        return chosen if any(chosen) else None

    @staticmethod
    def largest(path, chosen):
        return weakness_registry.largest(path, chosen[1]) if chosen[1] else MAX_SOURCE

    @staticmethod
    def raw(path, chosen):
        analyzer, detectors = chosen
        return (not analyzer or crypto_registry.raw(path, analyzer)) and (
            not detectors or weakness_registry.raw(path, detectors)
        )


def _numbers(chosen):
    """Which analyzers read a file, as numbers that can be sent to another process."""
    analyzer, detectors = chosen
    names = weakness_registry.DETECTORS
    return (
        crypto_registry.ANALYZERS.index(analyzer) if analyzer else None,
        tuple(names.index(detector) for detector in detectors or ()),
    )


def examine(path, content, analyzer, detectors):
    """Everything one file shows alone: (analysis, written results, facts, problem)."""
    analysis = result = None
    if analyzer is not None:
        chosen = crypto_registry.ANALYZERS[analyzer]
        analysis = crypto_registry.analyze(chosen, path, content)
        if not hasattr(chosen, "connect"):
            analysis, result = None, written(path, analysis)
    facts, problem = {}, None
    if detectors:
        chosen = [weakness_registry.DETECTORS[number] for number in detectors]
        facts, problem = weakness_scan.examine(path, chosen, content)
    return analysis, result, facts, problem


def _batches(files, languages):
    batch, size = [], 0
    for path, chosen, content in files:
        if chosen[0] not in (None, crypto_settings) and not chosen[1]:
            languages[path] = chosen[0].LANGUAGE
        batch.append((path, content, *_numbers(chosen)))
        size += len(content)
        if len(batch) == BATCH_FILES or size >= BATCH_BYTES:
            yield batch
            batch, size = [], 0
    if batch:
        yield batch


class _Outcome:
    """What is known about each file that was read, until all are counted."""

    def __init__(self):
        self.problems, self.learned, self.parts = {}, set(), Counter()
        self.entries, self.hints, self.told, self.full = [], [], 0, False

    def problem(self, path, reason):
        if reason:
            self.problems.setdefault(path, reason)

    def cryptography(self, path, found, hints, problem):
        room = MAX_USES - len(self.entries)
        if len(found) > room:
            found, problem, self.full = found[:room], LIMIT, True
        self.entries += found
        self.hints += hints[: MAX_HINTS - len(self.hints)]
        self.told += len(hints)
        if found:
            self.learned.add(path)
        self.problem(path, problem)

    def count(self, walk, paths):
        for path in paths:
            reason = self.problems.get(path)
            if not reason:
                walk.found += 1
                walk.examined += 1
            elif path in self.learned:
                walk.partial(path, reason)
                self.parts[reason] += 1
            else:
                walk.skip(path, reason)


def _read(walk, jobs, progress):
    """Read every file. Return what it showed, apart for both kinds."""
    outcome, facts, paths, languages, together = _Outcome(), {}, [], {}, {}
    with workers.Crew(examine, jobs) as crew:
        batches = _batches(walk.files(), languages)
        for (path, _, analyzer, _), result in crew.results(batches):
            paths.append(path)
            if len(paths) % EVERY == 0:
                progress(f"Read {len(paths)} files of code and settings")
            if result is None:
                outcome.problem(path, FAILED)
                continue
            analysis, found, some, problem = result
            for name, value in some.items():
                facts.setdefault(name, {})[path] = value
            if some:
                outcome.learned.add(path)
            outcome.problem(path, problem)
            if analysis is not None:
                together.setdefault(analyzer, {})[path] = analysis
            elif found is not None:
                outcome.cryptography(path, *found)
    for number, analyses in together.items():
        # Settings files can include each other, so they are judged together.
        _, wrong = crypto_registry.guarded(
            lambda n=number, a=analyses: crypto_registry.ANALYZERS[n].connect(a),
            weakness_scan.CONNECT_SECONDS,
        )
        for path, analysis in analyses.items():
            if wrong:
                analysis.problem = analysis.problem or wrong
            outcome.cryptography(path, *written(path, analysis))
    return outcome, facts, paths, languages


def _judge(project, jobs):
    """Let each detector judge the project in a process of its own."""

    def work(number):
        found, failed = weakness_scan.judge(
            project, [weakness_registry.DETECTORS[number]]
        )
        return found, failed, project.parts

    found, failed = [], []
    crypto_registry.guarded(lambda: project.routes, weakness_scan.CONNECT_SECONDS)
    wanted = [
        [(number,)]
        for number, detector in enumerate(weakness_registry.DETECTORS)
        if hasattr(detector, "connect")
    ]
    with workers.Crew(work, jobs) as crew:
        for (number,), result in crew.results(wanted):
            if result is None:
                failed.append(weakness_registry.DETECTORS[number].NAME)
                continue
            found += result[0]
            failed += result[1]
            for path, reason in result[2].items():
                project.partial(path, reason)
    return found, failed


def scan(directory, *, private=None, left_out=None, jobs=1, progress=lambda text: None):
    """Read one directory and return what was found, without a record."""
    walk = Walk(directory, private, _Both)
    if left_out:
        walk.add(left_out)
    outcome, facts, paths, languages = _read(walk, jobs, progress)
    progress("Following values from file to file")
    unread = {entry["path"]: entry["reason"] for entry in walk.entries}
    project = weakness_scan.Project(facts, paths, unread | outcome.problems)
    found, failed = _judge(project, jobs)
    del facts
    stopping.check()
    for path, reason in sorted(project.parts.items()):
        outcome.problem(path, reason)
    outcome.count(walk, paths)
    results = weakness_scan.entries(found)
    kept = results[: weakness_scan.MAX_RESULTS]
    outcome.entries.sort(key=lambda e: (e["path"], e["line"], e["column"]))
    only = {}
    for language in languages.values():
        only[language] = only.get(language, 0) + 1
    whole = not (failed or only or outcome.full or len(kept) < len(results))
    return {
        "complete": walk.complete and whole,
        "weaknesses": kept,
        "not_kept": len(results) - len(kept),
        "failed": sorted(failed),
        "cryptography_only": dict(sorted(only.items())),
        "entries": outcome.entries,
        "hints": outcome.hints,
        "hint_count": outcome.told,
        "read_in_part": dict(sorted(outcome.parts.items())),
        "files": {
            "found": walk.found,
            "examined": walk.examined,
            "partly_examined": walk.partly,
            "skipped": walk.counts.total(),
        },
        "skipped": {
            "counts": dict(sorted(walk.counts.items())),
            "entries": sorted(
                walk.entries, key=lambda e: (e["reason"] == OTHER, e["path"])
            ),
            "not_listed": walk.not_listed,
        },
    }
