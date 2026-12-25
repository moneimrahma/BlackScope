"""The whole scan of `check`: one walk, several processes, one list of results.

The parent process opens the files, one after another. Other processes read their
content for cryptography and for weaknesses, each file alone. Then what was learned
from all files is judged together.
"""

import pickle
import time
from collections import Counter

from . import (
    check_marks,
    crypto_project,
    crypto_registry,
    crypto_settings,
    dependency_check,
    stopping,
    weakness_flow,
    weakness_registry,
    weakness_scan,
    weakness_settings,
    weakness_unsafe,
    workers,
)
from .crypto_analysis import FAILED, MAX_SOURCE, UNSUPPORTED
from .crypto_scan import MAX_USES, Hints, Links, is_test, written
from .crypto_walk import LANGUAGES, OTHER, Walk

LIMIT = "result-limit"
# They look for secrets and a few settings in every language, also in one without rules.
SIGNS = {weakness_settings, weakness_unsafe}
# Python under names such as x.PY has no rules either. Two others are settings.
UNJUDGED = (LANGUAGES | {"py", "pyw"}) - {"sql", "properties"}
BATCH_FILES = 16
BATCH_BYTES = 128 * 1024
EVERY = 500


class _Both:
    """Chooses for both kinds of analyzers, so that every file is opened only once."""

    GENERATED = weakness_registry.GENERATED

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
    """Everything one file shows alone: (analysis, written results, links, facts,
    problem, marks of its lines). links: what crypto_project needs to follow it together
    with others."""
    analysis = result = links = None
    if analyzer is not None:
        chosen = crypto_registry.ANALYZERS[analyzer]
        analysis = crypto_registry.analyze(chosen, path, content)
        links, _ = crypto_registry.guarded(
            lambda: crypto_project.shows(path, analysis, content)
        )
        if links:
            links = links[0], pickle.dumps(links[1], -1)
        if not hasattr(chosen, "connect"):
            analysis, result = None, written(path, analysis)
    facts, problem = {}, None
    if detectors:
        chosen = [weakness_registry.DETECTORS[number] for number in detectors]
        facts, problem = weakness_scan.examine(path, chosen, content)
        # They stay packed until they are judged, which takes far less memory.
        facts = {name: pickle.dumps(value, -1) for name, value in facts.items()}
    return analysis, result, links, facts, problem, check_marks.marks(path, content)


class _Packed:
    """The facts of all files, by detector. They are opened when one asks for them."""

    def __init__(self, held):
        self.held, self.opened = held, {}

    def get(self, name, _=None):
        if name not in self.opened:
            packed = self.held.get(name, {})
            self.opened[name] = {p: workers.plain(d) for p, d in packed.items()}
        return self.opened[name]


def _batches(walk, languages, unread):
    batch, size = [], 0
    for path, chosen, content in walk.files():
        walk.waiting += 1
        if set(chosen[1] or ()) <= SIGNS:
            if chosen[0] is None:
                if path.lower().rpartition(".")[2] in UNJUDGED:
                    unread[path] = UNSUPPORTED
            elif chosen[0] is not crypto_settings:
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
        self.entries, self.hints, self.full = [], Hints(), False

    def problem(self, path, reason):
        if reason:
            self.problems.setdefault(path, reason)

    def cryptography(self, path, found, problem):
        room = MAX_USES - len(self.entries)
        if len(found) > room:
            found, problem, self.full = found[:room], LIMIT, True
        self.entries += found
        if found:
            self.learned.add(path)
        self.problem(path, problem)

    def count(self, walk, paths):
        walk.waiting = 0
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
    outcome, facts, paths, languages, together = _Outcome(), {}, {}, {}, {}
    alone, links, held = {}, Links(), 0
    with crypto_registry.keeping() as kept, workers.Crew(examine, jobs) as crew:
        batches = _batches(walk, languages, outcome.problems)
        for (path, _, analyzer, _), result in crew.results(batches):
            paths[path] = ""
            kept()
            if len(paths) % EVERY == 0:
                progress(f"Read {len(paths)} files of code and settings")
            if result is None:
                outcome.problem(path, FAILED)
                continue
            analysis, found, linked, some, problem, paths[path] = result
            if linked:
                links.add(path, linked, len(linked[1]))
            for name, value in some.items():
                facts.setdefault(name, {})[path] = value
            if some:
                outcome.learned.add(path)
            outcome.problem(path, problem)
            if analysis is not None:
                together.setdefault(analyzer, {})[path] = analysis
            elif found is not None:
                some, hints, problem = found
                held += len(some)
                alone[path] = ([], LIMIT) if held > MAX_USES else (some, problem)
                outcome.hints.set(path, [] if held > MAX_USES else hints)
    for path, (found, hints, problem) in _connect(links, jobs):
        alone[path] = found, problem
        outcome.hints.set(path, hints)
    for path, found in alone.items():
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
            found, hints, problem = written(path, analysis)
            outcome.hints.set(path, hints)
            outcome.cryptography(path, found, problem)
    return outcome, facts, paths, languages, links.alone


def _spread(jobs):
    """For crypto_project.connect: follow the files in several processes."""

    def begin(project):
        spent = [0]

        def work(number, names):
            start = time.process_time()
            found = crypto_project.examine(
                project, crypto_registry.guarded, number, names
            )
            return found, time.process_time() - start

        def run(todo):
            late = []

            def batches():
                for number, names in todo:
                    if spent[0] < crypto_project.MAX_SECONDS * jobs:
                        yield [(number, names)]
                    else:
                        late.append(number)

            with workers.Crew(work, jobs) as crew:
                for (number, _), result in crew.results(batches()):
                    found, seconds = result or (None, 0)
                    spent[0] += seconds
                    yield number, found
            yield from ((number, None) for number in late)

        return run

    return begin


def _connect(links, jobs):
    """Follow cryptography from file to file. Yield (path, written results) of what that
    changed. Files not followed with all that belongs to them go to links.alone."""
    for language in links.languages():
        packed = links.held.pop(language)
        files = [workers.plain(data) for data in packed.values()]
        known = {p: workers.plain(d) for p, d in links.known(language).items()}
        known = {path: value for path, value in known.items() if value}
        some, cut = crypto_project.connect(
            language, files, known, crypto_registry.guarded, _spread(jobs), is_test
        )
        links.alone += cut
        for file in some:
            found = written(file.path, file.analysis)
            if found[2] != FAILED:
                yield file.path, found


def _judge(facts, paths, unread, jobs):
    """Let each detector judge the project in a process of its own.

    The one that lists the routes comes first, and the others get its list. The one that
    follows values takes the longest, and gets a process for each kind of language.
    """
    routes, found, failed, parts = None, [], [], {}
    kinds = {}
    for path, packed in facts.get(weakness_flow.NAME, {}).items():
        kinds.setdefault(weakness_flow.part(path), {})[path] = packed

    def work(number, kind=None):
        detector = weakness_registry.DETECTORS[number]
        held = {**facts, weakness_flow.NAME: kinds[kind]} if kind else facts
        project = weakness_scan.Project(_Packed(held), paths, unread)
        project._routes = routes
        some, wrong = weakness_scan.judge(project, [detector])
        listed = detector is weakness_registry.ROUTES and not wrong
        return some, wrong, project.parts, project.routes if listed else None

    detectors = weakness_registry.DETECTORS
    wanted = [n for n, d in enumerate(detectors) if hasattr(d, "connect")]
    first = [n for n in wanted if detectors[n] is weakness_registry.ROUTES]
    for numbers in (first, [n for n in wanted if n not in first]):
        batches = [
            [(n, kind)]
            for n in numbers
            for kind in (kinds if detectors[n] is weakness_flow else (None,))
        ]
        with workers.Crew(work, jobs) as crew:
            for (number, _), result in crew.results(batches):
                if result is None:
                    failed.append(detectors[number].NAME)
                    continue
                found += result[0]
                failed += result[1]
                for path, reason in result[2].items():
                    parts.setdefault(path, reason)
                if result[3] is not None:
                    routes = result[3]
        if first and routes is None:
            routes = ()  # Or every other detector would fail over them as well.
    return found, failed, parts


def scan(directory, *, private=None, left_out=None, jobs=1, progress=lambda text: None):
    """Read one directory and return what was found, without a record."""
    walk = Walk(directory, private, _Both)
    if left_out:
        walk.add(left_out)
    outcome, facts, paths, languages, alone = _read(walk, jobs, progress)
    progress("Following values from file to file")
    unread = {entry["path"]: entry["reason"] for entry in walk.entries}
    found, failed, parts = _judge(facts, paths, unread | outcome.problems, jobs)
    stopping.check()
    for path, reason in sorted(parts.items()):
        outcome.problem(path, reason)
    outcome.count(walk, paths)
    results = weakness_scan.entries(found)
    kept = weakness_scan.most(results)
    outcome.entries.sort(key=lambda e: (e["path"], e["line"], e["column"]))
    only = {}
    for language in languages.values():
        only[language] = only.get(language, 0) + 1
    whole = not (failed or only or outcome.full or len(kept) < len(results))
    return {
        "complete": walk.complete and whole,
        "weaknesses": kept,
        "not_kept": len(results) - len(kept),
        "failed": sorted(set(failed)),
        "cryptography_only": dict(sorted(only.items())),
        "advisories": dependency_check.ages(facts.get(dependency_check.NAME, ())),
        "entries": outcome.entries,
        "hints": outcome.hints.all(),
        "hint_count": outcome.hints.count(),
        "alone": sorted(alone),
        "read": paths,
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
