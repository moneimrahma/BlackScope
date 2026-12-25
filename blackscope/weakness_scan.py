"""Look for weaknesses in one directory: read each file, then judge all together."""

from collections import Counter
from dataclasses import replace
from hashlib import sha256

from . import crypto_registry, stopping, weakness_code, weakness_flow, weakness_names
from . import weakness_registry as registry
from .crypto_analysis import PROBLEMS as REASONS
from .crypto_scan import is_test
from .crypto_walk import Walk
from .weakness import CHECK, FOUND, PROBLEMS, RULES, File, Weakness

CONNECT_SECONDS = 90
MAX_RESULTS = 10_000
MAX_SAME = 200  # of one class in one file
# On projects that were never seen before, results that rest on following a value or on a
# check that is missing were right too rarely. So they are asked, whatever a detector says.
ONE_PLACE = True
SURE = frozenset(
    (
        "secret-in-code",
        "open-database-rules",
        "unsafe-transport",
        "unsafe-cookie-or-cors",
        "debug-in-production",
        "unsafe-container",
        "unsafe-workflow",
        "known-vulnerable-dependency",
    )
)
TOKENS = "unverified-token-or-webhook"
SWITCHED_OFF = ("token-check-switched-off", "token-algorithm-none")
INPUT = (
    "The input seems to reach this call without a check. Does something stop it that "
    "the scan did not see?"
)
GUARDED = "Does something in front of this code decide who may do this?"
ASKED = {
    "missing-sign-in-check": GUARDED,
    "missing-role-check": GUARDED,
    "missing-owner-check": GUARDED,
    TOKENS: "Does something check the signature before the app believes this?",
    "missing-frame-or-content-rule": "Does the server in front of this app set that rule?",
    "spoofable-or-shared-client-address": "Does this address really belong to one visitor?",
    "weak-random": "Is this value a secret, or does it only have to be different each time?",
    "client-decides": "May the visitor choose this value?",
    "unsafe-upload": "Does something else limit what may be uploaded here?",
    "private-data-exposed": "May everybody who gets to see this see all of it?",
}


class Project:
    """What detectors know when every file was read.

    paths: every file that was read, sorted. names: see weakness_names.Names.
    unread: paths that were skipped or read in part, with the reason.
    """

    def __init__(self, facts, paths, unread):
        self._facts, self.unread, self._routes = facts, unread, None
        self.parts = {}
        self.paths = tuple(sorted(paths))
        self.names = weakness_names.Names(self.facts(weakness_names.NAME))
        for path in self.names.left:
            self.partial(path, "too-complex")
        self._linked = {}

    def facts(self, name):
        """{path: facts} of one detector, in the order of the paths."""
        return self._facts.get(name, {})

    @property
    def routes(self):
        """Every Route of the project, found once. Empty without a route finder."""
        if self._routes is None:
            finder = registry.ROUTES
            self._routes = tuple(finder.routes(self)) if finder else ()
        return self._routes

    def no_routes(self):
        """Go on without them, instead of a second try that takes as long."""
        self._routes = ()

    def linked(self, language):
        """What weakness_code.LINK makes of all files of a language, or None.

        It is made once for all detectors, and not tried again if that fails.
        """
        if language not in self._linked:
            self._linked[language] = None
            files = {
                path: code
                for path, code in self.facts(weakness_flow.NAME).items()
                # Templates are among them, and have none.
                if getattr(code, "language", None) == language
            }
            if files:
                self._linked[language] = weakness_code.LINK[language](files, self)
        return self._linked[language]

    def resolve(self, path, name):
        return self.names.resolve(path, name)

    def partial(self, path, reason):
        """Say that a file was not fully understood. The scan is then not complete."""
        if reason not in (*REASONS, *PROBLEMS):
            raise ValueError("Not a known reason")
        if path not in self.unread:
            self.parts.setdefault(path, reason)

    @staticmethod
    def is_test(path):
        return is_test(path)


def examine(path, detectors, content):
    """Return ({name of detector: facts}, problem) for one file."""
    language = weakness_code.language(path, content[:4096])
    file = File(path, content, language, is_test(path))
    facts, problem = {}, None
    for detector in detectors:
        found, wrong = crypto_registry.guarded(lambda d=detector: d.read(file))
        problem = problem or wrong or getattr(found, "problem", None)
        if found is not None:
            facts[detector.NAME] = found
    if language and file._code is not None:
        problem = problem or file._code.problem
    return facts, problem


def judge(project, detectors=None):
    """Return (weaknesses, names of detectors that failed)."""
    found, failed = [], []
    detectors = detectors or registry.DETECTORS
    # Only the detector that follows values needs it, and gets the time for it apart.
    linking = any(d.NAME == weakness_flow.NAME for d in detectors)
    for language in weakness_code.LINK if linking else ():
        stopping.check()
        _, problem = crypto_registry.guarded(
            lambda name=language: project.linked(name), CONNECT_SECONDS
        )
        if problem:
            failed.append(language)
    if linking:
        # The same for the routes, which several detectors share.
        stopping.check()
        _, problem = crypto_registry.guarded(lambda: project.routes, CONNECT_SECONDS)
        if problem:
            project.no_routes()
            failed.append("routes")
    for detector in detectors:
        if not hasattr(detector, "connect"):
            continue
        stopping.check()
        some, problem = crypto_registry.guarded(
            lambda d=detector: [*d.connect(project)], CONNECT_SECONDS
        )
        if problem or not all(isinstance(entry, Weakness) for entry in some):
            failed.append(detector.NAME)
        else:
            found += some
    return fewer(project, found), failed


def fewer(project, found):
    """One file with thousands of results must not push out those of the others."""
    kept, count = [], Counter()
    for entry in sorted(found, key=order):
        place = entry.path, entry.rule
        count[place] += 1
        if count[place] <= MAX_SAME:
            kept.append(entry)
        elif count[place] == MAX_SAME + 1:
            project.partial(entry.path, "too-complex")
    return kept


def settled(entry):
    """Only what the code shows in one place is called found."""
    if not ONE_PLACE or entry.certainty != FOUND or entry.rule in SURE:
        return entry
    if entry.rule == TOKENS and (entry.api or "").endswith(SWITCHED_OFF):
        return entry
    question = ASKED.get(entry.rule, INPUT)
    return replace(entry, certainty=CHECK, question=question)


def order(entry):
    return (
        is_test(entry.path),
        entry.certainty != FOUND,
        entry.rule,
        entry.path,
        entry.line,
        entry.column,
    )


def entries(found):
    """Results in the report's form, with IDs that last. Severity is added later."""
    seen, result = {}, []
    found = map(settled, reversed(found))
    unique = {(w.rule, w.path, w.line, w.column, w.subject): w for w in found}
    for entry in sorted(unique.values(), key=order):
        same = entry.rule, entry.path, entry.subject or "", entry.key
        seen[same] = seen.get(same, 0) + 1
        name = "\0".join((*same, str(seen[same])))
        result.append(
            {
                "id": "W-" + sha256(name.encode()).hexdigest()[:16],
                "class": entry.rule,
                "title": RULES[entry.rule][0],
                "cwe": [entry.cwe] if entry.cwe else list(RULES[entry.rule][1]),
                "path": entry.path,
                "line": entry.line,
                "column": entry.column,
                "certainty": entry.certainty,
                "api": entry.api,
                "language": weakness_code.language(entry.path),
                "what": entry.what,
                "steps": [
                    {"path": s.path, "line": s.line, "what": s.what}
                    for s in entry.steps
                ],
                "question": entry.question,
                "framework": entry.framework,
                "facts": list(entry.facts),
                "subject": entry.subject,
                "note": entry.note,
                "test_code": is_test(entry.path),
            }
        )
    return result


def most(results):
    """As many results as a report holds. Each class gets its share of the places, so
    that many of one kind cannot push out the few of another."""
    if len(results) <= MAX_RESULTS:
        return results
    seen, turn = Counter(), {}
    for entry in results:
        same = entry["test_code"], entry["class"], entry["certainty"]
        seen[same] += 1
        turn[entry["id"]] = entry["test_code"], seen[same]
    kept = sorted(results, key=lambda e: turn[e["id"]])[:MAX_RESULTS]
    names = {entry["id"] for entry in kept}
    return [entry for entry in results if entry["id"] in names]


def scan(directory, *, private=None, left_out=None, progress=lambda text: None):
    walk = Walk(directory, private, registry)
    if left_out:
        walk.add(left_out)
    facts, paths, unread = {}, [], {}
    with crypto_registry.keeping() as kept:
        for count, (path, detectors, content) in enumerate(walk.files(), 1):
            stopping.check()
            some, problem = examine(path, detectors, content)
            for name, value in some.items():
                facts.setdefault(name, {})[path] = value
            if problem and not some:
                walk.skip(path, problem)
            elif problem:
                walk.partial(path, problem)
            else:
                walk.found += 1
                walk.examined += 1
            if problem:
                unread[path] = problem
            paths.append(path)
            if count % 500 == 0:
                progress(f"Read {count} files to look for weaknesses")
            kept()
    unread.update((e["path"], e["reason"]) for e in walk.entries)
    project = Project(facts, paths, unread)
    found, failed = judge(project)
    for path, reason in sorted(project.parts.items()):
        # It was counted as examined before.
        walk.found -= 1
        walk.examined -= 1
        walk.partial(path, reason)
    results = entries(found)
    return {
        "complete": walk.complete and not failed and len(results) <= MAX_RESULTS,
        "entries": most(results),
        "not_kept": max(0, len(results) - MAX_RESULTS),
        "failed": failed,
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
