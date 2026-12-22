"""Examine files with the analyzers and put the results into the report's form."""

import re
from hashlib import sha256

from . import crypto_registry
from .crypto_analysis import COMBINED

FOUND = "found-in-code"
TEST = re.compile(
    r"(?i)(?:^|.*/)(?:tests?|testing|__tests__|spec|specs|testdata|e2e)/.*|"
    r"(?:.*/)?(?:test_[^/]*|[^/]*_test\.(?:py|go)|conftest\.py|"
    r"[^/]*\.(?:test|spec)\.[cm]?[jt]sx?)"
)
JAVA_TEST = re.compile(
    r"(?:.*/)?(?:Test[A-Z][^/]*|[^/]*(?:Test|Tests|TestCase|IT))\.java"
)


def is_test(path):
    return bool(TEST.fullmatch(path) or JAVA_TEST.fullmatch(path))


def items(path, analysis):
    """One entry for each use, in the order of the file, with an ID that lasts."""
    seen, result = {}, []
    for use in sorted(
        analysis.uses, key=lambda u: (u.line, u.column, u.api, u.algorithm)
    ):
        same = path, use.api, use.algorithm
        seen[same] = seen.get(same, 0) + 1
        name = "\0".join((*same, str(seen[same])))
        result.append(
            {
                "id": "C-" + sha256(name.encode()).hexdigest()[:16],
                "path": path,
                "line": use.line,
                "column": use.column,
                "language": analysis.language,
                "api": use.api,
                "algorithm": use.algorithm,
                "parameters": dict(sorted(use.parameters.items())),
                "classes": use.classes(),
                "purpose": use.settled(),
                "certainty": FOUND,
                "test_code": is_test(path),
                "note": COMBINED if use.hybrid else use.note,
            }
        )
    return result


def examine(path, content):
    """Return (entries, hints, problem) for one file. Entries without classes are
    inventory only."""
    analyzer = crypto_registry.choose(path, content[:4096])
    if analyzer is None:
        return [], [], "not-code-or-settings"
    analysis = crypto_registry.analyze(analyzer, path, content)
    hints = [
        {
            "path": path,
            "line": hint.line,
            "language": analysis.language,
            "name": hint.name,
            "kind": hint.kind,
            "certainty": "hint",
        }
        for hint in analysis.hints
    ]
    return items(path, analysis), hints, analysis.problem
