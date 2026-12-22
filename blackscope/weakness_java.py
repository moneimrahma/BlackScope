"""The detector for Java: input that reaches dangerous calls, over all files."""

from bisect import bisect_right

from . import weakness_code, weakness_java_code, weakness_java_units, weakness_registry
from .weakness_java_names import Space
from .weakness_java_routes import handlers
from .weakness_java_rules import types

NAME = "java"


def wants(path, head):
    return path.lower().endswith(weakness_java_code.SUFFIX)


def read(file):
    return weakness_java_units.build(file.path, file.code())


def connect(project):
    from .weakness_java_flow import Flow  # which needs the registry of detectors

    files = {p: f for p, f in project.facts(NAME).items() if not project.is_test(p)}
    if not files:
        return
    space = Space(files, types())
    extra = {}
    for detector in weakness_registry.DETECTORS:
        extra |= getattr(detector, "EXTRA", {})
    yield from fewer(space, Flow(project, space, handlers(space), extra).run())


def fewer(space, found):
    """One result for one input in one method, however often the method uses it."""
    starts, seen = {}, set()
    for one in sorted(found, key=lambda w: (w.path, w.line, w.column)):
        if one.path not in starts:
            units = space.files[one.path].units
            starts[one.path] = sorted({u.line for u in units if u.id[1]})
        method = bisect_right(starts[one.path], one.line)
        first = (one.steps[0].path, one.steps[0].line) if one.steps else None
        key = one.rule, one.path, method, first, one.certainty
        if key not in seen:
            seen.add(key)
            yield one


weakness_code.MORE[weakness_java_code.SUFFIX] = (
    weakness_java_code.LANGUAGE,
    weakness_java_code.read,
)
