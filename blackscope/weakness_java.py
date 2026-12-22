"""The detector for Java: input that reaches dangerous calls, over all files."""

from bisect import bisect_right

from . import (
    weakness_code,
    weakness_java_code,
    weakness_java_mappers,
    weakness_java_units,
    weakness_registry,
)
from .weakness_java_calls import Calls
from .weakness_java_names import Space
from .weakness_java_routes import handlers
from .weakness_java_rules import RULES, types

NAME = "java"


def is_code(path):
    return path.lower().endswith(weakness_java_code.SUFFIX)


def wants(path, head):
    return is_code(path) or weakness_java_mappers.wants(path, head)


def read(file):
    if not is_code(file.path):
        return weakness_java_mappers.read(file.content)
    return weakness_java_units.build(file.path, file.code())


def classes(project):
    """The classes of a project, for all detectors of Java. Tests are left out."""
    space = getattr(project, "java", None)
    if space is None:
        facts = project.facts(NAME)
        files, mappers = {}, {}
        for path, found in facts.items():
            if found and not project.is_test(path):
                code = isinstance(found, weakness_java_units.Facts)
                (files if code else mappers)[path] = found
        space = project.java = Space(files, types())
        space.commands = weakness_java_mappers.holes(space, mappers)
    return space


def calls(project):
    """What each call reaches, for detectors that follow no input."""
    return Calls(classes(project), RULES)


def connect(project):
    from .weakness_java_flow import Flow  # which needs the registry of detectors

    space = classes(project)
    if not space.files:
        return
    extra = {}
    for detector in weakness_registry.DETECTORS:
        extra |= getattr(detector, "EXTRA", {})
    yield from fewer(space, Flow(project, space, handlers(space), extra).run())


def fewer(space, found):
    """One result for one input in one method, however often the method uses it."""
    starts, seen = {}, set()
    for one in sorted(found, key=lambda w: (w.path, w.line, w.column)):
        if one.path not in space.files:
            yield one
            continue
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
