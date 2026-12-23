"""The detector for Java: input that reaches dangerous calls, over all files."""

import time

from . import (
    weakness_code,
    weakness_java_code,
    weakness_java_mappers,
    weakness_java_units,
    weakness_registry,
)
from .crypto_analysis import COMPLEX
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
    # These need the registry of detectors.
    from .weakness_java_flow import Flow
    from .weakness_java_sure import proven, settle

    start = time.process_time()
    space = classes(project)
    if not space.files:
        return
    extra = {}
    for detector in weakness_registry.DETECTORS:
        extra |= getattr(detector, "EXTRA", {})
    flow = Flow(project, space, handlers(space), extra)
    flow.start = start  # what came before the flow takes from the same time
    found = flow.run()
    for path in sorted(space.cut):
        project.partial(path, COMPLEX)
    yield from proven(project, settle(project, flow, fewer(space, found)))


def fewer(space, found):
    """A command in a mapper file often has several places for one input. One is told."""
    seen = set()
    for one in sorted(found, key=lambda w: (w.path, w.line, w.column)):
        if one.path not in space.files:
            way = tuple((step.path, step.line) for step in one.steps[:-1])
            if (one.path, way) in seen:
                continue
            seen.add((one.path, way))
        yield one


weakness_code.MORE[weakness_java_code.SUFFIX] = (
    weakness_java_code.LANGUAGE,
    weakness_java_code.read,
)
