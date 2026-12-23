"""Which detectors look at which file. Each file is given to all that want it."""

from . import (
    dependency_check,
    weakness_access,
    weakness_code,
    weakness_fields,
    weakness_flow,
    weakness_go,
    weakness_java,
    weakness_java_access,
    weakness_java_settings,
    weakness_java_shapes,
    weakness_names,
    weakness_settings,
    weakness_unsafe,
)
from .crypto_analysis import MAX_SOURCE

# Every detector stands here. names comes first, and the others can use it.
DETECTORS = (
    weakness_names,
    weakness_flow,
    weakness_go,
    weakness_fields,
    weakness_java,
    weakness_java_settings,
    weakness_java_shapes,
    weakness_settings,
    dependency_check,
    weakness_access,
    weakness_java_access,
    weakness_unsafe,
)
# The module whose routes(project) lists the Routes. It is a detector as well.
ROUTES = weakness_access
GENERATED = True  # read files that say a program wrote them
MAX_DATA = 32 * 1024 * 1024


def choose(path, head):
    """The detectors for one file, or None. One that fails is asked to read the file,
    so that the scan says so."""
    found = []
    code = weakness_code.language(path, head)
    for detector in DETECTORS:
        try:
            every = detector in (weakness_names, weakness_flow)
            wanted = every and code or detector.wants(path, head)
        except Exception:
            wanted = True
        if wanted:
            found.append(detector)
    return tuple(found) or None


def largest(path, detectors):
    """Lock files are often larger than code. A detector says so with LARGEST."""
    if weakness_code.language(path):
        return MAX_SOURCE
    sizes = [getattr(detector, "LARGEST", MAX_SOURCE) for detector in detectors]
    return min(max(sizes), MAX_DATA)


def raw(path, detectors):
    """Lock files are made by a program and still count. Code like that does not."""
    ending = path[path.rfind(".") :].lower()
    return not weakness_code.language(path) or ending in weakness_code.MADE
