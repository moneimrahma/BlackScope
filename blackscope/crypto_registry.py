"""Which module reads which file. The first one that wants a file gets it."""

from . import (
    crypto_go,
    crypto_java,
    crypto_javascript,
    crypto_python,
    crypto_settings,
)
from .crypto_analysis import COMPLEX, NESTED, Analysis

ANALYZERS = (
    crypto_python,
    crypto_javascript,
    crypto_go,
    crypto_java,
    crypto_settings,
)


def choose(path, head):
    return next((a for a in ANALYZERS if a.wants(path, head)), None)


def analyze(analyzer, path, content):
    """Run one analyzer. Input that is built to be too deep ends here, not the scan."""
    try:
        return analyzer.analyze(path, content)
    except RecursionError:
        problem = NESTED
    except MemoryError:
        problem = COMPLEX
    return Analysis(analyzer.LANGUAGE, problem=problem)
