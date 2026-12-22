"""Which module reads which file. The first one that wants a file gets it."""

import gc

from . import (
    crypto_go,
    crypto_java,
    crypto_javascript,
    crypto_python,
    crypto_settings,
)
from .crypto_analysis import COMPLEX, FAILED, NESTED, Analysis

ANALYZERS = (
    crypto_python,
    crypto_javascript,
    crypto_go,
    crypto_java,
    crypto_settings,
)


def choose(path, head):
    for analyzer in ANALYZERS:
        try:
            if analyzer.wants(path, head):
                return analyzer
        except Exception:
            # Then it is not known whose file this is. analyze says what went wrong.
            return analyzer
    return None


def analyze(analyzer, path, content):
    """Run one analyzer. Whatever goes wrong in it ends here, not the scan."""
    collecting = gc.isenabled()
    gc.disable()  # It takes half of the time, and one file makes little to collect.
    try:
        return analyzer.analyze(path, content)
    except RecursionError:
        problem = NESTED
    except MemoryError:
        problem = COMPLEX
    except Exception:
        problem = FAILED
    finally:
        if collecting:
            gc.enable()
    return Analysis(analyzer.LANGUAGE, problem=problem)
