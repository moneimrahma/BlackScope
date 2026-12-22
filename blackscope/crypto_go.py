"""Read Go. Not written yet: files are listed as not examined."""

from .crypto_analysis import UNSUPPORTED, Analysis

LANGUAGE = "go"
SUFFIXES = (".go",)


def wants(path, head):
    return path.lower().endswith(SUFFIXES)


def analyze(path, content):
    return Analysis(LANGUAGE, problem=UNSUPPORTED)
