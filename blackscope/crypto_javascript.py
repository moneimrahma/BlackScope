"""Read JavaScript and TypeScript. Not written yet: files are listed as not examined."""

from .crypto_analysis import UNSUPPORTED, Analysis

LANGUAGE = "javascript"
SUFFIXES = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")


def wants(path, head):
    return path.lower().endswith(SUFFIXES)


def analyze(path, content):
    return Analysis(LANGUAGE, problem=UNSUPPORTED)
