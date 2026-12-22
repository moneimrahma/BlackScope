"""Read certificates, keys, settings and manifests. Not written yet."""

from .crypto_analysis import UNSUPPORTED, Analysis

LANGUAGE = "certificate"
SUFFIXES = (".pem", ".crt", ".cer", ".der", ".key", ".pub", ".csr")


def wants(path, head):
    return path.lower().endswith(SUFFIXES)


def analyze(path, content):
    return Analysis(LANGUAGE, problem=UNSUPPORTED)
