"""Read Java: crypto_java_syntax reads the code, crypto_java_rules know the libraries."""

from .crypto_analysis import Analysis
from .crypto_flow import Flow
from .crypto_java_rules import KNOWN, PACKAGES, RULES
from .crypto_java_syntax import read

LANGUAGE = "java"
SUFFIXES = (".java",)


def wants(path, head):
    return path.lower().endswith(SUFFIXES)


def analyze(path, content):
    nodes, problem = read(content, PACKAGES, KNOWN)
    flow = Flow(RULES)
    uses = flow.run(nodes)
    return Analysis(LANGUAGE, uses, flow.hints(), problem or flow.problem)
