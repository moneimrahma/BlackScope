"""Read Java: crypto_java_syntax reads the code, crypto_java_rules know the libraries."""

from .crypto_analysis import Analysis
from .crypto_flow import Flow, Thing, options
from .crypto_java_rules import KNOWN, PACKAGES, RULES, handed
from .crypto_java_syntax import read

LANGUAGE = "java"
SUFFIXES = (".java",)


class _Flow(Flow):
    def _loose_reference(self, value, node):
        """Every argument and result comes by here."""
        super()._loose_reference(value, node)
        for option in options(value):
            if isinstance(option, Thing) and option.data:
                handed(option)


def wants(path, head):
    return path.lower().endswith(SUFFIXES)


def analyze(path, content):
    nodes, problem = read(content, PACKAGES, KNOWN)
    flow = _Flow(RULES)
    uses = flow.run(nodes)
    return Analysis(LANGUAGE, uses, flow.hints(), problem or flow.problem)
