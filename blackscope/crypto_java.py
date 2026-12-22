"""Read Java: crypto_java_syntax reads the code, crypto_java_rules know the libraries."""

from .crypto_analysis import Analysis
from .crypto_flow import Flow
from .crypto_java_rules import KNOWN, PACKAGES, RULES
from .crypto_java_syntax import Braces, read

LANGUAGE = "java"
SUFFIXES = (".java",)


class Names(dict):
    """The names of a block in braces that always runs."""


class Reading(Flow):
    """Flow, with blocks that hide their own names but are no branch."""

    def __init__(self, rules):
        super().__init__(rules)
        self.handlers[Braces] = self._braces

    def _braces(self, node):
        self.scopes.append(Names())
        self.statements(node.body)
        self.scopes.pop()

    def _may_keep(self, scope):
        around = next((s for s in reversed(self.scopes) if type(s) is dict), None)
        inner = isinstance(scope, Names) or scope is around
        return self.branch > 0 or not inner


def wants(path, head):
    return path.lower().endswith(SUFFIXES)


def analyze(path, content):
    nodes, problem = read(content, PACKAGES, KNOWN)
    flow = Reading(RULES)
    uses = flow.run(nodes)
    return Analysis(LANGUAGE, uses, flow.hints(), problem or flow.problem)
