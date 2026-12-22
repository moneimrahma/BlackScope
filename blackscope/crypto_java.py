"""Read Java: crypto_java_syntax reads the code, crypto_java_rules know the libraries."""

from . import crypto_java_syntax
from .crypto_analysis import Analysis
from .crypto_flow import Flow, Local, Name, options
from .crypto_java_rules import KNOWN, PACKAGES, RULES, generators, handed
from .crypto_java_syntax import Getter
from .crypto_outline import outline

LANGUAGE = "java"
SUFFIXES = (".java",)


class _Flow(Flow):
    def __init__(self, rules, linker=None):
        super().__init__(rules, linker)
        self.handlers[Getter] = self._getter

    def _getter(self, node):
        """Constants that this only passes on are reported where they are used."""
        value = self.value(node.value)
        self.taken.update((id(o), o) for o in options(value))
        self._return(node)

    def _member(self, item, name, value, *more, **named):
        """Set a field. Its object can be used anywhere from now on."""
        super()._member(item, name, value, *more, **named)
        for generator in generators(self, value):
            generator.data["kept"] = True

    def _constructor(self, kind, count):
        found = super()._constructor(kind, count)
        for item in self._line(kind) if found is None else ():
            many = item.names.get(f"<init>()*{count}")
            if isinstance(many, Local):
                return many
        return found

    def _builds(self, local):
        return (local.node.name or "").startswith("<init>()")

    def _parent(self, func):
        """super(...) or this(...) in a constructor."""
        other = isinstance(func, Name) and func.name == "this" and self.building
        return other or super()._parent(func)

    def _inherited(self, node):
        if node.func.name != "this":
            return super()._inherited(node)
        args = [self.value(arg) for arg in node.args]
        for name, value in self._starting(self.type, node, args, {}).items():
            self._member(self.own, name, value)
        return None

    def _loose_reference(self, value, node):
        """Every argument and result comes by here."""
        super()._loose_reference(value, node)
        for generator in generators(self, value):
            handed(self, generator)


def wants(path, head):
    return path.lower().endswith(SUFFIXES)


def read(path, content, start=0, outside=None):
    """Return the statements of a file, and why part of it was left out, or None."""
    nodes, _, problem = crypto_java_syntax.read(
        content, PACKAGES, KNOWN, outside, start
    )
    return nodes, problem


def follow(linker):
    """A Flow through several files, see crypto_project."""
    return _Flow(RULES, linker)


def analyze(path, content):
    nodes, reader, problem = crypto_java_syntax.read(content, PACKAGES, KNOWN)
    flow = _Flow(RULES)
    uses = flow.run(nodes)
    found = outline(nodes, reader.package or "")
    found.given = reader.given
    return Analysis(
        LANGUAGE,
        uses,
        flow.hints(),
        problem or flow.problem,
        found,
        tuple(flow.wanting),
        flow.carried(),
    )
