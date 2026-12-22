"""Read Java: crypto_java_syntax reads the code, crypto_java_rules know the libraries."""

from .crypto_analysis import Analysis
from .crypto_flow import Flow, Local, Name, Thing, options
from .crypto_java_rules import KNOWN, PACKAGES, RULES, handed
from .crypto_java_syntax import Getter, read

LANGUAGE = "java"
SUFFIXES = (".java",)


class _Flow(Flow):
    def __init__(self, rules):
        super().__init__(rules)
        self.handlers[Getter] = self._getter

    def _clear(self):
        super()._clear()
        # Texts and numbers that a + has made, and the places that had a part in it.
        self.made_at = {}

    def _getter(self, node):
        """Constants that this only passes on are reported where they are used."""
        value = self.value(node.value)
        self.taken.update((id(o), o) for o in options(value))
        self._return(node)

    def _member(self, item, name, value, *more, **named):
        """Set a field. Its object can be used anywhere from now on."""
        super()._member(item, name, value, *more, **named)
        for option in options(value):
            if isinstance(option, Thing):
                option.data["kept"] = True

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
