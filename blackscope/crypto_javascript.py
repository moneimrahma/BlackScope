"""Read JavaScript and TypeScript, with JSX, and find their use of cryptography."""

from itertools import islice

from .crypto_analysis import NESTED, Analysis
from .crypto_flow import (
    MAX_GIVEN,
    MAX_SCOPES,
    Assign,
    Attr,
    Const,
    Flow,
    Function,
    Import,
    Lit,
    Local,
    Name,
    Ref,
    Rows,
    Seq,
    Thing,
    Type,
    merged,
    options,
)
from .crypto_javascript_reader import Reader
from .crypto_javascript_rules import LOOPS, RULES, Partly
from .crypto_javascript_tokens import Tokens

LANGUAGE = "javascript"
TYPED = (".ts", ".mts", ".cts", ".tsx")
SUFFIXES = (".js", ".mjs", ".cjs", ".jsx", *TYPED)
MAX_ENTRIES = 50
# What a promise or a list can do with its value.
PROMISE = ("then", "catch", "finally")
LIST = (*LOOPS, "join")


class JavaScriptFlow(Flow):
    """What JavaScript does differently: spread, super, text from parts, promises."""

    def required(self, module, node):
        """Remember a module that a call loads, like an import."""
        found = Import(node.line, node.column, None, module, module)
        self.imported.setdefault((module, node.line), found)

    @staticmethod
    def entries(value):
        values = value.values if isinstance(value, Seq) else []
        return merged(*values[:MAX_ENTRIES])

    def give(self, local, values):
        """What a library hands to a function of this file, such as a new key."""
        names = [name for name, _ in local.node.parameters]
        for name, value in zip(names, values, strict=False):
            known = local.given.setdefault(name, {})
            for option in options(value)[: MAX_GIVEN - len(known)]:
                self.mentioned.pop(id(option), None)
                known[option] = None

    def _function(self, node):
        if len(self.scopes) < MAX_SCOPES:
            return super()._function(node)
        self.problem = NESTED
        return Local(node, None)

    def _table(self, node):
        rows = {}
        for key, item in node.pairs:
            value = self.value(item)
            if key is None:
                # {...other}: later fields win
                for option in options(value):
                    if isinstance(option, Rows):
                        rows.update(islice(option.values.items(), MAX_GIVEN))
                continue
            name = self.value(key)
            self._mention(value, item)
            for option in options(name):
                if isinstance(option, Lit) and isinstance(option.value, str):
                    rows[option.value] = value, key
        return Rows(rows)

    def _class(self, node):
        """Members are not visible as bare names, unlike in the shared rules."""
        found = self.types.get(id(node))
        if found is None:
            found = self.types[id(node)] = Type()
        if node.name is not None:
            self.scopes[-1][node.name] = found
        outer, branch = self.type, self.branch
        for item in node.body:
            self.type, self.branch = found, 0
            if isinstance(item, Function) and item.name is not None:
                found.names[item.name] = self.method(item)
            elif isinstance(item, Assign) and isinstance(item.target, Name):
                value = self.value(item.value)
                name = item.target.name
                if name == "super":
                    for base in options(value):
                        if isinstance(base, Type):
                            for inherited, known in base.names.items():
                                found.names.setdefault(inherited, known)
                    found.names[name] = value
                else:
                    if isinstance(item.value, (Const, Attr)):
                        self._mention(value, item.value)
                    found.names[name] = merged(value, found.names.get(name))
            else:
                self.value(item)
        self.type, self.branch = outer, branch
        return found

    def method(self, node):
        name, node.name = node.name, None
        try:
            return self._function(node)
        finally:
            node.name = name

    def _name(self, node):
        if node.name == "super" and self.type is not None:
            return self.type.names.get("super")
        return super()._name(node)

    def _field(self, base, name, node):
        if name in PROMISE and isinstance(base, (Ref, Thing)):
            return Ref(f"promise.{name}", base)
        if isinstance(base, Seq):
            return Ref(f"list.{name}", base) if name in LIST else None
        return super()._field(base, name, node)

    def _join(self, node):
        """Text is put together from numbers as well: `aes-${256}-gcm`."""
        if node.operator not in ("+", "text"):
            return super()._join(node)
        values = [self.value(item) for item in node.items]
        texts, places = [""], set()
        written = node.operator == "text"
        for value in values:
            known = [o for o in options(value) if isinstance(o, Lit)]
            places.update(o.place for o in known if o.place is not None)
            found = [o.value for o in known]
            found = [v for v in found if isinstance(v, (str, int))]
            written = written or any(isinstance(v, str) for v in found)
            if not found or len(texts) * len(found) > 8:
                start = texts[0] if len(texts) == 1 else ""
                return Partly(start[:80]) if start and written else None
            if len(texts[0]) > 4096:
                return None
            texts = [text + str(part) for text in texts for part in found]
        if not written:
            return super()._join(node) if len(values) < 9 else None
        place = places.pop() if len(places) == 1 else None
        return merged(*(Lit(text, place) for text in texts))


def wants(path, head):
    return path.lower().endswith(SUFFIXES)


def decode(content):
    """Text in the usual encodings. What cannot be read becomes a mark."""
    if content.startswith((b"\xff\xfe", b"\xfe\xff")):
        return content.decode("utf-16", "replace")
    return content.decode("utf-8-sig", "replace")


def analyze(path, content):
    path = path.lower()
    typed = path.endswith(TYPED)
    elements = not typed or path.endswith(".tsx")
    reader = Reader(Tokens(decode(content), typed=typed, elements=elements))
    nodes = reader.read()
    flow = JavaScriptFlow(RULES)
    uses = flow.run(nodes)
    return Analysis(
        "typescript" if typed else LANGUAGE,
        uses,
        flow.hints(),
        reader.problem() or flow.problem,
    )
