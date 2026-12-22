"""Python, JavaScript and TypeScript as one kind of tree for the weakness scan.

The readers of the cryptography scan do the work. The subclasses here keep what they
leave out because cryptography does not need it: comparisons, not, decorators, exports,
imports from the same project, markup and tagged templates.

Nodes that are not described here are those of crypto_flow. An if is a Branch: first
holds the tests and paths the bodies, one more than tests if there is an else.
"""

import ast
from dataclasses import dataclass, field

from . import crypto_javascript, crypto_python
from .crypto_flow import (
    Assign,
    Block,
    Branch,
    Call,
    Class,
    Exit,
    Function,
    Group,
    Import,
    Join,
    Name,
    Node,
    Other,
    Table,
    Try,
    Typed,
)
from .crypto_javascript_reader import is_name
from .crypto_javascript_tokens import Tokens

PYTHON, JAVASCRIPT, TYPESCRIPT = "python", "javascript", "typescript"
JSX_NAME = 120
COMPARED = {
    ast.Eq: "==",
    ast.NotEq: "!=",
    ast.In: "in",
    ast.NotIn: "not in",
    ast.Is: "is",
    ast.IsNot: "is not",
}


@dataclass(slots=True, eq=False)
class Compare(Node):
    """operators has one entry less than items. === is ==, and !== is !=."""

    operators: list = field(default_factory=list)
    items: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Not(Node):
    item: Node = None


@dataclass(slots=True, eq=False)
class Logic(Node):
    """operator is and, or, or ?? for a value that replaces a missing one."""

    operator: str = "and"
    items: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Choice(Node):
    """a if test else b, and test ? a : b."""

    test: Node = None
    yes: Node = None
    no: Node = None


@dataclass(slots=True, eq=False)
class Spread(Node):
    """*value, **value or ...value in a call, list or object."""

    value: Node = None


@dataclass(slots=True, eq=False)
class Listing(Node):
    """A comprehension. body sets the names, items are what it collects."""

    body: list = field(default_factory=list)
    items: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Tagged(Node):
    """tag`text ${value}`. text is a Join or Const."""

    tag: Node = None
    text: Node = None


@dataclass(slots=True, eq=False)
class Aimed(Call):
    """A call of which the language already knows what it reaches.

    targets: Target objects of weakness_names, several for an interface. The engine
    then follows these and does not look at the name.
    """

    targets: tuple = ()


@dataclass(slots=True, eq=False)
class Element(Node):
    """Markup in JSX. pairs: (name of the attribute, or None for content, value)."""

    pairs: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Export(Node):
    """name: what others import, "default", or "*" for all of target.

    local: the name in this file or in target. target: the module it comes from, if it
    is only passed on. value: the node, if it has no name of its own.
    """

    name: str = ""
    local: str | None = None
    target: str | None = None
    value: Node = None


@dataclass(slots=True, eq=False)
class Decorated(Node):
    """A function or class with what is written above it with @, from top to bottom."""

    decorators: list = field(default_factory=list)
    item: Node = None


@dataclass(slots=True)
class Code:
    """body: the statements. problem: one of crypto_analysis.PROBLEMS, or None.

    marks: decorators of parameters, by the id of the Function: {name: [nodes]}.
    """

    language: str
    body: list
    problem: str | None = None
    marks: dict = field(default_factory=dict)


CHILDREN = {
    Compare: ("items",),
    Not: ("item",),
    Logic: ("items",),
    Choice: ("test", "yes", "no"),
    Spread: ("value",),
    Listing: ("body", "items"),
    Tagged: ("tag", "text"),
    Export: ("value",),
    Decorated: ("decorators", "item"),
    Try: ("body", "handlers", "orelse", "last"),
    Block: ("body", "orelse"),
    Branch: ("first", "paths"),
    Function: ("body",),
    Class: ("bases", "body"),
    Group: ("items",),
    Join: ("items",),
    Other: ("items",),
    Assign: ("target", "value"),
    Typed: ("type", "value"),
}


def children(node):
    """The nodes right below a node, in the order of the code."""
    if isinstance(node, (Table, Element)):
        for name, value in node.pairs:
            if isinstance(name, Node):
                yield name
            if value is not None:
                yield value
        return
    if isinstance(node, Function):
        yield from (value for _, value in node.parameters if value is not None)
    names = CHILDREN.get(type(node))
    if names is None:
        names = [n for c in type(node).__mro__ for n in getattr(c, "__slots__", ())]
    waiting = [getattr(node, name) for name in names]
    for value in waiting:
        yield from _nodes(value)


def _nodes(value):
    if isinstance(value, Node):
        yield value
    elif isinstance(value, dict):
        yield from (item for item in value.values() if isinstance(item, Node))
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _nodes(item)


def walk(node, *, functions=True):
    """A node, or a list of them, and all below. functions: also inside functions."""
    waiting = [*reversed(node)] if isinstance(node, list) else [node]
    while waiting:
        node = waiting.pop()
        if node is None:
            continue
        yield node
        if functions or not isinstance(node, Function):
            waiting += reversed([*children(node)])


def dotted(node):
    """a.b.c as text, or None if it is anything but names. x["y"] is not followed."""
    parts = []
    while type(node).__name__ == "Attr":
        parts.append(node.name)
        node = node.base
    if not isinstance(node, Name):
        return None
    return ".".join([node.name, *reversed(parts)])


class PythonReader(crypto_python.Reader):
    def _decorate(self, node, found):
        marks = self.many(node.decorator_list)
        if not marks:
            return found
        return Decorated(*self.at(node), marks, found)

    def _FunctionDef(self, node):
        found = super()._FunctionDef(node).items[-1]
        return self._decorate(node, found)

    _AsyncFunctionDef = _FunctionDef

    def _ClassDef(self, node):
        found = super()._ClassDef(node).items[-1]
        return self._decorate(node, found)

    def _Compare(self, node):
        marks = [COMPARED.get(type(o), "<") for o in node.ops]
        return Compare(*self.at(node), marks, self.many([node.left, *node.comparators]))

    def _UnaryOp(self, node):
        if isinstance(node.op, ast.Not):
            return Not(*self.at(node), self.read(node.operand))
        return Other(items=[self.read(node.operand)])

    def _BoolOp(self, node):
        mark = "and" if isinstance(node.op, ast.And) else "or"
        return Logic(*self.at(node), mark, self.many(node.values))

    def _IfExp(self, node):
        return Choice(*self.at(node), *self.many([node.test, node.body, node.orelse]))

    def _BinOp(self, node):
        if isinstance(node.op, (ast.Mod, ast.Div)):
            mark = "%" if isinstance(node.op, ast.Mod) else "/"
            return Join(*self.at(node), mark, self.many([node.left, node.right]))
        return super()._BinOp(node)

    def _JoinedStr(self, node):
        return Join(*self.at(node), "text", self.many(node.values))

    def _FormattedValue(self, node):
        return self.read(node.value)

    def _Starred(self, node):
        return Spread(*self.at(node), self.read(node.value))

    def _Call(self, node):
        named = {k.arg: self.read(k.value) for k in node.keywords if k.arg}
        args = self.many(node.args)
        args += [
            Spread(*self.at(k.value), self.read(k.value))
            for k in node.keywords
            if not k.arg
        ]
        return crypto_python.Call(*self.at(node), self.read(node.func), args, named)

    def _comprehension(self, node):
        block = super()._comprehension(node)
        *body, last = block.body
        return Listing(*self.at(node), body, last.items)

    _ListComp = _SetComp = _DictComp = _GeneratorExp = _comprehension

    def _ImportFrom(self, node):
        found, base = [], "." * node.level + (node.module or "")
        for alias in node.names:
            star = alias.name == "*"
            dot = "" if base.endswith(".") else "."
            target = base if star else f"{base}{dot}{alias.name}"
            name = None if star else alias.asname or alias.name
            found.append(Import(*self.at(node), name, target, base))
        return Other(items=found)


class JavaScriptReader(crypto_javascript.Reader):
    def __init__(self, tokens):
        super().__init__(tokens)
        self.marks = {}

    @staticmethod
    def joined(items, used):
        place = items[0].line, items[0].column
        if used == {"&&"}:
            return Logic(*place, "and", items)
        if used <= {"||", "??"}:
            return Logic(*place, "or" if "||" in used else "??", items)
        equal = {"==": "==", "===": "==", "!=": "!=", "!==": "!=", "in": "in"}
        if len(used) == 1 and len(items) == 2 and (mark := next(iter(used))) in equal:
            return Compare(*place, [equal[mark]], items)
        if used == {"%"}:
            return Other(*place, items)
        return crypto_javascript.Reader.joined(items, used)

    @staticmethod
    def maybe(node):
        """a && b() and a ? b() : c() as statements are read like an if."""
        if isinstance(node, Choice):
            return Branch(
                node.line, node.column, [node.test], [[node.yes], [node.no]], True
            )
        if isinstance(node, Logic) and len(node.items) > 1:
            *tests, last = node.items
            test = tests[0]
            if len(tests) > 1:
                test = Logic(node.line, node.column, node.operator, tests)
            if node.operator != "and":
                test = Not(node.line, node.column, test)
            return Branch(node.line, node.column, [test], [[last]])
        return node

    def conditional(self, end):
        node = super().conditional(end)
        # The shared reader makes Either([Other(tests, quiet), *results]).
        if not isinstance(node, crypto_python.Either) or not node.items:
            return node
        first, *results = node.items
        if not (isinstance(first, Other) and first.quiet and len(results) > 1):
            return node
        tests = first.items
        if len(results) != len(tests) + 1:
            return node
        found = results.pop()
        for test, value in zip(reversed(tests), reversed(results), strict=True):
            found = Choice(test.line, test.column, test, value, found)
        return found

    def operand(self, end, keys=True):
        start, denied = self.i, 0
        while self.what[start + denied] == "!":
            denied += 1
        node = super().operand(end, keys)
        if denied % 2 and isinstance(node, Other) and len(node.items) == 1:
            return Not(*self.at(start), node.items[0])
        return node

    def listed(self):
        """Mark ...value. The shared reader makes it one entry of the value."""
        items = super().listed()
        return [
            Spread(i.base.line, i.base.column, i.base)
            if isinstance(i, crypto_python.Index) and i.key is None and i.base
            else i
            for i in items
        ]

    arguments = listed

    def tagged(self, node, text, height):
        return self.low(Tagged(node.line, node.column, node, text), height + 1)

    def attribute(self, index):
        """The name before ={ in a tag, or None for what stands between tags."""
        start = self.tokens.starts[index]
        before = self.tokens.text[max(0, start - JSX_NAME) : start].rstrip()
        if not before.endswith("="):
            return None
        before = before[:-1].rstrip()
        end = len(before)
        while end and (before[end - 1].isalnum() or before[end - 1] in "_$:.-"):
            end -= 1
        return before[end:] or None

    def element(self):
        what, start, close = self.what, self.i, self.match[self.i]
        self.i += 1
        pairs, height = [], 0
        while self.i < close:
            if what[self.i] != "{":
                self.i = self.skip()
                continue
            name, end = self.attribute(self.i), self.match[self.i]
            self.i += 1
            spread = what[self.i] == "..."
            self.i += spread
            items = []
            if self.i < end:
                items.append(self.expression(end))
                height = max(height, self.height)
            self.rest(end, items)
            height = max(height, self.height)
            for item in items:
                if spread:
                    item = Spread(item.line, item.column, item)
                pairs.append((name, item))
        self.i = min(close + 1, self.size)
        return self.low(Element(*self.at(start), pairs), height + 1)

    # Decorators

    def _decorated(self, end):
        start = self.i
        marks = self.decorators(end)
        height = self.height
        before = len(self.hoisted)
        node = self.statement(end)
        self.height = max(height, self.height) + 1
        if node is None and len(self.hoisted) > before:
            node = self.hoisted.pop()
        if isinstance(node, Export):
            node.value = Decorated(*self.at(start), marks, node.value)
            return node
        return Decorated(*self.at(start), marks, node)

    def member(self, close, body):
        start, marks = self.i, []
        while self.what[self.i] == "@" and self.i < close:
            marks += self.decorators(close)
        before = len(body)
        super().member(close, body)
        if marks and len(body) > before:
            body[-1] = Decorated(*self.at(start), marks, body[-1])
        elif marks:
            body += marks

    def parameter(self, marks, name):
        """Called for a parameter with decorators, such as @Body() in NestJS."""
        self.waiting = getattr(self, "waiting", {})
        self.waiting.setdefault(name, []).extend(marks)

    def function(self, start, end, *, method=False):
        self.waiting = {}
        node = super().function(start, end, method=method)
        if self.waiting:
            self.marks[id(node)] = self.waiting
            self.waiting = {}
        return node

    # Exports

    def _export(self, end):
        what, place = self.what, self.at(self.i)
        after = what[self.i + 1]
        if after == "default":
            self.i += 2
            before = len(self.hoisted)
            if what[self.i] in ("function", "class", "async", "abstract", "@"):
                node = self.statement(end)
            else:
                node = self.expression(end)
            if node is None and len(self.hoisted) > before:
                node = self.hoisted[-1]
                return Export(*place, "default", node.name)
            return Export(*place, "default", None, None, node)
        if after == "=":
            self.i += 2
            return Export(*place, "default", None, None, self.expression(end))
        if after == "{" or after == "*":
            return self.passed_on(place, end)
        if after == "type" and what[self.i + 2] in ("{", "*"):
            return super()._export(end)
        before = len(self.hoisted)
        self.i += 1
        node = self.statement(end)
        items = [Export(*place, f.name, f.name) for f in self.hoisted[before:]]
        items += [Export(*place, name, name) for name in declared(node)]
        if node is not None:
            items.insert(0, node)
        if not items:
            return None
        self.height += 1
        return Block(body=items, always=True)

    def passed_on(self, place, end):
        """export {a as b}, export {a} from "x" and export * from "x"."""
        what, found = self.what, []
        self.i += 1
        if what[self.i] == "{":
            i, close = self.i + 1, self.match[self.i]
            while i < close:
                first = i
                while i < close and what[i] != ",":
                    i += 1
                part = [w for w in what[first:i]]
                i += 1
                if (
                    part
                    and is_name(part[0])
                    and not (part[0] == "type" and part[1:] and part[1] != "as")
                ):
                    found.append((part[-1], part[0]))
            self.i = close + 1
        else:
            self.i += 1
            name = "*"
            if what[self.i] == "as":
                name = what[self.i + 1]
                self.i += 2
            found.append((name, "*"))
        target = None
        if what[self.i] == "from" and self.i < end:
            target = self.values[self.i + 1]
            self.i += 2
            if what[self.i] in ("with", "assert") and what[self.i + 1] == "{":
                self.i = self.skip(self.i + 1)
        items = [Export(*place, name, local, target) for name, local in found]
        self.height = 1
        return Block(body=items, always=True)


def declared(node):
    """The names that a declaration makes."""
    if isinstance(node, Decorated):
        node = node.item
    if isinstance(node, Class):
        return [node.name] if node.name else []
    if isinstance(node, Assign):
        return names(node.target)
    if isinstance(node, Other):
        return [name for item in node.items for name in declared(item)]
    return []


def names(target):
    """The names that an assignment sets."""
    if isinstance(target, Name):
        return [target.name]
    if isinstance(target, Assign):
        return names(target.target)
    if isinstance(target, Table):
        return [name for _, item in target.pairs for name in names(item)]
    if isinstance(target, Group):
        return [name for item in target.items for name in names(item)]
    return []


# A language of its own thread: ending: (language, function that turns a File into Code).
MORE = {}
# language: function that gets ({path: Code or what MORE made}, {path: facts of others}) of
# the whole project once, and yields (path, Code) with Aimed calls.
LINK = {}
# Endings of code that is read even if a program wrote it, because other code calls it.
MADE = set()


def language(path, head=b""):
    if crypto_python.wants(path, head):
        return PYTHON
    low = path.lower()
    more = MORE.get(low[low.rfind(".") :]) if "." in low else None
    if more:
        return more[0]
    if low.endswith(crypto_javascript.SUFFIXES):
        return TYPESCRIPT if low.endswith(crypto_javascript.TYPED) else JAVASCRIPT
    return None


def read(file):
    """The Code of one file. Raises nothing for broken code: problem says so."""
    if file.language == PYTHON:
        content = crypto_python._repaired(file.content)
        tree, broken = crypto_python.parse(content)
        problem = crypto_python.BROKEN if broken or content != file.content else None
        return Code(PYTHON, PythonReader(content).many(tree.body), problem)
    if file.language is None:
        raise ValueError("Not code")
    path = file.path.lower()
    more = MORE.get(path[path.rfind(".") :])
    if more:
        return more[1](file)
    typed = path.endswith(crypto_javascript.TYPED)
    elements = not typed or path.endswith(".tsx")
    text = crypto_javascript.decode(file.content)
    reader = JavaScriptReader(Tokens(text, typed=typed, elements=elements))
    body = reader.read()
    return Code(file.language, body, reader.problem(), reader.marks)


__all__ = [
    "Aimed",
    "Assign",
    "Block",
    "Branch",
    "Choice",
    "Class",
    "Code",
    "Compare",
    "Decorated",
    "Element",
    "Exit",
    "Export",
    "Function",
    "Listing",
    "Logic",
    "Not",
    "Spread",
    "Tagged",
    "children",
    "dotted",
    "language",
    "names",
    "read",
    "walk",
]
