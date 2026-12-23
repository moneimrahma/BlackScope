"""Read one file of a web application for the checks of routes and access.

The readers of the cryptography scan step over what does not matter there: exports,
decorators, comparisons and imports between files. Here they keep it. Nothing is run.
"""

import ast
from dataclasses import dataclass, field

from . import crypto_javascript, crypto_python
from .crypto_analysis import BROKEN
from .crypto_flow import (
    Assign,
    Attr,
    Block,
    Call,
    Class,
    Const,
    Function,
    Group,
    Import,
    Index,
    Join,
    Name,
    Node,
    Other,
    Table,
)
from .crypto_javascript_reader import STRING, Reader, is_name
from .crypto_javascript_tokens import Tokens

SAME = frozenset(("==", "!=", "===", "!=="))


@dataclass(slots=True, eq=False)
class Compare(Other):
    """Two or more values are compared with each other, or looked for in each other."""


@dataclass(slots=True, eq=False)
class Not(Other):
    pass


@dataclass(slots=True, eq=False)
class From(Node):
    """A name that comes from another file or a library. member None is all of it."""

    name: str | None = None
    module: str = ""
    member: str | None = None


@dataclass(slots=True, eq=False)
class Unit:
    path: str
    language: str
    nodes: list
    problem: str | None = None
    # What other files can take: name -> node. stars: modules passed on as a whole.
    exports: dict = field(default_factory=dict)
    stars: list = field(default_factory=list)
    # By the id of a function or class.
    decorators: dict = field(default_factory=dict)
    # Annotations by function id and parameter, and decorators of parameters.
    kinds: dict = field(default_factory=dict)
    marks: dict = field(default_factory=dict)
    names: dict = field(default_factory=dict)
    server: bool = False  # "use server" at the top
    common: bool = False  # module.exports is one value

    @property
    def python(self):
        return self.language == "python"


# Types of an object that keeps the records of the class in its brackets.
HOLDERS = frozenset(
    "Repository EntityRepository MongoRepository TreeRepository Model PaginateModel".split()
)


class ScriptReader(Reader):
    def __init__(self, tokens):
        super().__init__(tokens)
        self.exports, self.stars, self.marks = {}, [], {}

    @staticmethod
    def joined(items, used):
        if used <= SAME or used == {"in"}:
            return Compare(items[0].line, items[0].column, items=items, quiet=True)
        return Reader.joined(items, used)

    def operand(self, end, keys=True):
        negated = self.i < end and self.what[self.i] == "!"
        node = super().operand(end, keys)
        return Not(items=[node], quiet=True) if negated else node

    def parameters(self, start):
        found, before = super().parameters(start)
        marks, index, i, close = {}, 0, start + 1, self.match[start]
        while i < close:
            word = self.what[i]
            if word == ",":
                index += 1
            elif word == "@" and is_name(self.what[i + 1]):
                marks.setdefault(index, []).append(self.what[i + 1])
            i = self.angle_end(i) if word == "<" and i in self.angles else self.skip(i)
        if marks:
            self.marks[id(found)] = found, marks
        return found, before

    def annotation(self, end):
        """Repository<Order> keeps the name in it, as Index(Repository, Order)."""
        start = self.i + 1
        found = super().annotation(end)
        if (
            type(found) is Name
            and found.name in HOLDERS
            and self.what[start + 1] == "<"
            and start + 1 in self.angles
        ):
            held = self.type_name(start + 2, self.angle_end(start + 1) - 1)
            if held is not None:
                return Index(found.line, found.column, found, held)
        return found

    def named(self, i):
        """The name of the function that is declared at i, if it has one."""
        i += self.what[i] == "async"
        if self.what[i] != "function":
            return None
        i += 1 + (self.what[i + 1] == "*")
        return self.what[i] if is_name(self.what[i]) else None

    def _export(self, end):
        what, i = self.what, self.i + 1
        if what[i] == "default":
            name = self.named(i + 1)
            node = super()._export(end)
            self.exports["default"] = Name(name=name) if name else node
            return node
        if what[i] == "*":
            alias = what[i + 2] if what[i + 1] == "as" else None
            j = i + (3 if alias else 1)
            if what[j] == "from" and what[j + 1] == STRING:
                if alias:
                    self.exports[alias] = From(module=self.values[j + 1])
                else:
                    self.stars.append(self.values[j + 1])
            return super()._export(end)
        if what[i] == "{" and i in self.match:
            close, module = self.match[i], None
            if what[close + 1] == "from" and what[close + 2] == STRING:
                module = self.values[close + 2]
            part = []
            for j in range(i + 1, close + 1):
                if what[j] not in (",", "}"):
                    part.append(what[j])
                    continue
                if part and part[0] != "type":
                    self.exports[part[-1]] = (
                        From(module=module, member=part[0])
                        if module is not None
                        else Name(name=part[0])
                    )
                part = []
            return super()._export(end)
        name = self.named(i)
        node = super()._export(end)
        if name:
            self.exports[name] = Name(name=name)
        for found in declared(node):
            self.exports[found] = Name(name=found)
        return node


def declared(node):
    """The names that a statement gives a value."""
    waiting, found = [node], []
    while waiting:
        node = waiting.pop()
        if isinstance(node, Assign):
            waiting.append(node.target)
        elif isinstance(node, Name):
            found.append(node.name)
        elif isinstance(node, Table):
            waiting += [item for _, item in node.pairs]
        elif isinstance(node, Group) or type(node) is Other:
            waiting += node.items
        elif isinstance(node, Class) and node.name:
            found.append(node.name)
    return found


class PythonReader(crypto_python.Reader):
    def __init__(self, source):
        super().__init__(source)
        self.decorators, self.kinds = {}, {}

    def typed(self, annotation, value=None):
        return value

    def _FunctionDef(self, node):
        found = super()._FunctionDef(node)
        function = found.items[-1]
        self.decorators[id(function)] = found.items[:-1]
        arguments = (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)
        self.kinds[id(function)] = {
            a.arg: self.read(a.annotation) for a in arguments if a.annotation
        }
        return function

    _AsyncFunctionDef = _FunctionDef

    def _ClassDef(self, node):
        found = super()._ClassDef(node)
        self.decorators[id(found.items[-1])] = found.items[:-1]
        return found.items[-1]

    def filled(self, node):
        return Other()

    def _Compare(self, node):
        items = self.many([node.left, *node.comparators])
        same = all(
            isinstance(o, (ast.Eq, ast.NotEq, ast.In, ast.NotIn)) for o in node.ops
        )
        kind = Compare if same else Other
        return kind(*self.at(node), items=items, quiet=True)

    def _UnaryOp(self, node):
        kind = Not if isinstance(node.op, ast.Not) else Other
        return kind(items=[self.read(node.operand)], quiet=True)

    def _JoinedStr(self, node):
        return Join(*self.at(node), "text", self.many(node.values))

    def _FormattedValue(self, node):
        return self.read(node.value)

    def _Delete(self, node):
        """del a[b] takes an entry out, like a.pop(b)."""
        found = []
        for target in self.many(node.targets):
            if isinstance(target, Index):
                place = target.line, target.column
                func = Attr(*place, target.base, "pop")
                target = Call(*place, func, [target.key])
            found.append(target)
        return Other(items=found)

    def _Import(self, node):
        found = []
        for alias in node.names:
            name = alias.asname or alias.name.partition(".")[0]
            found.append(
                From(*self.at(node), name, alias.name if alias.asname else name)
            )
        return Block(body=found, always=True)

    def _ImportFrom(self, node):
        module = "." * node.level + (node.module or "")
        found = [
            From(
                *self.at(node),
                None if alias.name == "*" else alias.asname or alias.name,
                module,
                None if alias.name == "*" else alias.name,
            )
            for alias in node.names
        ]
        return Block(body=found, always=True)


def flat(nodes):
    """Statements that run where they stand, also in plain blocks."""
    for node in nodes:
        if isinstance(node, Block):
            yield from flat(node.body)
        elif type(node) is Other:
            yield from flat(node.items)
        elif hasattr(node, "paths"):
            for path in node.paths:
                yield from flat(path)
        elif hasattr(node, "handlers"):
            yield from flat(node.body)
            for path in node.handlers:
                yield from flat(path)
        elif node is not None:
            yield node


def directive(nodes):
    """Functions stand first in the list, wherever the file has them."""
    first = next((n for n in nodes if not isinstance(n, Function)), None)
    return isinstance(first, Const) and first.value == "use server"


def members(unit, node):
    """Give the decorators in the body of a JavaScript class to what they stand before."""
    waiting, body = [], []
    for item in node.body:
        if type(item) in (Call, Name):
            waiting.append(item)
            continue
        if waiting:
            unit.decorators[id(item)] = waiting
            waiting = []
        body.append(item)
    node.body = body


def table(unit):
    """The names of the module, and for JavaScript also what it exports the old way."""
    for node in unit.nodes:
        if type(node) is Other and node.items and isinstance(node.items[-1], Class):
            if not unit.python:
                unit.decorators[id(node.items[-1])] = node.items[:-1]
    for node in flat(unit.nodes):
        if isinstance(node, (Function, Class)):
            if node.name:
                unit.names[node.name] = node
            if isinstance(node, Class) and not unit.python:
                members(unit, node)
        elif isinstance(node, Import):
            member = node.target[len(node.full) :].lstrip(".") or None
            if node.name:
                unit.names[node.name] = From(
                    node.line, node.column, node.name, node.full, member
                )
        elif isinstance(node, From):
            if node.name:
                unit.names[node.name] = node
            elif node.module:
                unit.stars.append(node.module)
        elif isinstance(node, Assign):
            assigned(unit, node)
    default = unit.exports.get("default")
    if isinstance(default, Class) and not unit.python:
        if not any(default is known for known in unit.names.values()):
            members(unit, default)


def assigned(unit, node):
    target, value = node.target, node.value
    while isinstance(value, Assign):
        value = value.value
    if isinstance(target, Name):
        unit.names.setdefault(target.name, value)
    elif isinstance(target, (Table, Group)):
        pairs = getattr(target, "pairs", None) or enumerate(
            getattr(target, "items", ())
        )
        for key, item in pairs:
            item = item.target if isinstance(item, Assign) else item
            if isinstance(item, Name):
                name = key.value if isinstance(key, Const) else None
                part = Attr(node.line, node.column, value, name) if name else value
                unit.names.setdefault(item.name, part)
    elif isinstance(target, Attr) and not unit.python:
        base = target.base
        whole = isinstance(base, Name) and base.name == "module"
        if whole and target.name == "exports":
            if isinstance(value, Table):
                for key, item in value.pairs:
                    if isinstance(key, Const):
                        unit.exports[key.value] = item
            unit.exports.setdefault("default", value)
            unit.common = not isinstance(value, Table)
        elif (isinstance(base, Name) and base.name == "exports") or (
            isinstance(base, Attr)
            and base.name == "exports"
            and isinstance(base.base, Name)
            and base.base.name == "module"
        ):
            unit.exports[target.name] = value


def read(path, content):
    """Return the Unit of a file, or None if its language is not read here."""
    lower = path.lower()
    if lower.endswith((".py", ".pyw")):
        tree, broken = crypto_python.parse(content)
        reader = PythonReader(content)
        unit = Unit(path, "python", reader.many(tree.body), BROKEN if broken else None)
        unit.decorators, unit.kinds = reader.decorators, reader.kinds
        table(unit)
        return unit
    if not lower.endswith(crypto_javascript.SUFFIXES):
        return None
    typed = lower.endswith(crypto_javascript.TYPED)
    text = crypto_javascript.decode(content)
    elements = not typed or lower.endswith(".tsx")
    reader = ScriptReader(Tokens(text, typed=typed, elements=elements))
    unit = Unit(path, "typescript" if typed else "javascript", reader.read())
    unit.problem = reader.problem()
    unit.exports, unit.stars = reader.exports, reader.stars
    unit.marks = reader.marks
    unit.server = directive(unit.nodes)
    table(unit)
    return unit
