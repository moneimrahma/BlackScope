"""Write down what each function of a file does, as short expressions that can be kept.

weakness_fields needs to know how a record is put together: which entries an object has,
which come from a spread, what was taken out again and what was compared before. One pass
over the tree of a file replaces local names by the expressions they stand for. The
result is plain data without the tree. Nothing is decided here and no other file is known.

An expression is None (not known) or a tuple:

    ("name", name, line)                a name that the function did not set itself
    ("param", function, position)       a parameter
    ("attr", base, name, line)          base.name and base["name"]
    ("item", base)                      any entry of base
    ("call", what, args, named, line)   args may hold ("spread", value)
    ("obj", ((key, value), ...))        key None: all entries of value; "*": unknown key
    ("list", values)
    ("any", values)                     one of these
    ("mix", values)                     text or a number made from these
    ("lit", value)
    ("without", base, names)            base with these entries taken out
    ("func", number)                    a function of this file
    ("test", operator, values)          ==, !=, in, not in, not, and, or, <
"""

import ast
import re
from dataclasses import dataclass, field, replace

from . import weakness_code as code
from .crypto_flow import (
    Adjust,
    Assign,
    Attr,
    Block,
    Branch,
    Call,
    Class,
    Const,
    Either,
    Exit,
    Function,
    Group,
    Import,
    Index,
    Join,
    Name,
    Other,
    Return,
    Table,
    Try,
    Typed,
)

RIGHTS = re.compile(r"(?i)role|admin|permission|owner|staff|superuser|\bcan[A-Z_]")
MAX_WEIGHT = 100_000
MAX_DEPTH = 60
MAX_ENTRIES = 300
MAX_TEXT = 300
MAX_GUARDS = 24
MAX_EFFECTS = 4000


# Calls that never come back
LEAVES = frozenset(
    "abort flask.abort sys.exit exit quit process.exit notFound forbidden unauthorized".split()
)


@dataclass(slots=True)
class Does:
    """One thing that a function does.

    kind: "call", "set" (value is the object, name the field, new what it gets),
    "take" (value is what is left after an entry was deleted) or "return".
    guards: ((test, whether it holds), ...) at this place.
    """

    kind: str
    value: object
    line: int
    guards: tuple = ()
    name: str | None = None
    new: object = None
    key: object = None  # what stands for the name, if the name is "*"


@dataclass(slots=True)
class Body:
    """A function. number is its place in the list of the file; 0 is the file itself.

    parameters: (name, type or None). marks: decorators of parameters by name.
    inner: it stands inside another function or call and is only read from there.
    """

    number: int
    name: str
    line: int
    parameters: list = field(default_factory=list)
    does: list = field(default_factory=list)
    decorators: list = field(default_factory=list)
    marks: dict = field(default_factory=dict)
    owner: str | None = None
    inner: bool = False
    exported: bool = False
    server: bool = False
    returns: object = None
    defaults: dict = field(default_factory=dict)


def annotated(values, tree):
    """Add what FastAPI finds in Annotated[User, Depends(current_user)] and list[User].

    The common tree keeps only the type User, and nothing of a list. tree is the one of
    Python.
    """

    def held(node):
        """The name of what list[User] or Page[User] | None holds."""
        for _ in range(6):
            if isinstance(node, ast.Subscript):
                if ast.unparse(node.value).rpartition(".")[2] in ("dict", "Dict"):
                    return None
                node = node.slice
            elif isinstance(node, ast.Tuple) and node.elts:
                node = node.elts[0]
            elif isinstance(node, ast.BinOp):
                empty = isinstance(node.left, ast.Constant) and node.left.value is None
                node = node.right if empty else node.left
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                return node.value if re.fullmatch(r"[\w.]{1,200}", node.value) else None
            else:
                break
        return (
            ast.unparse(node) if isinstance(node, (ast.Name, ast.Attribute)) else None
        )

    def inside(node):
        """(type, call) of Annotated[type, call(...)], or None."""
        if not isinstance(node, ast.Subscript) or not isinstance(node.slice, ast.Tuple):
            return None
        if ast.unparse(node.value).rpartition(".")[2] != "Annotated":
            return None
        call = next((n for n in node.slice.elts[1:] if isinstance(n, ast.Call)), None)
        if call is None:
            return None
        names = [ast.unparse(n)[:200] for n in (call.func, *call.args[:1])]
        if not all(re.fullmatch(r"[\w.]+(?:\(.*\))?", name) for name in names):
            return None
        names = [name.partition("(")[0] for name in names]
        first, *args = [("name", name, node.lineno) for name in names]
        return ast.unparse(node.slice.elts[0]), (
            "call",
            first,
            tuple(args),
            (),
            node.lineno,
        )

    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            if isinstance(node.targets[0], ast.Name) and (found := inside(node.value)):
                values.aliases[node.targets[0].id] = found
    places = {(b.name, b.line): b for b in values.bodies}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        body = places.get((node.name, node.lineno))
        if body and body.returns is None and node.returns is not None:
            body.returns = held(node.returns)
        given = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
        for position, item in enumerate(given if body else ()):
            found = inside(item.annotation) if item.annotation else None
            if (
                found
                and position < len(body.parameters)
                and position not in body.defaults
            ):
                if body.parameters[position][0] == item.arg:
                    body.defaults[position] = found[1]


@dataclass(slots=True)
class Kind:
    """A class: its bases, the values and the types that its fields get."""

    name: str
    line: int
    bases: list = field(default_factory=list)
    fields: dict = field(default_factory=dict)
    types: dict = field(default_factory=dict)
    lines: dict = field(default_factory=dict)
    methods: dict = field(default_factory=dict)
    decorators: list = field(default_factory=list)


@dataclass(slots=True)
class Values:
    """What one file does. names: values that the file gives to its own names."""

    language: str
    bodies: list = field(default_factory=list)
    names: dict = field(default_factory=dict)
    classes: dict = field(default_factory=dict)
    directive: str | None = None
    aliases: dict = field(default_factory=dict)  # CurrentUser = Annotated[User, ...]
    cut: bool = False  # the file does more than was kept


NOTHING = ("lit", None)


class State:
    """Names and guards at one place of a function. gone: nothing after it runs."""

    __slots__ = ("names", "guards", "gone")

    def __init__(self, names, guards=()):
        self.names, self.guards, self.gone = names, guards, False

    def copy(self, *guards):
        kept = (*self.guards, *guards)[-MAX_GUARDS:]
        return State(dict(self.names), kept)


class Lowering:
    def __init__(self, tree):
        self.tree = tree
        self.values = Values(tree.language)
        self.python = tree.language == code.PYTHON
        self.weights = {}
        self.kept = []
        self.rights = {}  # {id of a test: (the test, whether it is about rights)}
        self.effects = 0
        self.assigned = {}  # id of an assignment inside an expression: its value
        self.line = 1
        self.exports = {}
        self.taken = set()  # ids of objects from which an entry was deleted in place
        self.own = None  # names that the file gets or makes, if they were needed

    # Building expressions with a limit on their size

    def made(self, value, parts):
        weight, depth = 1, 0
        for part in parts:
            if type(part) is tuple:
                w, d = self.weights.get(id(part), (1, 0))
                weight += w
                depth = max(depth, d)
        if weight > MAX_WEIGHT or depth >= MAX_DEPTH:
            self.values.cut = self.values.cut or self.matters(parts)
            return None
        self.weights[id(value)] = weight, depth + 1
        self.kept.append(value)
        return value

    def matters(self, parts):
        """Whether parts have something in them that this file gets or makes."""
        if self.own is None:
            self.own, waiting = set(), [*self.tree.body]
            while waiting:
                node = waiting.pop()
                if isinstance(node, (Import, Function, Class, Name)):
                    self.own.add(node.name)
                if isinstance(node, Assign):
                    waiting.append(node.target)
                    if isinstance(node.target, (Table, Group)):
                        waiting += code.children(node.target)
                elif not isinstance(node, Name):
                    inner = code.children(node)
                    waiting += [n for n in inner if not isinstance(n, Name)]
        waiting = [*parts]
        while waiting:
            part = waiting.pop()
            if type(part) is not tuple or not part:
                continue
            if part[0] == "name" and isinstance(part[-1], int):
                if part[1] in self.own or None in self.own:
                    return True
            elif part[0] in ("param", "this", "func"):
                return True
            else:
                waiting += part
        return False

    def attr(self, base, name, line):
        if base is None:
            return None
        if base[0] == "obj":
            for key, value in reversed(base[1]):
                if key == name:
                    return value
                if key is None or key == "*":
                    break
            else:
                return None
        return self.made(("attr", base, name, line), (base,))

    def item(self, base):
        return None if base is None else self.made(("item", base), (base,))

    def many(self, kind, values):
        values = tuple(values)[:MAX_ENTRIES]
        return self.made((kind, values), values)

    def any(self, values):
        found = []
        for value in values:
            for one in value[1] if value and value[0] == "any" else (value,):
                if one is not None and all(one is not f and one != f for f in found):
                    found.append(one)
        # A loop that takes names out of an object runs, as far as anybody can tell.
        taken = []
        for one in found:
            while one and one[0] == "obj" and one[1] and one[1][0][0] is None:
                one = one[1][0][1]  # The same object after other entries were set
            if one and id(one) in self.taken:
                taken += one[1][1] if one[1][0] == "any" else (one[1],)
        found = [one for one in found if all(one is not old for old in taken)]
        if len(found) < 2:
            return found[0] if found else None
        return self.many("any", found)

    def changed(self, old, name, value):
        """The object old after its entry name was set."""
        pairs = old[1] if old and old[0] == "obj" else ((None, old),)
        pairs = tuple(p for p in pairs if p[0] != name)
        pairs = (*pairs, (name, value))[:MAX_ENTRIES]
        return self.made(("obj", pairs), [v for _, v in pairs])

    def about_rights(self, test):
        """Whether a test has the name of a role or a right in it."""
        key = id(test)
        if key not in self.rights:
            waiting, found = [test], False
            for _ in range(200):
                if not waiting or found:
                    break
                item = waiting.pop()
                if isinstance(item, tuple):
                    waiting += item
                found = isinstance(item, str) and bool(RIGHTS.search(item))
            self.rights[key] = test, found
        return self.rights[key][1]

    def without(self, base, names):
        if base is None or not names:
            return base
        return self.made(("without", base, tuple(names)), (base,))

    # Functions

    def run(self):
        body = self.tree.body
        for node in body:  # The tree has the functions first.
            if isinstance(node, Const) and node.value in ("use server", "use client"):
                self.values.directive = node.value
        whole = Body(0, "", 1)
        self.values.bodies.append(whole)
        state = State({})
        self.block(body, state, whole)
        self.values.names = state.names
        for name, local in self.exports.items():
            value = local if isinstance(local, tuple) else state.names.get(local)
            if value and value[0] == "func":
                found = self.values.bodies[value[1]]
                found.exported = True
                found.name = found.name or name
        return self.values

    def function(
        self, node, state, outer, owner=None, name=None, decorators=(), inner=True
    ):
        bodies = self.values.bodies
        body = Body(len(bodies), node.name or name or "", node.line, owner=owner)
        body.inner = inner and outer.number != 0 or inner and not (node.name or name)
        bodies.append(body)
        body.decorators = [self.read(d, state, outer) for d in decorators]
        names = dict(state.names) if outer.number else {}
        for position, (parameter, default) in enumerate(node.parameters):
            kind = None
            if isinstance(default, Typed):
                kind, default = self.annotated(default.type, default.value)
            body.parameters.append((parameter, kind))
            if default is not None:
                body.defaults[position] = self.read(default, state, outer)
            names[parameter] = ("param", body.number, position)
        marks = self.tree.marks.get(id(node)) or {}
        for parameter, found in marks.items():
            body.marks[parameter] = [self.read(d, state, outer) for d in found]
        if node.returns is not None:
            body.returns = self.type(node.returns)
        if not self.python and node.receiver is None and owner and outer.number == 0:
            names["this"] = ("this", owner)
        inside = State(names)
        for first in node.body[:2]:
            if isinstance(first, Const) and first.value == "use server":
                body.server = True
        self.block(node.body, inside, body)
        return ("func", body.number)

    def annotated(self, node, default):
        """Annotated[User, Depends(current_user)] says what a default says elsewhere."""
        while isinstance(node, Either) and len(node.items) == 1:
            node = node.items[0]
        if isinstance(node, Index) and (code.dotted(node.base) or "").endswith(
            "Annotated"
        ):
            parts = node.key.items if isinstance(node.key, Group) else [node.key]
            calls = [p for p in parts[1:] if isinstance(p, Call)]
            return self.type(
                parts[0]
            ), default if default is not None or not calls else calls[0]
        return self.type(node), default

    def type(self, node):
        """The name of a type: Optional[User], User | None and list[User] are User."""
        if isinstance(node, (Either, Group)):
            found = [self.type(item) for item in node.items]
            return next((f for f in found if f and f not in ("None", "null")), None)
        if isinstance(node, Index):
            # What a list or a page holds counts, and not that there are several.
            return self.type(node.key) or self.type(node.base)
        if isinstance(node, Typed):
            return self.type(node.type)
        return code.dotted(node) if node is not None else None

    # Statements

    def block(self, body, state, outer):
        for node in body:
            if state.gone:
                break
            self.statement(node, state, outer)

    def statement(self, node, state, outer):
        if node is None:
            return
        self.line = node.line or self.line
        if isinstance(node, Assign):
            self.assign(node, state, outer)
        elif isinstance(node, Adjust):
            old = self.read(node.target, state, outer)
            new = self.many("mix", (old, self.read(node.value, state, outer)))
            if node.operator in ("or", "??", ""):
                new = self.any((old, new))
            self.store(node.target, new, state, outer)
        elif isinstance(node, Branch):
            self.branch(node, state, outer)
        elif isinstance(node, Block):
            self.inner_block(node, state, outer)
        elif isinstance(node, Try):
            self.attempt(node, state, outer)
        elif isinstance(node, Return):
            value = self.read(node.value, state, outer)
            line = getattr(node.value, "line", 0) or node.line or self.line
            self.note(outer, Does("return", value, line, state.guards))
            state.gone = True
        elif isinstance(node, Exit):
            state.gone = True
        elif isinstance(node, Function):
            name = node.name or ""
            state.names[name] = self.function(node, state, outer)
            if not outer.number and node.name:
                self.values.bodies[state.names[name][1]].inner = False
        elif isinstance(node, Class):
            self.kind(node, state, outer)
        elif isinstance(node, code.Decorated):
            self.decorated(node, state, outer)
        elif isinstance(node, code.Export):
            self.export(node, state, outer)
        elif isinstance(node, Import):
            state.names.pop(node.name, None)
        elif isinstance(node, Other):
            self.other(node, state, outer)
        else:
            self.read(node, state, outer)
            if isinstance(node, Call) and code.dotted(node.func) in LEAVES:
                state.gone = True

    def other(self, node, state, outer):
        """delete user.password, del data["role"], or several statements in one."""
        for item in node.items:
            taken = isinstance(item, (Attr, Index)) and len(node.items) == 1
            if taken:
                name = self.key(item, state, outer)
                base = self.read(item.base, state, outer)
                key = item.key if isinstance(item, Index) and name is None else None
                name = name or self.read(key, state, outer) or "*"
                left = self.without(base, (name,))
                self.taken.add(id(left))
                self.put(item.base, left, state)
                self.note(outer, Does("take", left, self.line, state.guards))
            else:
                self.statement(item, state, outer)

    def export(self, node, state, outer):
        if node.target:
            return
        if node.value is not None:
            item = node.value
            marks = ()
            if isinstance(item, code.Decorated):
                item, marks = item.item, item.decorators
            if isinstance(item, Function):
                value = self.function(item, state, outer, None, node.name, marks, False)
            elif isinstance(item, Class):
                self.kind(item, state, outer, marks)
                return
            else:
                value = self.read(item, state, outer)
            self.exports[node.name] = value
            state.names.setdefault(node.name, value)
        elif node.local:
            self.exports[node.name] = node.local

    def decorated(self, node, state, outer):
        item = node.item
        if isinstance(item, code.Export):
            item = item.value
        if isinstance(item, Block) and item.body:
            # @Controller() export class A {}: the class and then its export
            first, *rest = item.body
            if isinstance(first, (Class, Function)):
                self.decorated(replace(node, item=first), state, outer)
                self.block(rest, state, outer)
                return
        if isinstance(item, Function):
            value = self.function(
                item, state, outer, None, None, node.decorators, False
            )
            if item.name:
                state.names[item.name] = value
        elif isinstance(item, Class):
            self.kind(item, state, outer, node.decorators)
        else:
            for part in (*node.decorators, item):
                self.statement(part, state, outer)

    def kind(self, node, state, outer, decorators=()):
        found = Kind(node.name or "", node.line)
        found.bases = [name for b in node.bases if (name := self.type(b))]
        found.decorators = [self.read(d, state, outer) for d in decorators]
        for part in node.body:
            marks, part = (
                (part.decorators, part.item)
                if isinstance(part, code.Decorated)
                else ((), part)
            )
            if isinstance(part, Function):
                name = part.name or ""
                value = self.function(
                    part, state, outer, found.name, None, marks, False
                )
                found.methods[name] = value[1]
                body = self.values.bodies[value[1]]
                if name in ("constructor", "__init__"):
                    for parameter, kind in body.parameters:
                        if kind:
                            found.types.setdefault(parameter, kind)
            elif isinstance(part, Assign) and isinstance(part.target, Name):
                name, value = part.target.name, part.value
                if isinstance(value, Typed):
                    found.types[name] = self.type(value.type)
                    value = value.value
                if isinstance(value, Function):
                    number = self.function(
                        value, state, outer, found.name, name, marks, False
                    )
                    found.methods[name] = number[1]
                    continue
                found.fields[name] = self.read(value, state, outer)
                found.lines[name] = part.target.line or part.line or node.line
            elif isinstance(part, Class):
                inner = Kind(part.name or "", part.line)
                for item in part.body:
                    if isinstance(item, Assign) and isinstance(item.target, Name):
                        inner.fields[item.target.name] = self.read(
                            item.value, state, outer
                        )
                        inner.lines[item.target.name] = item.target.line
                found.fields[inner.name] = inner
            elif isinstance(part, Name) and self.python:
                pass
        self.values.classes[found.name] = found
        state.names[found.name] = ("name", found.name, node.line)

    def branch(self, node, state, outer):
        tests = [self.read(t, state, outer) for t in node.first]
        while len(tests) < len(node.paths) - bool(node.complete):
            tests.append(None)
        ends, before = [], []
        paths = [*node.paths] + ([] if node.complete else [None])
        for position, path in enumerate(paths):
            here = state.copy(*before)
            if position < len(tests) and path is not None:
                if tests[position] is not None:
                    here = state.copy(*before, (tests[position], True))
                    before.append((tests[position], False))
            if path is not None:
                self.block(path, here, outer)
            ends.append(here)
        self.join(state, ends)

    def join(self, state, ends):
        """Go on behind several ways. Those that left do not count."""
        ends = [end for end in ends if not end.gone]
        if not ends:
            state.gone = True
            return
        if len(ends) == 1:
            state.names, state.guards = ends[0].names, ends[0].guards
            return
        names = {}
        for name in dict.fromkeys(name for end in ends for name in end.names):
            values = [end.names.get(name) for end in ends]
            first = values[0]
            same = all(value is first for value in values)
            names[name] = first if same else self.any(values)
        state.names = names
        shared = ends[0].guards
        for end in ends[1:]:
            shared = tuple(
                g for g in shared if any(g is o or g == o for o in end.guards)
            )
        state.guards = shared

    def inner_block(self, node, state, outer):
        if node.always and not node.loop:
            inside = State(state.names, state.guards)
            self.block(node.body, inside, outer)
            state.names, state.guards = inside.names, inside.guards
            state.gone = inside.gone and not node.label
            return
        inside = state.copy()
        self.block(node.body, inside, outer)
        inside.gone = False
        inside.guards = state.guards
        self.join(state, [inside, state.copy()])
        self.block(node.orelse, state, outer)

    def attempt(self, node, state, outer):
        inside = state.copy()
        self.block([*node.body, *node.orelse], inside, outer)
        ends = [inside]
        for handler in node.handlers:
            other = State({**inside.names, **state.names}, state.guards)
            body = handler if isinstance(handler, list) else [handler]
            self.block(body, other, outer)
            if any(isinstance(part, (Block, Return, Exit)) for part in body):
                ends.append(other)
        after = [end for end in ends if not end.gone]
        # What the body made is what counts later. A handler rarely makes more.
        if inside in after:
            state.names, state.guards = inside.names, inside.guards
        else:
            self.join(state, ends)
        if node.last:
            gone, state.gone = state.gone, False
            self.block(node.last, state, outer)
            state.gone = state.gone or gone

    # Assignments

    def assign(self, node, state, outer):
        value = node.value
        if isinstance(value, Function) or (
            isinstance(value, Typed) and isinstance(value.value, Function)
        ):
            function = value if isinstance(value, Function) else value.value
            name = code.dotted(node.target)
            last = name.rpartition(".")[2] if name else None
            found = self.function(
                function, state, outer, None, last, (), bool(outer.number)
            )
            if name and name.startswith(("exports.", "module.exports")):
                self.exports[last] = found
                state.names.setdefault(last, found)
                self.values.bodies[found[1]].exported = True
            self.store(node.target, found, state, outer, quiet=True)
            return
        found = self.read(value, state, outer)
        if found and not self.python and isinstance(node.target, Attr):
            # exports.create = asyncHandler(async (req, res) => ...)
            if code.dotted(node.target.base) in ("exports", "module.exports"):
                self.exports[node.target.name] = found
                state.names.setdefault(node.target.name, found)
        self.store(node.target, found, state, outer)

    def key(self, node, state, outer):
        if isinstance(node, Attr):
            return node.name
        found = self.read(node.key, state, outer) if node.key is not None else None
        if found and found[0] == "lit" and isinstance(found[1], str):
            return found[1]
        return None

    def store(self, target, value, state, outer, quiet=False):
        if isinstance(target, Name):
            state.names[target.name] = value
        elif isinstance(target, Assign):
            default = self.read(target.value, state, outer)
            self.store(target.target, self.any((value, default)), state, outer)
        elif isinstance(target, Table):
            named = []
            for key, item in target.pairs:
                if key is None or isinstance(key, Other):
                    self.store(item, self.without(value, named), state, outer)
                    continue
                name = key.value if isinstance(key, Const) else None
                if isinstance(name, str):
                    named.append(name)
                    line = getattr(item, "line", 0) or self.line
                    self.store(item, self.attr(value, name, line), state, outer)
                else:
                    self.store(item, self.item(value), state, outer)
        elif isinstance(target, Group):
            for position, item in enumerate(target.items):
                if isinstance(item, code.Spread):
                    self.store(item.value, value, state, outer)
                    continue
                part = self.item(value)
                if value and value[0] == "list" and position < len(value[1]):
                    part = value[1][position]
                elif value and value[0] in ("item", "call", "param"):
                    part = self.made(
                        ("attr", value, str(position), self.line), (value,)
                    )
                self.store(item, part, state, outer)
        elif isinstance(target, (Attr, Index)):
            name = self.key(target, state, outer) or "*"
            key = (
                self.read(target.key, state, outer)
                if name == "*" and isinstance(target, Index)
                else None
            )
            base = self.read(target.base, state, outer)
            if not quiet:
                line = target.line or self.line
                self.note(
                    outer, Does("set", base, line, state.guards, name, value, key)
                )
            if base and base[0] == "name":
                base = state.names.get(base[1], base)  # It must not contain itself.
            rights = tuple(g for g in state.guards if self.about_rights(g[0]))
            if rights and value and name != "*":
                # if (user.role === "admin") changes.role = body.role
                value = self.made(("when", value, rights), (value,))
            self.put(target.base, self.changed(base, name, value), state)
        elif isinstance(target, Typed):
            self.store(target.value, value, state, outer)

    def put(self, target, value, state):
        """Give a changed object back to the name or entry that holds it."""
        if isinstance(target, Name):
            if target.name in state.names:
                state.names[target.name] = value
        elif isinstance(target, Attr) and code.dotted(target):
            root = code.dotted(target).split(".")
            old = state.names.get(root[0])
            if old is None:
                return
            olds = [old]
            for name in root[1:-1]:
                olds.append(self.attr(olds[-1], name, target.line))
            for name, old in zip(reversed(root[1:]), reversed(olds), strict=True):
                value = self.changed(old, name, value)
            state.names[root[0]] = value

    def note(self, outer, does):
        if self.effects < MAX_EFFECTS:
            self.effects += 1
            outer.does.append(does)
        else:
            self.values.cut = True

    # Expressions

    def read(self, node, state, outer):
        if node is None:
            return None
        self.line = node.line or self.line
        method = READERS.get(type(node))
        if method:
            return method(self, node, state, outer)
        for child in code.children(node):
            self.read(child, state, outer)
        return None

    def _const(self, node, state, outer):
        value = node.value
        if isinstance(value, str):
            return ("lit", value[:MAX_TEXT])
        return ("lit", value if isinstance(value, (int, float, bool)) else None)

    def _name(self, node, state, outer):
        if node.name in state.names:
            found = state.names[node.name]
            # Functions of the file see its names later, with their last value.
            return found if outer.number else ("name", node.name, node.line)
        return ("name", node.name, node.line)

    def _attr(self, node, state, outer):
        return self.attr(
            self.read(node.base, state, outer), node.name, node.line or self.line
        )

    def _index(self, node, state, outer):
        base = self.read(node.base, state, outer)
        key = self.key(node, state, outer)
        if key is not None:
            return self.attr(base, key, node.line or self.line)
        return self.item(base)

    def _call(self, node, state, outer):
        line = node.line or self.line
        if isinstance(node.func, Name) and node.func.name == "typeof":
            # Tells the type of a value and not the value.
            return self.many("mix", [self.read(a, state, outer) for a in node.args])
        what = self.read(node.func, state, outer)
        args = []
        for arg in node.args:
            if isinstance(arg, code.Spread):
                value = self.read(arg.value, state, outer)
                args.append(self.made(("spread", value), (value,)))
            else:
                args.append(self.read(arg, state, outer))
        named = tuple((n, self.read(v, state, outer)) for n, v in node.named.items())
        parts = (what, *args, *(v for _, v in named))
        value = self.made(("call", what, tuple(args), named, line), parts)
        if value is not None:
            self.note(outer, Does("call", value, line, state.guards))
        return value

    def _group(self, node, state, outer):
        found = []
        for item in node.items:
            if isinstance(item, code.Spread):
                found.append(self.item(self.read(item.value, state, outer)))
            else:
                found.append(self.read(item, state, outer))
        return self.many("list", found)

    def _table(self, node, state, outer):
        pairs = []
        for key, value in node.pairs[:MAX_ENTRIES]:
            read = self.read(value, state, outer)
            if key is None or isinstance(key, Other) and not key.items:
                pairs.append((None, read))
                continue
            name = self.read(key, state, outer)
            if name and name[0] == "lit" and name[1] is not None:
                pairs.append((str(name[1]), read))
            else:
                pairs.append(("*", read))
        return self.made(("obj", tuple(pairs)), [v for _, v in pairs])

    def _choice(self, node, state, outer):
        test = self.read(node.test, state, outer)
        found = []
        for part, holds in ((node.yes, True), (node.no, False)):
            here = state.copy(*(((test, holds),) if test is not None else ()))
            found.append(self.read(part, here, outer))
        return self.any(found)

    def _logic(self, node, state, outer):
        found = []
        here = state
        for item in node.items:
            value = self.read(item, here, outer)
            found.append(value)
            if node.operator != "??" and value is not None:
                here = here.copy((value, node.operator == "and"))
        if any(self.tests(value) for value in found):
            return self.made(("test", node.operator, tuple(found)), found)
        if node.operator == "and":
            # a && {...}: the value is the last one, or something empty.
            return found[-1]
        return self.any(found)

    @staticmethod
    def tests(value):
        return value is not None and value[0] == "test"

    def _compare(self, node, state, outer):
        items = [self.read(item, state, outer) for item in node.items]
        found = [
            self.made(("test", mark, (a, b)), (a, b))
            for mark, a, b in zip(node.operators, items, items[1:], strict=False)
        ]
        if len(found) == 1:
            return found[0]
        return self.made(("test", "and", tuple(found)), found)

    def _not(self, node, state, outer):
        value = self.read(node.item, state, outer)
        return self.made(("test", "not", (value,)), (value,))

    def _join(self, node, state, outer):
        items = [self.read(item, state, outer) for item in node.items]
        if all(i and i[0] == "lit" and isinstance(i[1], str) for i in items):
            return ("lit", "".join(i[1] for i in items)[:MAX_TEXT])
        return self.many("mix", items if len(items) > 1 else [*items, ("lit", "")])

    def _either(self, node, state, outer):
        return self.any([self.read(item, state, outer) for item in node.items])

    def _typed(self, node, state, outer):
        return self.read(node.value, state, outer)

    def _function(self, node, state, outer):
        return self.function(node, state, outer)

    def _spread(self, node, state, outer):
        return self.read(node.value, state, outer)

    def _listing(self, node, state, outer):
        inside = state.copy()
        self.block(node.body, inside, outer)
        items = [self.read(item, inside, outer) for item in node.items]
        return self.many("list", items)

    def _tagged(self, node, state, outer):
        what = self.read(node.tag, state, outer)
        text = self.read(node.text, state, outer)
        line = node.line or self.line
        value = self.made(("call", what, (text,), (), line), (what, text))
        if value is not None:
            self.note(outer, Does("call", value, line, state.guards))
        return value

    def _element(self, node, state, outer):
        pairs = []
        for name, value in node.pairs:
            read = self.read(value, state, outer)
            if name is not None or isinstance(value, code.Spread):
                pairs.append((name, read))
        return None

    def _other(self, node, state, outer):
        items = [self.read(item, state, outer) for item in node.items]
        if len(items) == 1 and not node.quiet:
            # await x, x!, (x): the value stays the same. -x and +x keep their input.
            return items[0]
        return self.many("mix", items) if items else None

    def _assigned(self, node, state, outer):
        # x[x[0] += 1] += 1 holds the inner one twice, so each is followed only once.
        if id(node) not in self.assigned:
            self.assigned[id(node)] = None
            self.assign(node, state, outer)
            self.assigned[id(node)] = self.read(node.target, state, outer)
        return self.assigned[id(node)]

    def _class(self, node, state, outer):
        self.kind(node, state, outer)
        return None

    def _statement(self, node, state, outer):
        self.statement(node, state, outer)
        return None


READERS = {
    Const: Lowering._const,
    Name: Lowering._name,
    Attr: Lowering._attr,
    Index: Lowering._index,
    Call: Lowering._call,
    code.Aimed: Lowering._call,
    code.Awaited: Lowering._call,
    Group: Lowering._group,
    Table: Lowering._table,
    code.Choice: Lowering._choice,
    code.Logic: Lowering._logic,
    code.Compare: Lowering._compare,
    code.Not: Lowering._not,
    Join: Lowering._join,
    Either: Lowering._either,
    Typed: Lowering._typed,
    Function: Lowering._function,
    code.Spread: Lowering._spread,
    code.Listing: Lowering._listing,
    code.Tagged: Lowering._tagged,
    code.Element: Lowering._element,
    Other: Lowering._other,
    Assign: Lowering._assigned,
    Class: Lowering._class,
    Block: Lowering._statement,
    Branch: Lowering._statement,
    Try: Lowering._statement,
    Return: Lowering._statement,
}


def lower(tree):
    """The Values of one Code."""
    return Lowering(tree).run()
