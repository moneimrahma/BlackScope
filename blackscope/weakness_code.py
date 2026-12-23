"""Python, JavaScript and TypeScript as one kind of tree for the weakness scan.

The readers of the cryptography scan do the work. The subclasses here keep what they
leave out because cryptography does not need it: comparisons, not, decorators, exports,
imports from the same project, markup and tagged templates.

Nodes that are not described here are those of crypto_flow. An if is a Branch: first
holds the tests and paths the bodies, one more than tests if there is an else.
"""

import ast
from dataclasses import dataclass, field

from . import crypto_javascript, crypto_python, weakness_components
from .crypto_flow import (
    Assign,
    Attr,
    Block,
    Branch,
    Call,
    Class,
    Const,
    Exit,
    Function,
    Group,
    Import,
    Index,
    Join,
    Name,
    Node,
    Other,
    Table,
    Try,
    Typed,
)
from .crypto_javascript_reader import REGULAR, STRING, is_name
from .crypto_javascript_tokens import CHILDREN as CONTENT
from .crypto_javascript_tokens import CLOSING_TAG, IN_TAG, Tokens

MAX_TAGS = 60  # tags inside each other
MAX_PATTERN = 1000
NO_TEXT = ("number", "boolean", "bigint")
PYTHON, JAVASCRIPT, TYPESCRIPT = "python", "javascript", "typescript"
# What stands for the parts of a tag in the tokens of JSX.
TAG, ATTRIBUTE, WORDS = "tag ", "attribute ", "words "
TAG_END, SELF_END, CLOSE = "tag-end ", "self-end ", "close "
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
    """operators has one entry less than items. === is ==, and !== is !=.

    In JavaScript < stands for <=, > for >=, and instanceof is an operator too.
    """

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
class Pairs(Spread):
    """**value in a call of Python."""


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
    again: a name for the call if it gives the same each time, such as a.Value(). It
    begins with the name of the variable, and what a test says of one counts for all.
    """

    targets: tuple = ()
    again: str | None = None


@dataclass(slots=True, eq=False)
class Results(Group):
    """Several results of one function. The last one says whether it went well.

    Only for a language in which that is so, such as Go. A tuple is a Group.
    """


@dataclass(slots=True, eq=False)
class Element(Node):
    """Markup in JSX. pairs: (name of the attribute, or None for content, value).

    tag: a Const with the name of an HTML tag, or the Name or Attr of a component. It is
    None for <>...</>. An attribute without a value is True. Fixed text between tags is
    left out.
    """

    pairs: list = field(default_factory=list)
    tag: Node = None


@dataclass(slots=True, eq=False)
class Pattern(Node):
    """A regular expression, as it is written: /^[a-z]+$/i."""

    text: str = ""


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
    Results: ("items",),
    Join: ("items",),
    Other: ("items",),
    Assign: ("target", "value"),
    Typed: ("type", "value"),
}


def children(node):
    """The nodes right below a node, in the order of the code."""
    if isinstance(node, Element) and node.tag is not None:
        yield node.tag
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


def is_exports(node):
    """Whether x in x = node becomes module.exports, as in x = module.exports = {}."""
    for _ in range(4):
        if not isinstance(node, Assign):
            break
        if is_exports(node.target):
            return True
        node = node.value
    return dotted(node) == "module.exports" if isinstance(node, Attr) else False


LISTS = {"list", "List", "set", "Set", "Sequence", "tuple", "Tuple", "frozenset"}
# Calls that only run a function somewhere else: the position of that function.
RELAYS = {
    **dict.fromkeys(("asyncio.to_thread", "to_thread", "run_in_threadpool"), 0),
    **dict.fromkeys(("anyio.to_thread.run_sync", "to_thread.run_sync"), 0),
    "run_in_executor": 1,
}


class Plainer(ast.NodeTransformer):
    """Literal["a", "b"] is read as Literal, and list[int] as int."""

    def visit_Subscript(self, node):
        name = getattr(node.value, "attr", getattr(node.value, "id", ""))
        if name == "Literal":
            return node.value
        node = self.generic_visit(node)
        if name == "Mapped":  # a column of SQLAlchemy
            return node.slice
        inner = getattr(node.slice, "attr", getattr(node.slice, "id", ""))
        if name in LISTS and inner in ("int", "float", "bool", "UUID", "Literal"):
            return node.slice
        return node


class Rest(str):
    """The name of a parameter that takes all further arguments."""


class More(str):
    """The name of a parameter that takes all further named arguments."""


class Yield(Other):
    """yield x, which is what a caller gets one after the other."""


class PythonReader(crypto_python.Reader):
    """marks: what stands in Annotated[...] behind the type of a parameter."""

    def __init__(self, source):
        super().__init__(source)
        self.marks = {}

    def typed(self, annotation, value=None):
        if isinstance(annotation, (ast.Subscript, ast.BinOp)):
            annotation = Plainer().visit(annotation)
        return super().typed(annotation, value)

    def _Assert(self, node):
        """if not x: raise"""
        words = {k: getattr(node, k) for k in node._attributes}
        wrong = ast.UnaryOp(ast.Not(), node.test, **words)
        end = ast.Raise(node.msg, None, **words)
        return self.read(ast.If(wrong, [end], [], **words))

    def _AnnAssign(self, node):
        """name: Annotated[str, Field(pattern="[a-z]+")] says it like = Field(...)."""
        kind = node.annotation
        if isinstance(kind, ast.Subscript) and isinstance(kind.slice, ast.Tuple):
            if node.value is None or isinstance(node.value, ast.Constant):
                for mark in kind.slice.elts[1:]:
                    if isinstance(mark, ast.Call) and any(
                        k.arg in ("pattern", "regex") for k in mark.keywords
                    ):
                        value = self.typed(kind, self.read(mark))
                        target = self.read(node.target)
                        return Assign(target=target, value=value, keeps=True)
        return super()._AnnAssign(node)

    def filled(self, node):
        """total: ClassVar[int] = 5 is not set by the constructor, nor is _x in a model."""
        names = {
            getattr(base, "attr", getattr(base, "id", None)) for base in node.bases
        }
        body = [
            item
            for item in node.body
            if not isinstance(item, ast.AnnAssign)
            or "ClassVar" not in ast.dump(item.annotation)
            and not (
                "BaseModel" in names and getattr(item.target, "id", "").startswith("_")
            )
        ]
        return super().filled(ast.ClassDef(**{**vars(node), "body": body}))

    def parameters(self, args):
        """def f(a, *more, key): what stands behind a goes into more, not into key."""
        found = super().parameters(args)
        if args.vararg and args.kwonlyargs:
            names = [name for name, _ in found]
            more = found.pop(names.index(args.vararg.arg))
            found.insert(names.index(args.kwonlyargs[0].arg), more)
        kinds = {}
        if args.vararg:
            kinds[args.vararg.arg] = Rest
        if args.kwarg:
            kinds[args.kwarg.arg] = More
        return [(kinds.get(name, str)(name), default) for name, default in found]

    def annotated(self, args):
        found = {}
        for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs):
            kind = arg.annotation
            if isinstance(kind, ast.Subscript) and isinstance(kind.slice, ast.Tuple):
                name = getattr(kind.value, "attr", getattr(kind.value, "id", None))
                if name == "Annotated":
                    found[arg.arg] = self.many(kind.slice.elts[1:])
        return found

    def _Match(self, node):
        found = super()._Match(node)
        subject = self.read(node.subject)
        for path, case in zip(found.paths, node.cases, strict=True):
            path[:0] = self.bound(case.pattern, subject, 0)
        return found

    def bound(self, pattern, value, depth):
        """The names that a pattern sets, as assignments."""
        found, place = [], self.at(pattern)
        if depth > 20:
            return found
        if isinstance(pattern, (ast.MatchAs, ast.MatchStar)) and pattern.name:
            found.append(Assign(*place, Name(*place, pattern.name), value))
        inner = []
        if isinstance(pattern, ast.MatchAs) and pattern.pattern:
            inner.append((pattern.pattern, value))
        elif isinstance(pattern, ast.MatchOr):
            inner += [(part, value) for part in pattern.patterns]
        elif isinstance(pattern, ast.MatchMapping):
            keys = self.many(pattern.keys)
            pairs = zip(keys, pattern.patterns, strict=True)
            inner += [(part, Index(*place, value, key)) for key, part in pairs]
            if pattern.rest:
                found.append(Assign(*place, Name(*place, pattern.rest), value))
        elif isinstance(pattern, ast.MatchSequence):
            for number, part in enumerate(pattern.patterns):
                inner.append((part, Index(*place, value, Const(*place, number))))
        elif isinstance(pattern, ast.MatchClass):
            for name, part in zip(pattern.kwd_attrs, pattern.kwd_patterns, strict=True):
                inner.append((part, Attr(*place, value, name)))
            inner += [(part, value) for part in pattern.patterns]
        for part, item in inner:
            found += self.bound(part, item, depth + 1)
        return found

    def _decorate(self, node, found):
        marks = self.many(node.decorator_list)
        if not marks:
            return found
        return Decorated(*self.at(node), marks, found)

    def _Yield(self, node):
        return Yield(*self.at(node), [self.read(node.value)] if node.value else [])

    _YieldFrom = _Yield

    def _FunctionDef(self, node):
        found = super()._FunctionDef(node).items[-1]
        if marks := self.annotated(node.args):
            self.marks[id(found)] = marks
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
        if isinstance(node.op, ast.USub) and isinstance(node.operand, ast.Constant):
            if type(node.operand.value) is int:
                return Const(*self.at(node), -node.operand.value)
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
            Pairs(*self.at(k.value), self.read(k.value))
            for k in node.keywords
            if not k.arg
        ]
        func = self.read(node.func)
        name = dotted(func) or getattr(func, "name", None) or ""
        first = RELAYS.get(name, RELAYS.get(name.rpartition(".")[2]))
        if first is not None and len(args) > first:
            func, args = args[first], args[first + 1 :]
        return crypto_python.Call(*self.at(node), func, args, named)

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


EQUAL = {
    **{"==": "==", "===": "==", "!=": "!=", "!==": "!=", "in": "in"},
    **{"<": "<", "<=": "<", ">": ">", ">=": ">", "instanceof": "instanceof"},
}
# A mark in front of a value that says something about it, as a call.
MARKS = {"typeof": "typeof", "+": "Number", "-": "Number", "~": "Number"}


class Markup(Tokens):
    """Tokens that also say which tags and attributes stand in JSX."""

    def jsx(self, position, depth, in_tag, angles, outer):
        text, size, last = self.text, len(self.text), ""
        while position < size:
            start = position
            if in_tag:
                match = IN_TAG.match(text, position)
                position = match.end()
                before, last = last, last if match[0].isspace() else match[0]
                if match["end"]:
                    self.add(SELF_END, start)
                    depth, in_tag = depth - 1, False
                elif match["mark"] == "<" and before == "=" and not angles:
                    outer, in_tag, depth = (*outer, depth), False, 0
                    position = start
                    continue
                elif match["mark"] == "<":
                    angles += 1
                elif match["mark"] == ">" and angles:
                    angles -= text[start - 1] != "="  # not for (a) => b
                elif match["mark"] == ">":
                    self.add(TAG_END, start)
                    in_tag = False
                elif angles:
                    continue
                elif match["mark"] == "{":
                    self.push("{", start, (depth, True, 0, outer))
                    self.value = False
                    return position
                elif text[start] in "\"'" and position > start + 1:
                    self.add(WORDS, start, text[start + 1 : position - 1])
                elif text[start].isalpha() or text[start] in "$_":
                    self.add(ATTRIBUTE, start, match[0])
            else:
                position = CONTENT.match(text, position).end()
                if position >= size:
                    break
                start = position
                if text[position] == "{":
                    self.push("{", position, (depth, False, 0, outer))
                    self.value = False
                    return position + 1
                closing = CLOSING_TAG.match(text, position)
                if closing:
                    self.add(CLOSE, start)
                    depth, position = depth - 1, closing.end()
                else:
                    match = IN_TAG.match(text, position + 1)
                    named = match and (match[0][0].isalpha() or match[0][0] in "$_")
                    self.add(TAG, start, match[0] if named else None)
                    position = match.end() if named else position + 1
                    depth, in_tag, angles = depth + 1, True, 0
            if depth <= 0 and not in_tag and outer:
                *rest, depth = outer
                outer, in_tag, last = tuple(rest), True, ""
            elif depth <= 0 and not in_tag:
                index, _, _ = self.pop()
                self.match[index] = len(self.what)
                self.match[len(self.what)] = index
                self.add("jsx>", position - 1)
                self.value = True
                return position
        return self.again(position)


@dataclass(slots=True, eq=False)
class Awaited(Call):
    """await f(x). What an unknown f gives then is an answer from somewhere else."""


class JavaScriptReader(crypto_javascript.Reader):
    def __init__(self, tokens):
        super().__init__(tokens)
        self.marks = {}

    def further(self, name):
        return Rest(name)

    @staticmethod
    def joined(items, used):
        place = items[0].line, items[0].column
        if used == {"&&"}:
            return Logic(*place, "and", items)
        if used <= {"||", "??"}:
            return Logic(*place, "or" if "||" in used else "??", items)
        if len(used) == 1 and len(items) == 2 and (mark := next(iter(used))) in EQUAL:
            return Compare(*place, [EQUAL[mark]], items)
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
        if self.what[start] == "await" and type(node) is Call:
            return Awaited(node.line, node.column, node.func, node.args, node.named)
        mark = MARKS.get(self.what[start])
        if mark and isinstance(node, Other) and len(node.items) == 1:
            place = self.at(start)
            return Call(*place, Name(*place, mark), node.items)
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

    def primary(self, end):
        i = self.i
        node = super().primary(end)
        if self.what[i] == REGULAR and self.i == i + 1:
            starts, text = self.tokens.starts, self.tokens.text
            stop = starts[i + 1] if i + 1 < self.size else len(text)
            stop = min(stop, starts[i] + MAX_PATTERN)
            return Pattern(*self.at(i), text[starts[i] : stop].strip())
        return node

    def annotation(self, end):
        """A number or boolean is kept as well: it holds no text."""
        start = self.i + 1
        found = super().annotation(end)
        if found is None and self.i == start + 1 and self.what[start] in NO_TEXT:
            return Name(*self.at(start), self.what[start])
        return found

    def tag(self, index):
        name, place = self.tokens.values[index], self.at(index)
        if name is None:
            return None
        first, *rest = name.split(".")
        if not rest and (first[0].islower() or "-" in first or ":" in first):
            return Const(*place, first)
        node = Name(*place, first)
        for part in rest:
            node = Attr(*place, node, part)
        return node

    def element(self):
        """The tag with everything in it. Elements inside each other stay so."""
        what, values, start = self.what, self.tokens.values, self.i
        close = self.match[start]
        self.i += 1
        root = Element(*self.at(start))
        stack, in_tag, height, levels = [root], False, 0, 0
        around = []  # how many tags are open around an element as a bare value
        while self.i < close:
            i, word = self.i, what[self.i]
            pairs = stack[-1].pairs
            self.i += 1
            if word == TAG:
                node = Element(*self.at(i), tag=self.tag(i))
                # Too many levels are put side by side.
                if in_tag and pairs and pairs[-1][0]:
                    pairs[-1] = pairs[-1][0], node  # a=<b />
                    around.append(len(stack))
                else:
                    pairs.append((None, node))
                stack.append(node if len(stack) < MAX_TAGS else stack[-1])
                levels, in_tag = max(levels, len(stack)), True
            elif word == ATTRIBUTE:
                pairs.append((values[i], Const(*self.at(i), True)))
            elif word == WORDS and pairs:
                pairs[-1] = pairs[-1][0], Const(*self.at(i), values[i])
            elif word == TAG_END:
                in_tag = False
            elif word in (SELF_END, CLOSE):
                in_tag = False
                if len(stack) > 1:
                    stack.pop()
                if around and around[-1] == len(stack):
                    around.pop()
                    in_tag = True
            elif word == "{":
                end = self.match[i]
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
                        pairs.append((None, Spread(item.line, item.column, item)))
                    elif in_tag and pairs and pairs[-1][0]:
                        pairs[-1] = pairs[-1][0], item
                    else:
                        pairs.append((None, item))
            else:
                self.i = self.skip(i)
        self.i = min(close + 1, self.size)
        node = root.pairs[0][1] if len(root.pairs) == 1 else root
        return self.low(node, height + levels + 1)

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
        if after == "as" or after == "type" and what[self.i + 2] in ("{", "*"):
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
        if what[self.i] == "from" and what[self.i + 1] == STRING:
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
# language: function that gets ({path: Code that MORE made}, the Project) once, when all
# files are read. It returns an object with names, {full name: Target}, and with trees(),
# which yields (path, Code) with Aimed calls. Such names need no weakness_names.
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
    if low.endswith(weakness_components.SUFFIXES):
        return TYPESCRIPT
    if low.endswith(crypto_javascript.SUFFIXES):
        return TYPESCRIPT if low.endswith(crypto_javascript.TYPED) else JAVASCRIPT
    return None


def read(file):
    """The Code of one file. Raises nothing for broken code: problem says so."""
    if file.language == PYTHON:
        content = crypto_python._repaired(file.content)
        tree, broken = crypto_python.parse(content)
        problem = crypto_python.BROKEN if broken or content != file.content else None
        reader = PythonReader(content)
        body = reader.many(tree.body)
        return Code(PYTHON, body, problem, reader.marks)
    if file.language is None:
        raise ValueError("Not code")
    path = file.path.lower()
    more = MORE.get(path[path.rfind(".") :])
    if more:
        return more[1](file)
    typed = path.endswith((*crypto_javascript.TYPED, *weakness_components.SUFFIXES))
    elements = not typed or path.endswith(".tsx")
    text, cut = crypto_javascript.decode(file.content), False
    if path.endswith(weakness_components.SUFFIXES):
        text, cut = weakness_components.script(path, text)
    reader = JavaScriptReader(Markup(text, typed=typed, elements=elements))
    body = reader.read()
    problem = reader.problem() or ("too-complex" if cut else None)
    return Code(file.language, body, problem, reader.marks)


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
    "Pattern",
    "Results",
    "Spread",
    "Tagged",
    "children",
    "dotted",
    "language",
    "names",
    "read",
    "walk",
]
