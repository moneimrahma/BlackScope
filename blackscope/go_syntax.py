"""Turn one Go file into a tree of declarations, statements and expressions.

The parser never fails. A declaration that it cannot read is left out and sets broken.
Nothing is run or evaluated, and every token is looked at a fixed number of times.
"""

import re
from dataclasses import dataclass, field

from .crypto_go_reader import (
    ENDS,
    KEYWORDS,
    MAX_TEXT,
    TOKEN,
    decode,
    number_of,
    text_of,
)

MAX_DEPTH = 150
MAX_TOKENS = 400_000
ASSIGNS = frozenset(
    (
        *("=", ":=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="),
        "&^=",
    )
)
RANKS = {
    **dict.fromkeys(("||",), 1),
    **dict.fromkeys(("&&",), 2),
    **dict.fromkeys(("==", "!=", "<", "<=", ">", ">="), 3),
    **dict.fromkeys(("+", "-", "|", "^"), 4),
    **dict.fromkeys(("*", "/", "%", "<<", ">>", "&", "&^"), 5),
}
SIGNS = frozenset(("+", "-", "!", "^", "*", "&", "<-", "~"))
OPENING = {"(": ")", "[": "]", "{": "}"}
CLOSING = frozenset(OPENING.values())


@dataclass(slots=True, eq=False)
class Node:
    """aim and type are empty until go_types fills them in."""

    line: int = 0
    aim: object = field(default=None, init=False, repr=False)
    type: object = field(default=None, init=False, repr=False)


# Expressions and types


@dataclass(slots=True, eq=False)
class Ident(Node):
    name: str = ""


@dataclass(slots=True, eq=False)
class Text(Node):
    """value is None if the text is too long to keep."""

    value: str | None = None


@dataclass(slots=True, eq=False)
class Number(Node):
    """rune: the sign, if it is written as one."""

    value: int | None = None
    rune: str | None = None


@dataclass(slots=True, eq=False)
class Select(Node):
    base: Node = None
    name: str = ""


@dataclass(slots=True, eq=False)
class Call(Node):
    func: Node = None
    args: list = field(default_factory=list)
    spread: bool = False


@dataclass(slots=True, eq=False)
class Index(Node):
    """base[key], or a generic name with its types."""

    base: Node = None
    keys: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Slice(Node):
    base: Node = None
    parts: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Assert(Node):
    """value.(type). shape is None in a type switch."""

    base: Node = None
    shape: Node = None


@dataclass(slots=True, eq=False)
class Unary(Node):
    """Also a pointer type, as *T."""

    operator: str = ""
    value: Node = None


@dataclass(slots=True, eq=False)
class Binary(Node):
    """Two or more items with the same operator between them, from left to right."""

    operator: str = ""
    items: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Composite(Node):
    shape: Node = None
    rows: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Closure(Node):
    shape: Node = None
    body: list = field(default_factory=list)
    end: int = 0


@dataclass(slots=True, eq=False)
class ListOf(Node):
    item: Node = None


@dataclass(slots=True, eq=False)
class MapOf(Node):
    key: Node = None
    item: Node = None


@dataclass(slots=True, eq=False)
class ChanOf(Node):
    item: Node = None


@dataclass(slots=True, eq=False)
class FuncOf(Node):
    """Pairs of a name, or None, and a type."""

    parameters: list = field(default_factory=list)
    results: list = field(default_factory=list)
    variadic: bool = False


@dataclass(slots=True, eq=False)
class StructOf(Node):
    """Triples of a name, a type and the tag. An embedded type has no name."""

    fields: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class InterfaceOf(Node):
    methods: dict = field(default_factory=dict)
    embedded: list = field(default_factory=list)


# Statements


@dataclass(slots=True, eq=False)
class Body(Node):
    body: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Assign(Node):
    operator: str = "="
    targets: list = field(default_factory=list)
    values: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Declare(Node):
    """var or const."""

    names: list = field(default_factory=list)
    shape: Node = None
    values: list = field(default_factory=list)
    constant: bool = False


@dataclass(slots=True, eq=False)
class Type(Node):
    name: str = ""
    shape: Node = None
    alias: bool = False
    generic: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class If(Node):
    first: list = field(default_factory=list)
    test: Node = None
    body: list = field(default_factory=list)
    orelse: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class For(Node):
    first: list = field(default_factory=list)
    test: Node = None
    last: list = field(default_factory=list)
    body: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Range(Node):
    targets: list = field(default_factory=list)
    declares: bool = False
    base: Node = None
    body: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Switch(Node):
    """cases: pairs of a list of values, None for default, and the statements."""

    first: list = field(default_factory=list)
    subject: Node = None
    cases: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class TypeSwitch(Node):
    first: list = field(default_factory=list)
    name: str | None = None
    subject: Node = None
    cases: list = field(default_factory=list)
    kinds: list = None  # the types of each case, from go_types


@dataclass(slots=True, eq=False)
class Choose(Node):
    """select. A case has one statement, or None for default."""

    cases: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Return(Node):
    values: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Later(Node):
    """go or defer"""

    kind: str = ""
    call: Node = None


@dataclass(slots=True, eq=False)
class Jump(Node):
    """break, continue, goto or fallthrough"""

    kind: str = ""
    label: str | None = None


@dataclass(slots=True, eq=False)
class Send(Node):
    channel: Node = None
    value: Node = None


@dataclass(slots=True, eq=False)
class Function(Node):
    name: str = ""
    receiver: tuple | None = None
    shape: FuncOf = None
    body: list | None = None
    generic: list = field(default_factory=list)
    end: int = 0


@dataclass(slots=True, eq=False)
class File:
    package: str = ""
    # Pairs of the name written before the path, or None, and the path.
    imports: list = field(default_factory=list)
    functions: list = field(default_factory=list)
    types: list = field(default_factory=list)
    values: list = field(default_factory=list)
    broken: bool = False
    aside: bool = False  # it is run by hand and not part of the program
    lines: int = 0


class Unreadable(Exception):
    pass


def tokens(text):
    """Kinds, values and lines, with the semicolons that Go adds itself."""
    kinds, values, lines = [], [], []
    line, broken = 1, False
    for match in TOKEN.finditer(text):
        kind = match.lastgroup
        if kind == "space":
            continue
        value = match[0]
        if kind in ("line", "comment"):
            count = value.count("\n")
            if count:
                if kinds and kinds[-1] in ENDS:
                    kinds.append(";")
                    values.append("\n")
                    lines.append(line)
                line += count
            continue
        if kind == "bad":
            broken = True
            continue
        here = line
        if kind == "name":
            if value in KEYWORDS:
                kind = value
        elif kind == "mark":
            kind = value
        elif kind == "number":
            value = number_of(value)
        elif kind == "raw":
            line += value.count("\n")
            kind, value = "text", raw(value)
        elif kind == "text":
            value = text_of(value)
        kinds.append(kind)
        values.append(value)
        lines.append(here)
        if len(kinds) > MAX_TOKENS:
            broken = True
            break
    if kinds and kinds[-1] in ENDS:
        kinds.append(";")
        values.append("\n")
        lines.append(line)
    kinds += ["", "", ""]
    values += ["", "", ""]
    lines += [line] * 3
    return kinds, values, lines, broken


def raw(token):
    text = token[1:-1]
    return text.replace("\r", "") if len(text) <= 8 * MAX_TEXT else None


class Parser:
    def __init__(self, content):
        text, valid = decode(content)
        self.kinds, self.values, self.lines, broken = tokens(text)
        self.broken = broken or not valid
        self.i, self.depth, self.header = 0, 0, False

    # Tokens

    @property
    def kind(self):
        return self.kinds[self.i]

    def take(self, kind):
        if self.kinds[self.i] != kind:
            raise Unreadable
        self.i += 1
        return self.values[self.i - 1]

    def accept(self, kind):
        if self.kinds[self.i] == kind:
            self.i += 1
            return True
        return False

    def deeper(self):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise Unreadable

    # The file

    def file(self):
        found = File(lines=self.lines[-1])
        while self.accept(";"):
            pass
        try:
            self.take("package")
            found.package = self.take("name")
        except Unreadable:
            self.broken = True
        while self.kind:
            if self.accept(";"):
                continue
            start, kind = self.i, self.kind
            self.depth, self.header = 0, False
            try:
                if kind == "import":
                    self.i += 1
                    found.imports += self.several(self.imported)
                elif kind == "func":
                    function = self.function()
                    found.functions.append(function)
                elif kind == "type":
                    self.i += 1
                    found.types += self.several(self.type_name)
                elif kind in ("var", "const"):
                    found.values += self.declaration()
                else:
                    raise Unreadable
                if self.kind:
                    self.take(";")
            except (Unreadable, RecursionError):
                self.broken = True
                self.recover(start)
        found.broken = self.broken
        return found

    def recover(self, start):
        """Go on at the next declaration that begins a line outside of brackets."""
        kinds, i, level = self.kinds, start + 1, 0
        while kinds[i]:
            kind = kinds[i]
            if kind in OPENING:
                level += 1
            elif kind in CLOSING:
                level = max(level - 1, 0)
            elif (
                kind in ("func", "type", "var", "const")
                and level == 0
                and kinds[i - 1] == ";"
            ):
                break
            i += 1
        self.i = i

    def several(self, read):
        if not self.accept("("):
            return [read(0)]
        found = []
        while not self.accept(")"):
            if self.accept(";"):
                continue
            found.append(read(len(found)))
            if self.kind != ")":
                self.take(";")
        return found

    def imported(self, _):
        name = None
        if self.kind in ("name", "."):
            name = self.values[self.i]
            self.i += 1
        return name, self.take("text") or ""

    def type_name(self, _):
        node = Type(self.lines[self.i], self.take("name"))
        if self.kind == "[" and self.generic():
            node.generic = self.type_parameters()
        node.alias = self.accept("=")
        node.shape = self.type()
        return node

    def generic(self):
        """Whether type T[...] names type parameters and not the length of a list."""
        following = self.kinds[self.i + 1 : self.i + 3]
        return following[0] == "name" and following[1] not in ("]", "+", "-", "/", ".")

    def type_parameters(self):
        names, i, level = [], self.i, 0
        while True:
            kind = self.kinds[i]
            if kind in OPENING:
                level += 1
            elif kind in CLOSING:
                level -= 1
            elif not kind:
                raise Unreadable
            if kind == "name" and level == 1 and self.kinds[i - 1] in ("[", ","):
                names.append(self.values[i])
            i += 1
            if not level:
                break
        self.i = i
        return names

    def declaration(self):
        constant = self.kind == "const"
        self.i += 1
        before = [None]

        def read(_):
            node = Declare(self.lines[self.i], [self.take("name")], constant=constant)
            while self.accept(","):
                node.names.append(self.take("name"))
            if self.kind not in ("=", ";", ")", ""):
                node.shape = self.type()
            if self.accept("="):
                node.values = self.expressions()
                before[0] = node
            elif constant and before[0]:
                # A list of constants repeats the value from above.
                node.shape = before[0].shape
            return node

        return self.several(read)

    def function(self):
        node = Function(self.lines[self.i])
        self.i += 1
        if self.kind == "(":
            given, _ = self.parameters()
            node.receiver = given[0] if given else None
        node.name = self.take("name")
        if self.kind == "[":
            node.generic = self.type_parameters()
        node.shape = self.signature()
        if self.kind == "{":
            node.body, node.end = self.braces()
        return node

    def signature(self):
        node = FuncOf(self.lines[self.i])
        node.parameters, node.variadic = self.parameters()
        if self.kind == "(":
            node.results, _ = self.parameters()
        elif self.typed():
            node.results = [(None, self.type())]
        return node

    def typed(self):
        """Whether a type starts here."""
        return self.kind in (
            *("name", "*", "[", "(", "map", "chan", "func", "struct", "interface"),
            "<-",
        )

    def parameters(self):
        self.take("(")
        entries, named, variadic = [], False, False
        while not self.accept(")"):
            name = None
            following = self.kinds[self.i + 1]
            if self.kind == "name" and following not in (",", ")", ".", "["):
                name = self.values[self.i]
                self.i += 1
            elif self.kind == "name" and following == "[":
                name = self.list_name()
            if self.accept("..."):
                variadic = True
                shape = ListOf(self.lines[self.i], self.type())
            else:
                shape = self.type()
            named = named or name is not None
            entries.append((name, shape))
            if self.kind != ")":
                self.take(",")
        if not named:
            return entries, variadic
        # In a, b int the names without a type of their own get the next one.
        found, shape = [], None
        for name, kind in reversed(entries):
            if name is None and isinstance(kind, Ident):
                name = kind.name
            else:
                shape = kind
            found.append((name, shape))
        return found[::-1], variadic

    def list_name(self):
        """The name in "name []T". In "Name[T]" there is only a type."""
        i, level = self.i + 1, 0
        while self.kinds[i]:
            level += (self.kinds[i] in OPENING) - (self.kinds[i] in CLOSING)
            i += 1
            if not level:
                break
        if self.kinds[i] in (",", ")"):
            return None
        self.i += 1
        return self.values[self.i - 1]

    # Types

    def type(self):
        self.deeper()
        kind, line = self.kind, self.lines[self.i]
        self.i += 1
        if kind == "name":
            node = Ident(line, self.values[self.i - 1])
            if self.kind == ".":
                self.i += 1
                node = Select(line, node, self.take("name"))
            if self.kind == "[" and self.kinds[self.i + 1] != "]":
                self.i += 1
                node = Index(line, node, [self.type()])
                while self.accept(","):
                    if self.kind != "]":
                        node.keys.append(self.type())
                self.take("]")
        elif kind == "*":
            node = Unary(line, "*", self.type())
        elif kind == "(":
            node = self.type()
            self.take(")")
        elif kind == "[":
            if self.kind != "]" and not self.accept("..."):
                header, self.header = self.header, False
                self.expression()
                self.header = header
            self.take("]")
            node = ListOf(line, self.type())
        elif kind == "map":
            self.take("[")
            key = self.type()
            self.take("]")
            node = MapOf(line, key, self.type())
        elif kind == "chan":
            self.accept("<-")
            node = ChanOf(line, self.type())
        elif kind == "<-":
            self.take("chan")
            node = ChanOf(line, self.type())
        elif kind == "func":
            node = self.signature()
        elif kind == "struct":
            node = self.struct(line)
        elif kind == "interface":
            node = self.interface(line)
        else:
            self.i -= 1
            raise Unreadable
        self.depth -= 1
        return node

    def struct(self, line):
        node = StructOf(line)
        self.take("{")
        while not self.accept("}"):
            if self.accept(";"):
                continue
            names, following = [None], self.kinds[self.i + 1]
            embedded = self.kind != "name" or following in (".", ";", "}", "text")
            if not embedded and following == "[":
                name = self.list_name_in_struct()
                if name:
                    names = [name]
            elif not embedded:
                names = [self.take("name")]
                while self.accept(","):
                    names.append(self.take("name"))
            shape, tag = self.type(), None
            if self.kind == "text":
                tag = self.take("text")
            node.fields += [(name, shape, tag) for name in names]
            if self.kind != "}":
                self.take(";")
        return node

    def list_name_in_struct(self):
        i, level = self.i + 1, 0
        while self.kinds[i]:
            level += (self.kinds[i] in OPENING) - (self.kinds[i] in CLOSING)
            i += 1
            if not level:
                break
        if self.kinds[i] in (";", "}", "text"):
            return None
        self.i += 1
        return self.values[self.i - 1]

    def interface(self, line):
        node = InterfaceOf(line)
        self.take("{")
        while not self.accept("}"):
            if self.accept(";"):
                continue
            if self.kind == "name" and self.kinds[self.i + 1] == "(":
                name = self.take("name")
                node.methods[name] = self.signature()
            else:
                while True:
                    self.accept("~")
                    node.embedded.append(self.type())
                    if not self.accept("|"):
                        break
            if self.kind != "}":
                self.take(";")
        return node

    # Statements

    def braces(self):
        """The statements between two braces, and the line of the last one."""
        self.take("{")
        header, self.header = self.header, False
        body = self.statements()
        self.header = header
        self.take("}")
        return body, self.lines[self.i - 1]

    def statements(self):
        found = []
        self.deeper()
        while self.kind not in ("}", "case", "default", ""):
            if self.accept(";"):
                continue
            node = self.statement()
            if node is not None:
                found += node if isinstance(node, list) else [node]
            if self.kind not in ("}", "case", "default"):
                self.take(";")
        self.depth -= 1
        return found

    def statement(self):
        kind, line = self.kind, self.lines[self.i]
        read = getattr(self, f"{kind}_statement", None) if kind.isalpha() else None
        if read and kind != "name":
            return read(line)
        if kind == "{":
            return Body(line, self.braces()[0])
        if kind == "name" and self.kinds[self.i + 1] == ":":
            self.i += 2
            return None if self.kind in ("}", ";") else self.statement()
        return self.simple()

    def var_statement(self, _):
        return self.declaration()

    const_statement = var_statement

    def type_statement(self, _):
        self.i += 1
        return self.several(self.type_name)

    def return_statement(self, line):
        self.i += 1
        return Return(line, [] if self.kind in (";", "}") else self.expressions())

    def go_statement(self, line):
        kind = self.kind
        self.i += 1
        return Later(line, kind, self.expression())

    defer_statement = go_statement

    def break_statement(self, line):
        kind = self.kind
        self.i += 1
        label = self.take("name") if self.kind == "name" else None
        return Jump(line, kind, label)

    continue_statement = goto_statement = fallthrough_statement = break_statement

    def simple(self):
        line = self.lines[self.i]
        items = self.expressions()
        kind = self.kind
        if kind in ASSIGNS:
            self.i += 1
            if self.kind == "range":
                self.i += 1
                return Range(line, items, kind == ":=", self.expression())
            return Assign(line, kind, items, self.expressions())
        if kind in ("++", "--"):
            self.i += 1
            return Assign(line, kind, items, [])
        if kind == "<-":
            self.i += 1
            return Send(line, items[0], self.expression())
        if len(items) > 1:
            raise Unreadable
        return items[0]

    def heading(self):
        """The statements between if, for or switch and the brace. None if empty."""
        header, self.header = self.header, True
        parts = [None]
        while self.kind != "{":
            if self.accept(";"):
                parts.append(None)
            elif self.kind == "range":
                line = self.lines[self.i]
                self.i += 1
                parts[-1] = Range(line, [], False, self.expression())
            elif parts[-1] is None:
                parts[-1] = self.simple()
            else:
                raise Unreadable
        self.header = header
        return parts

    def if_statement(self, line):
        self.i += 1
        *first, test = self.heading()
        node = If(line, [n for n in first if n], test, self.braces()[0])
        if self.accept("else"):
            if self.kind == "if":
                self.deeper()
                node.orelse = [self.if_statement(self.lines[self.i])]
                self.depth -= 1
            else:
                node.orelse = [Body(self.lines[self.i], self.braces()[0])]
        return node

    def for_statement(self, line):
        self.i += 1
        parts = self.heading()
        body = self.braces()[0]
        if isinstance(parts[0], Range):
            parts[0].body = body
            return parts[0]
        if len(parts) == 1:
            return For(line, [], parts[0], [], body)
        first, test, last = (*parts, None)[:3]
        return For(line, [first] if first else [], test, [last] if last else [], body)

    def switch_statement(self, line):
        self.i += 1
        *first, subject = self.heading()
        first = [node for node in first if node]
        name, asserted = None, subject
        if isinstance(subject, Assign) and len(subject.values) == 1:
            name, asserted = subject.targets[0], subject.values[0]
        if isinstance(asserted, Assert) and asserted.shape is None:
            name = name.name if isinstance(name, Ident) else None
            cases = self.clauses(self.types)
            return TypeSwitch(line, first, name, asserted.base, cases)
        return Switch(line, first, subject, self.clauses(self.expressions))

    def types(self):
        found = [self.type()]
        while self.accept(","):
            found.append(self.type())
        return found

    def select_statement(self, line):
        self.i += 1
        return Choose(line, self.clauses(self.simple))

    def clauses(self, read):
        self.take("{")
        header, self.header = self.header, False
        cases = []
        while not self.accept("}"):
            if self.accept(";"):
                continue
            if self.accept("default"):
                values = None
            else:
                self.take("case")
                values = read()
            self.take(":")
            cases.append((values, self.statements()))
        self.header = header
        return cases

    # Expressions

    def expressions(self):
        found = [self.expression()]
        while self.accept(","):
            found.append(self.expression())
        return found

    def expression(self, least=1):
        self.deeper()
        node = self.operand()
        while (rank := RANKS.get(self.kinds[self.i], 0)) >= least:
            operator, line = self.kinds[self.i], self.lines[self.i]
            self.i += 1
            right = self.expression(rank + 1)
            if isinstance(node, Binary) and node.operator == operator and rank != 3:
                node.items.append(right)
            else:
                node = Binary(line, operator, [node, right])
        self.depth -= 1
        return node

    def operand(self):
        kind = self.kinds[self.i]
        if kind in SIGNS:
            line = self.lines[self.i]
            self.i += 1
            self.deeper()
            node = Unary(line, kind, self.operand())
            self.depth -= 1
            return node
        return self.primary()

    def primary(self):
        kind, line, value = self.kind, self.lines[self.i], self.values[self.i]
        self.i += 1
        if kind == "name":
            node = Ident(line, value)
        elif kind == "text":
            node = Text(line, value)
        elif kind == "number":
            node = Number(line, value)
        elif kind == "rune":
            node = Number(line, None, text_of(value))
        elif kind == "(":
            header, self.header = self.header, False
            node = self.expression()
            self.header = header
            self.take(")")
        elif kind == "func":
            node = self.signature()
            if self.kind == "{":
                body, end = self.braces()
                node = Closure(line, node, body, end)
        elif kind in ("[", "map", "struct", "chan", "interface"):
            self.i -= 1
            node = self.type()
        else:
            self.i -= 1
            raise Unreadable
        return self.suffixes(node)

    def suffixes(self, node):
        while True:
            kind, line = self.kinds[self.i], self.lines[self.i]
            if kind == ".":
                self.i += 1
                if self.accept("("):
                    shape = None if self.accept("type") else self.type()
                    self.take(")")
                    node = Assert(line, node, shape)
                else:
                    node = Select(self.lines[self.i], node, self.take("name"))
            elif kind == "(":
                node = self.called(node)
            elif kind == "[":
                node = self.indexed(node, line)
            elif kind == "{" and self.literal(node):
                node = Composite(node.line, node, self.rows())
            else:
                return node

    def literal(self, node):
        if isinstance(node, (ListOf, MapOf, StructOf)):
            return True
        if self.header:
            return False
        if isinstance(node, Index):
            node = node.base
        if isinstance(node, Select):
            node = node.base
        return isinstance(node, Ident)

    def called(self, node):
        line = getattr(node, "line", 0) or self.lines[self.i]
        self.i += 1
        header, self.header = self.header, False
        args, spread = [], False
        while not self.accept(")"):
            args.append(self.expression())
            spread = self.accept("...") or spread
            if self.kind != ")":
                self.take(",")
        self.header = header
        return Call(line, node, args, spread)

    def indexed(self, node, line):
        self.i += 1
        header, self.header = self.header, False
        parts, sliced = [], False
        while not self.accept("]"):
            if self.accept(":"):
                sliced = True
            elif not self.accept(","):
                parts.append(self.expression())
        self.header = header
        if sliced:
            return Slice(line, node, parts)
        if not parts:
            raise Unreadable
        return Index(line, node, parts)

    def rows(self):
        self.take("{")
        header, self.header = self.header, False
        found = []
        while not self.accept("}"):
            key, value = None, self.element()
            if self.accept(":"):
                key, value = value, self.element()
            found.append((key, value))
            if self.kind != "}":
                self.take(",")
        self.header = header
        return found

    def element(self):
        """A value, or the content of an item whose type is not repeated."""
        if self.kind == "{":
            self.deeper()
            node = Composite(self.lines[self.i], None, self.rows())
            self.depth -= 1
            return node
        return self.expression()


def parse(content):
    found = Parser(content).file()
    found.aside = bool(ASIDE.search(content[:4000]))
    return found


ASIDE = re.compile(rb"(?m)^//go:build ignore[ \t]*\r?$")
