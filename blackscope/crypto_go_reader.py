"""Turn Go source text into the nodes that crypto_flow follows.

The reader never fails. What it cannot place sets broken, and what is nested deeper
than MAX_DEPTH sets nested; both mean that only a part of the file was read. Every
token is looked at a fixed number of times, so time grows with the size of the file.
"""

import re
from dataclasses import dataclass, field

from .crypto_flow import (
    ELSE,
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
    Node,
    Other,
    Return,
    Table,
    Tests,
)

MAX_DEPTH = 60
MAX_CHAIN = 25
MAX_TEXT = 4096
# So many "else if" see the variables of the ones before them, and so many cases that
# end in fallthrough are followed. This keeps the work in proportion to the file.
MAX_ELSE = 20
MAX_FALLS = 10
MAX_DEFERS = 5
MAX_REPEATED = 40
# Names that no Go program can use, for what the rules need to know about.
TYPED = ":typed"
ZERO = ":zero"
EACH = ":each"
ASSERTED = ":asserted"
COMPARED = ":compared"
BYTES = ":bytes"

TOKEN = re.compile(
    r"""(?P<space>[ \t\r]++|//[^\n]*+)
    |(?P<line>\n)
    |(?P<comment>/\*(?s:.*?)\*/)
    |(?P<name>[^\W\d]\w*+)
    |(?P<number>0[xX][0-9a-fA-F_.]*+(?:[pP][+-]?[0-9_]+)?i?
        |0[bBoO][0-9_]++i?
        |(?:[0-9][0-9_]*+(?:\.[0-9_]*+)?|\.[0-9][0-9_]*+)(?:[eE][+-]?[0-9_]+)?i?)
    |(?P<raw>`[^`]*+`)
    |(?P<text>"(?:[^"\\\n]|\\[^\n])*+")
    |(?P<rune>'(?:[^'\\\n]|\\[^\n][^'\n]{0,9})')
    |(?P<mark><<=|>>=|&\^=|\.\.\.|&&|\|\||<-|\+\+|--|[=!<>+\-*/%&|^:]=|<<|>>|&\^
        |[-+*/%&|^<>=!()\[\]{},;.:~])
    |(?P<bad>.)""",
    re.X,
)
KEYWORDS = frozenset(
    (
        *("break", "case", "chan", "const", "continue", "default", "defer", "else"),
        *("fallthrough", "for", "func", "go", "goto", "if", "import", "interface"),
        *("map", "package", "range", "return", "select", "struct", "switch", "type"),
        "var",
    )
)
# A line that ends in one of these ends the statement.
ENDS = frozenset(
    (
        *("name", "number", "text", "rune", "break", "continue", "fallthrough"),
        *("return", "++", "--", ")", "]", "}"),
    )
)
PARTNER = {")": "(", "]": "[", "}": "{"}
COMPARISONS = frozenset(("==", "!=", "<", "<=", ">", ">=", "&&", "||"))
SUMS = frozenset(("+", "-", "*", "<<"))
BINARY = COMPARISONS | SUMS | frozenset(("|", "^", "/", "%", ">>", "&", "&^"))
SIGNS = frozenset(("+", "-", "!", "^", "*", "&", "<-", "~"))
CHANGES = frozenset(
    ("+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=", "&^=")
)
TYPE_STARTS = frozenset(
    ("name", "*", "[", "(", "map", "chan", "func", "struct", "interface", "<-")
)
PLAIN_TYPES = frozenset(
    (
        *("any", "bool", "byte", "comparable", "complex64", "complex128", "error"),
        *("float32", "float64", "int", "int8", "int16", "int32", "int64", "rune"),
        *("string", "uint", "uint8", "uint16", "uint32", "uint64", "uintptr"),
    )
)
# Calls that do not come back
ENDINGS = frozenset(
    (("os", "Exit"), ("runtime", "Goexit"))
    + tuple(
        ("log", f"{kind}{form}")
        for kind in ("Fatal", "Panic")
        for form in ("", "f", "ln")
    )
)
# These run the deferred code first.
UNWINDING = ("panic", "Goexit", "Panic", "Panicf", "Panicln")
CONSTANTS = {"nil": None, "true": True, "false": False}
ESCAPE = re.compile(
    r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|([0-7]{3})|(.))"
)
LETTERS = {"a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}


def unescaped(match):
    *codes, octal, letter = match.groups()
    if letter is not None:
        return LETTERS.get(letter, letter)
    code = int(octal, 8) if octal else int(next(filter(None, codes)), 16)
    return chr(code) if code < 0x110000 else "\ufffd"


def text_of(token):
    text = token[1:-1]
    if len(text) > MAX_TEXT:
        return None
    if token[0] == "`":
        return text.replace("\r", "")
    return ESCAPE.sub(unescaped, text) if "\\" in text else text


def number_of(token):
    digits = token.replace("_", "")
    if len(digits) > 24:
        return None
    try:
        return int(digits, 0)
    except ValueError:
        pass
    old_octal = digits.isdigit() and digits[0] == "0"
    return int(digits, 8) if old_octal and not set(digits) & {"8", "9"} else None


def decode(content):
    """Return the text and whether it is valid. Go source is always UTF-8."""
    try:
        return content.decode("utf-8-sig"), True
    except UnicodeDecodeError:
        return content.decode("utf-8-sig", "replace"), False


VERSION = re.compile(r"v[0-9]{1,4}")


def module(path):
    """The import path without its major version, so that one rule covers them all."""
    if path.startswith("gopkg.in/"):
        path = re.sub(r"\.v[0-9]{1,4}(?=/|\Z)", "", path)
    return re.sub(r"/v[0-9]{1,4}(?=/|\Z)", "", path)


@dataclass(slots=True, eq=False)
class Address(Node):
    """&value"""

    value: Node = None


@dataclass(slots=True, eq=False)
class Followed(Node):
    """*value"""

    value: Node = None


@dataclass(slots=True, eq=False)
class Method(Function):
    """A function or a method of a type.

    forms: how it gets each parameter, "*" for a pointer, "struct" for a struct of this
    package, or "" for anything else. called: its name, if it is a method.
    """

    forms: dict = field(default_factory=dict)
    called: str | None = None


@dataclass(slots=True)
class Given:
    """What the files of a package need to know of each other: the names of its types,
    and the fields of its structs."""

    types: set = field(default_factory=set)
    layouts: dict = field(default_factory=dict)

    def add(self, other):
        self.types |= other.types
        self.layouts = {**other.layouts, **self.layouts}


def bare(node):
    return node.value if isinstance(node, (Address, Followed)) else node


class Reader:
    """names maps an import path to the package name, if they differ.

    library says whether an import path is one that the rules know. outside is what the
    other files of the package say, a Given. start is added to the number of each line.
    """

    def __init__(self, content, names, library=None, outside=None, start=0):
        self.packages, self.library = names, library or (lambda path: True)
        self.outside, self.start = outside or Given(), start
        self.package, self.functions = None, []
        self.kinds, self.values, self.lines, self.columns = [], [], [], []
        self.partners, self.directives = {}, []
        text, valid = decode(content)
        self.broken, self.nested = not valid, False
        self.tokens(text)
        self.i, self.end, self.depth = 0, len(self.kinds), 0
        self.header = self.switched = False
        self.pending, self.results = [], [[]]
        self.imports, self.dotted, self.count = {}, False, 0
        self.given, self.wanted, self.unnamed = Given(), {}, []
        self.label, self.around, self.leaving = None, [], [(0, [])]
        self.words = None  # every name in the file, once it is needed
        self.tests = Tests()
        # In const ( ... ): the number of the line, and where the last values begin.
        self.number, self.repeats = None, None
        self.pointed = False  # whether the type that was just read is a pointer

    # Tokens

    def tokens(self, text):
        kinds, values = self.kinds, self.values
        lines, columns = self.lines, self.columns
        line, start, position, opened = 1 + self.start, 0, 0, []
        waiting = {"(": 0, "[": 0, "{": 0}
        while position < len(text):
            again = position
            for match in TOKEN.finditer(text, position):
                kind, position = match.lastgroup, match.end()
                first = match.start()
                if kind == "space":
                    if not kinds and first == start and match[0][0] == "/":
                        self.directives.append((line, match[0][:200]))
                    continue
                if kind in ("line", "comment"):
                    ends = kind == "line" or "\n" in match[0]
                    if ends and kinds and kinds[-1] in ENDS:
                        kinds.append(";")
                        values.append("\n")
                        lines.append(line)
                        columns.append(first - start + 1)
                    if ends:
                        line += match[0].count("\n")
                        start = first + match[0].rfind("\n") + 1
                    continue
                if kind == "bad":
                    self.broken = True
                    position = self.recover(text, first)
                    break
                value = match[0]
                if kind == "name":
                    if value in KEYWORDS:
                        kind = value
                elif kind == "mark":
                    kind = value
                    if value in waiting:
                        opened.append(len(kinds))
                        waiting[value] += 1
                    elif value in PARTNER:
                        if not waiting[PARTNER[value]]:
                            self.broken = True
                            continue
                        while True:
                            index = opened.pop()
                            waiting[kinds[index]] -= 1
                            self.partners[index] = len(kinds)
                            if kinds[index] == PARTNER[value]:
                                break
                            self.broken = True
                elif kind == "number":
                    value = number_of(value)
                elif kind == "raw":
                    kind, value = "text", text_of(value)
                elif kind == "text":
                    value = text_of(value)
                kinds.append(kind)
                values.append(value)
                lines.append(line)
                columns.append(first - start + 1)
                if match[0][0] == "`" and "\n" in match[0]:
                    line += match[0].count("\n")
                    start = first + match[0].rfind("\n") + 1
            if position == again:
                break
        self.broken = self.broken or bool(opened)
        for index in opened:
            self.partners[index] = len(kinds)
        if kinds and kinds[-1] in ENDS:
            kinds.append(";")
            values.append("\n")
            lines.append(line)
            columns.append(1)

    @staticmethod
    def recover(text, first):
        """Where to go on after a character that starts no token."""
        if text[first] == "`" or text.startswith("/*", first):
            return len(text)
        if text[first] in "\"'":
            end = text.find("\n", first)
            return len(text) if end < 0 else end
        return first + 1

    @property
    def kind(self):
        return self.kinds[self.i] if self.i < self.end else ""

    def after(self, index):
        return self.kinds[index] if index < self.end else ""

    def here(self):
        index = min(self.i, len(self.lines) - 1)
        return (self.lines[index], self.columns[index]) if index >= 0 else (1, 1)

    def take(self, kind):
        if self.kind == kind:
            self.i += 1
            return True
        self.broken = True
        return False

    def within(self, read, *args):
        """Read what stands between the bracket here and its partner."""
        opening, end, header = self.i, self.end, self.header
        close = min(self.partners.get(opening, end), end)
        self.i, self.end, self.header = opening + 1, close, False
        self.depth += 1
        found = None
        if self.depth > MAX_DEPTH:
            self.nested = True
        else:
            found = read(*args)
            while self.i < self.end:
                self.broken = True
                self.pending += self.statements()
                self.i += self.kind in ("case", "default")
        self.depth -= 1
        self.end, self.header = end, header
        proper = (
            self.after(close) == {"(": ")", "[": "]", "{": "}"}[self.kinds[opening]]
        )
        self.i = close + proper
        return found

    def deeper(self, read, *args):
        """Read something nested without a bracket of its own."""
        self.depth += 1
        if self.depth > MAX_DEPTH:
            self.nested, self.i = True, self.end
            found = None
        else:
            found = read(*args)
        self.depth -= 1
        return found

    # The file

    def file(self):
        """All statements. Go reads types in any order, so they come first here."""
        imports, types, nodes = [], [], []
        while self.kind == ";":
            self.i += 1
        if self.take("package"):
            self.package = self.values[self.i] if self.kind == "name" else None
            self.take("name")
            self.stop()
        while self.i < self.end:
            if self.kind == ";":
                self.i += 1
            elif self.kind == "import":
                self.i += 1
                imports += self.each(self.imported)
                self.stop()
            elif self.kind == "type":
                types += self.statements(once=True)
            elif self.kind in ("const", "var", "func"):
                nodes += self.statements(once=True)
            else:
                self.broken = True
                nodes += self.statements(once=True)
                self.i += self.kind in ("case", "default")
        layouts = {**self.outside.layouts, **self.given.layouts}
        for function in self.functions:
            function.forms = {
                name: form if form in ("", "*") else "struct" if form in layouts else ""
                for name, form in function.forms.items()
            }
        for shape, place, values, node in self.unnamed:
            names = layouts.get(shape.name, ())
            if len(names) == len(values):
                named = dict(zip(names, values, strict=True))
                node.items = [Call(*place, shape, [], named)]
        # The place of a type of another file stays, so that the others keep theirs.
        self.missing = range(len(imports), len(imports) + len(self.wanted))
        known = [
            Other()
            if self.dotted or name in self.given.types or name in self.outside.types
            else Class(*place, name)
            for name, place in self.wanted.items()
        ]
        return imports + known + types + nodes

    def stop(self):
        if self.i < self.end:
            self.take(";")

    def each(self, read):
        """One declaration, or several in round brackets."""
        if self.kind != "(":
            return read()

        def several():
            found = []
            while self.i < self.end:
                if self.kind == ";":
                    self.i += 1
                    continue
                before = self.i
                found.extend(read())
                if self.i == before:
                    self.i += 1
                    self.broken = True
                elif self.i < self.end:
                    self.stop()
            return found

        return self.within(several) or []

    def imported(self):
        place, name = self.here(), None
        if self.kind in ("name", "."):
            name = self.values[self.i]
            self.i += 1
        path = self.values[self.i] if self.kind == "text" else None
        if not self.take("text") or not path:
            return []
        target, last = module(path), path.rpartition("/")[2]
        usual = self.packages.get(target, target.rpartition("/")[2])
        if last != usual and VERSION.fullmatch(last):
            self.words = self.words or set(self.values)
            usual = last if last in self.words else usual  # package v1
        if not self.library(target):
            target = path
        usual = self.packages.get(path, usual)
        if name == ".":
            self.dotted = True
            return [Import(*place, None, target, target)]
        if name is None:
            name = usual
        self.imports[name] = target
        return [Import(*place, name, target, target)]

    # Declarations

    def declaration(self):
        kind, outer = self.kind, (self.number, self.repeats)
        self.i += 1
        if kind == "const":
            self.number, self.repeats = 0, None
        found = self.each({"type": self.type_name}.get(kind, self.constants))
        self.number, self.repeats = outer
        return found

    def constants(self):
        """Names of var, or of const, where a line without values repeats the last ones
        and iota counts the lines."""
        found = self.variables()
        if self.number is not None:
            self.number += 1
        return found

    def variables(self):
        names = []
        while self.kind == "name":
            names.append(Name(*self.here(), self.values[self.i]))
            self.i += 1
            if self.kind != ",":
                break
            self.i += 1
        if not names:
            self.broken = True
            return []
        zero = self.typed if self.kind == "*" else self.zero
        shape = self.type() if self.kind not in ("=", ";", "") else None
        if self.kind == "=":
            self.i += 1
            start = self.i
            values = self.expressions()
            self.repeats = start if self.i - start <= MAX_REPEATED else None
            return self.assigned(names, values, True)
        if self.number and self.repeats is not None and shape is None:
            end, self.i = self.i, self.repeats
            values, self.i = self.expressions(), end
            return self.assigned(names, values, True)
        return [
            Assign(target=name, value=zero(shape) or Other(), declares=True)
            for name in names
        ]

    def type_name(self):
        place = self.here()
        name = self.values[self.i] if self.kind == "name" else None
        if not self.take("name"):
            return []
        if self.kind == "[" and self.after(self.i + 1) == "name":
            closed = min(self.partners[self.i], self.end)
            inside = self.kinds[self.i + 2 : min(closed, self.i + 40)]
            sized = inside[:1] in ([], ["+"], ["-"], ["*"], ["/"], ["."], ["<<"])
            if not sized or "," in inside or "|" in inside:
                self.i = min(closed + 1, self.end)
        if self.kind == "=":
            self.i += 1
        self.given.types.add(name)
        if self.kind == "struct" and self.after(self.i + 1) == "{":
            self.i += 1
            known = self.within(self.fields) or []
            self.given.layouts[name] = [field for field, _ in known]
            fields = [
                Assign(target=Name(name=field), value=value, declares=True)
                for field, shape in known
                if (value := self.typed(shape))
            ]
            return [Class(*place, name, [Block(body=fields)])]
        shape = self.type()
        value = shape if isinstance(shape, (Name, Attr)) else Other()
        if isinstance(value, Name) and value.name in PLAIN_TYPES:
            value = Name(name=":same")
        return [Assign(target=Name(*place, name), value=value, declares=True)]

    def fields(self):
        """Names and types of a struct. An embedded type has its own name."""
        found = []
        while self.i < self.end:
            if self.kind == ";":
                self.i += 1
                continue
            before, names = self.i, []
            following = self.after(self.i + 1)
            if following == "[":
                closed = self.partners.get(self.i + 1, self.end) + 1
                following = self.after(closed)
            if self.kind == "name" and following not in (".", ";", "", "text"):
                while self.kind == "name":
                    names.append(self.values[self.i])
                    self.i += 1
                    if self.kind != ",":
                        break
                    self.i += 1
            shape = self.type()
            if not names and isinstance(shape, (Name, Attr)):
                names = [shape.name]
            found += [(name, shape) for name in names]
            if self.kind == "text":
                self.i += 1
            if self.i < self.end:
                self.stop()
            if self.i == before:
                self.i += 1
        return found

    def function(self, named=False):
        """A function or method with a name, or a function value."""
        place = self.here()
        self.i += 1
        receiver, name = None, None
        if named:
            if self.kind == "(":
                receiver = self.within(self.receiver)
            if self.kind == "name":
                name = self.values[self.i]
            self.take("name")
            if self.kind == "[":
                self.i = min(self.partners[self.i] + 1, self.end)
        parameters, results, shapes = self.signature()
        if self.kind != "{":
            return Other() if not named else None
        own, shape, form = receiver or (None, None, "")
        given = [(n, self.typed(t)) for n, t, _ in (*parameters, *results)]
        forms = {n: f for n, _, f in (*parameters, (own, shape, form))}
        if own and own != "_":
            given.append((own, self.typed(shape)))
        self.results.append([n for n, *_ in results])
        self.leaving.append((self.depth + 1, []))
        body = self.within(self.statements) or []
        body = self.last(body, self.leaving.pop()[1])
        self.results.pop()
        # What is written about the results counts where the values are not visible.
        values = [self.typed(shape) for shape in shapes]
        if any(values):
            values = [value or Other() for value in values]
            single = len(values) == 1
            body.append(Return(value=values[0] if single else Group(items=values)))
        if isinstance(shape, Name):
            self.wanted.setdefault(shape.name, place)
            method = Attr(*place, Name(*place, shape.name), name)
            value = Method(*place, None, given, body, receiver=own, called=name)
        else:
            method = None
            value = Method(*place, None if receiver else name, given, body)
        value.forms = forms
        self.functions.append(value)
        return Assign(target=method, value=value) if method else value

    @staticmethod
    def last(body, leaving):
        """Deferred code comes last, after every return, and the last defer first."""
        for label, node in reversed(leaving):
            index = next((i for i, n in enumerate(body) if n is node), len(body))
            rest = Block(body=body[index + 1 :], always=True, label=label)
            body = [*body[:index], rest, *body[index : index + 1]]
        return body

    def receiver(self):
        name = None
        if self.kind == "name" and self.after(self.i + 1) not in ("", "["):
            name = self.values[self.i]
            self.i += 1
        shape = self.type()
        if self.kind == ",":
            self.i += 1
        return name, shape, self.form(shape)

    def form(self, shape):
        """How a value of the type that was just read is passed, see Method."""
        if self.pointed:
            return "*"
        return shape.name if isinstance(shape, Name) else ""

    def signature(self):
        if self.kind != "(":
            self.broken = True
            return [], [], []
        parameters, _ = self.within(self.parameters) or ([], [])
        if self.kind == "(":
            return parameters, *(self.within(self.parameters) or ([], []))
        shapes = [self.type()] if self.kind in TYPE_STARTS else []
        return parameters, [], shapes

    def parameters(self):
        """Names with their types and how they are passed, and all types."""
        found, waiting, shapes = [], [], []
        while self.i < self.end:
            before, following = self.i, self.after(self.i + 1)
            if self.kind == "name" and following == "[":
                closed = self.partners.get(self.i + 1, self.end) + 1
                following = "." if self.after(closed) in (",", "") else "["
            if self.kind == "name" and following in (",", ""):
                waiting.append(self.values[self.i])
                shapes.append(Name(*self.here(), self.values[self.i]))
                self.i += 1
            elif self.kind == "name" and following != ".":
                name = self.values[self.i]
                self.i += 1
                shape = self.type()
                found += [(n, shape, self.form(shape)) for n in (*waiting, name)]
                shapes[len(shapes) - len(waiting) :] = [shape] * (len(waiting) + 1)
                waiting = []
            else:
                shapes.append(self.type())
            if self.kind == ",":
                self.i += 1
            elif self.i < self.end or self.i == before:
                break
        return found, shapes

    # Types

    def type(self):
        """The name of a type, a Group with one for a list, or None."""
        return self.deeper(self.type_here)

    def type_here(self):
        listed, pointed = False, self.kind == "*"
        while self.kind in ("*", "[", "...", "<-"):
            if self.kind == "[":
                listed = True
                self.within(self.length)
            else:
                self.i += 1
        kind, shape = self.kind, None
        if kind == "name":
            shape = Name(*self.here(), self.values[self.i])
            self.i += 1
            if self.kind == "." and self.after(self.i + 1) == "name":
                shape = Attr(shape.line, shape.column, shape, self.values[self.i + 1])
                self.i += 2
            if self.kind == "[":
                self.within(self.arguments)
        elif kind == "(":
            shape = self.within(self.type)
        elif kind == "map":
            self.i += 1
            if self.kind == "[":
                self.within(self.type)
            self.type()
        elif kind == "chan":
            self.i += 1
            self.type()
        elif kind == "func":
            self.i += 1
            self.signature()
        elif kind == "struct" and self.after(self.i + 1) == "{":
            self.i += 1
            self.within(self.fields)
        elif kind == "interface" and self.after(self.i + 1) == "{":
            self.i = min(self.partners[self.i + 1] + 1, self.end)
        else:
            self.broken = True
        self.pointed = pointed
        return Group(items=[shape]) if listed and shape else shape

    def length(self):
        if self.kind == "...":
            self.i += 1
        elif self.i < self.end:
            self.expression()

    def zero(self, shape):
        """What var x T holds. Each variable of a struct type is an object of its own."""
        value = self.typed(shape)
        if isinstance(shape, (Name, Attr)) and isinstance(value, Call):
            value.func = Name(name=ZERO)
        return value

    def typed(self, shape):
        """A value about which only the type is known."""
        if isinstance(shape, Group):
            if isinstance(shape.items[0], Name) and shape.items[0].name == "byte":
                return Call(shape.line, shape.column, Name(name=BYTES))
            inner = self.typed(shape.items[0])
            return Group(items=[inner]) if inner else None
        if shape is None or isinstance(shape, Name) and shape.name in PLAIN_TYPES:
            return None
        return Call(shape.line, shape.column, Name(name=TYPED), [shape])

    # Statements

    def statements(self, once=False):
        nodes, outer, self.pending = [], self.pending, []
        while self.i < self.end:
            if self.kind == ";":
                self.i += 1
                continue
            if self.kind in ("case", "default"):
                break
            if self.kind == "name" and self.after(self.i + 1) == ":":
                self.label = self.values[self.i]
                self.i += 2
                continue
            before = self.i
            found = self.statement()
            nodes += self.pending
            nodes += found
            self.pending = []
            if self.i == before:
                self.i += 1
                self.broken = True
            elif self.kind not in (";", ""):
                self.broken = True
            if once:
                break
        self.pending = outer
        return nodes

    def block(self):
        if self.kind != "{":
            self.broken = True
            return Block()
        body = self.within(self.statements) or []
        return Block(body=body, scoped=True, always=True)

    def statement(self):
        kind, label, self.label = self.kind, self.label, None
        if kind == "{":
            return [self.block()]
        if kind in ("const", "var", "type"):
            return self.declaration()
        if kind == "func":
            following = self.after(self.i + 1)
            if following == "name" or self.depth == 0:
                self.broken = self.broken or self.depth > 0
                found = self.function(True)
                return [found] if found else []
        if kind == "if":
            return self.condition()
        if kind in ("for", "switch", "select"):
            return self.repeated(label) if kind == "for" else self.choice(label)
        if kind == "return":
            return self.returned()
        if kind in ("go", "defer"):
            self.i += 1
            called = self.kind == "func"
            node = self.expression()
            depth, leaving = self.leaving[-1]
            if not called:
                return [node]
            if not isinstance(node, Call):
                self.broken = True
            elif kind == "defer" and isinstance(node.func, Function) and not node.args:
                if self.depth == depth and len(leaving) < MAX_DEFERS:
                    leaving.append((self.temporary().name, node))
            return [node]
        if kind in ("break", "continue", "goto", "fallthrough"):
            self.i += 1
            label = self.values[self.i] if self.kind == "name" else None
            if label:
                self.i += 1
            return self.left(kind, label) if kind in ("break", "continue") else []
        found = self.simple()
        ending = self.ending(found[-1]) if found else None
        if ending is None:
            return found
        late = self.unwound() if ending in UNWINDING else []
        return [*found, *(late or [Exit()])]

    def returned(self):
        self.i += 1
        if self.kind in (";", ""):
            values = [Name(name=name) for name in self.results[-1]]
            value = Group(items=values) if values else None
        else:
            values = self.expressions()
            value = values[0] if len(values) == 1 else Group(items=values)
        return [Return(value=value), *self.unwound()]

    def unwound(self):
        """The way to the code that was deferred last."""
        _, leaving = self.leaving[-1]
        return [Exit(loop=True, label=label) for label, _ in leaving[-1:]]

    def left(self, kind, label):
        """Break or continue. A loop with a last part goes there to continue."""
        again = kind == "continue"
        for name, inner in reversed(self.around):
            if label in (None, name) and (inner is not None or not again):
                if again and inner:
                    return [Exit(loop=True, label=inner)]
                return [Exit(loop=True, again=again, label=label)]
        return [Exit()]

    @staticmethod
    def ending(node):
        """The name of a call that does not come back."""
        func = node.func if isinstance(node, Call) else None
        if isinstance(func, Name):
            return func.name if func.name == "panic" else None
        base = func.base if isinstance(func, Attr) else None
        known = isinstance(base, Name) and (base.name, func.name) in ENDINGS
        return func.name if known else None

    def simple(self):
        place, items = self.here(), self.expressions()
        kind = self.kind
        if kind in (":=", "="):
            self.i += 1
            if self.kind == "range":
                self.i += 1
                return self.ranged(items, self.expression(), kind == ":=")
            return self.assigned(items, self.expressions(), kind == ":=")
        if kind in ("++", "--"):
            self.i += 1
            return [Adjust(*place, bare(item)) for item in items]
        if kind in CHANGES:
            self.i += 1
            value = self.expression()
            return [Adjust(*place, bare(item), kind[:-1], value) for item in items]
        if kind == "<-":
            self.i += 1
            items.append(self.expression())
        elif len(items) > 1:
            self.broken = True
        return items

    def temporary(self):
        self.count += 1
        return Name(name=f":{self.count}")

    def assigned(self, targets, values, declares):
        if len(targets) == len(values):
            if len(targets) == 1:
                return [Assign(target=targets[0], value=values[0], declares=declares)]
            return [
                Assign(
                    target=Group(items=targets),
                    value=Group(items=values),
                    declares=declares,
                )
            ]
        if len(values) != 1 or not targets:
            self.broken = True
            return values
        value = values[0]
        several = isinstance(value, Call) and not (
            isinstance(value.func, Name) and value.func.name == ASSERTED
        )
        if not several:
            rest = [Other() for _ in targets[1:]]
            return [
                Assign(target=target, value=item, declares=declares)
                for target, item in zip(targets, [value, *rest], strict=True)
            ]
        whole = self.temporary()
        found = [Assign(target=whole, value=value, declares=True)]
        for number, target in enumerate(targets):
            part = Index(base=whole, key=Const(value=number))
            found.append(Assign(target=target, value=part, declares=declares))
        return found

    def ranged(self, targets, base, declares):
        each = Call(base.line, base.column, Name(name=EACH), [base])
        values = [Other(), each][: len(targets)]
        found = [base] if len(targets) < 2 else []
        return found + [
            Assign(target=target, value=value, declares=declares)
            for target, value in zip(targets, values, strict=False)
        ]

    def heading(self):
        """The parts between if, for or switch and the curly bracket."""
        parts, outer, self.pending = [[]], self.pending, []
        header, self.header = self.header, True
        while self.kind not in ("{", ""):
            if self.kind == ";":
                self.i += 1
                parts.append([])
                continue
            before = self.i
            if self.kind == "range":
                self.i += 1
                found = [self.expression()]
            else:
                found = self.simple()
            parts[-1] += self.pending + found
            self.pending = []
            if self.i == before or self.kind not in (";", "{"):
                self.broken = True
                break
        self.header, self.pending = header, outer
        return parts

    def condition(self):
        arms, last = [], None
        while True:
            self.i += 1
            arms.append((sum(self.heading(), []), self.block()))
            if self.kind != "else":
                break
            self.i += 1
            if self.kind != "if":
                last = [self.block()]
                break
        paths = [
            [Block(body=[*heading, block], scoped=True, always=True)]
            for heading, block in arms[MAX_ELSE:]
        ]
        complete = last is not None
        if paths:
            last = [Branch(paths=paths + ([last] if last else []), complete=complete)]
        for heading, block in reversed(arms[:MAX_ELSE]):
            paths = [[block], last] if last else [[block]]
            tests = self.tests.of(heading[-1]) if heading else None, ELSE
            branch = Branch(
                first=heading,
                paths=paths,
                complete=last is not None,
                tests=tests[: len(paths)],
            )
            last = [Block(body=[branch], scoped=True, always=True)]
        return last

    def repeated(self, label):
        self.i += 1
        first, *rest = self.heading()
        test, *last = rest or [first]
        last = sum(last, [])
        inner = self.temporary().name if last else ""
        self.around.append((label, inner))
        body = [self.block()]
        self.around.pop()
        if last:
            body = [Block(body=body, always=True, label=inner), *last]
        endless = not test or isinstance(test[0], Const) and test[0].value is True
        loop = Block(body=body, loop=True, label=label, endless=endless)
        heading = [*first, *test] if rest else first
        return [Block(body=[*heading, loop], scoped=True, always=True)]

    def choice(self, label):
        select = self.kind == "select"
        self.i += 1
        outer, self.switched = self.switched, False
        body = sum(self.heading(), [])
        by_type, self.switched = self.switched, outer
        subject = body[-1] if by_type and body else None
        if self.kind == "{":
            self.around.append((label, None))
            on = None if by_type or select or not body else body[-1]
            found = self.within(self.clauses, select, subject, on) or ([], False, ())
            paths, default, tests = found
            self.around.pop()
            body.append(Branch(paths=paths, complete=select or default, tests=tests))
        else:
            self.broken = True
        return [Block(body=body, scoped=True, always=True, leaves=True, label=label)]

    def clauses(self, select, subject, on):
        """What each case does, whether there is a default, and what holds in each."""
        found, falling, default, tests = [], [], False, []
        while self.i < self.end:
            if self.kind == ";":
                self.i += 1
                continue
            body, test = [], None
            if self.kind == "case":
                self.i += 1
                if select:
                    body = self.simple()
                elif subject is None:
                    place = self.here()
                    items = self.expressions()
                    body = [Call(*place, Name(name=COMPARED), items)]
                    pairs = [on and self.tests.pair("==", on, item) for item in items]
                    test = "or", pairs if on else [*map(self.tests.of, items)]
                else:
                    body = self.by_type(self.expressions(), subject)
            elif self.take("default"):
                default, test = True, ELSE
            else:
                self.i += 1
                continue
            tests.append(test)
            self.take(":")
            block = Block(body=body + self.statements(), scoped=True, always=True)
            # The statements before a fallthrough go on in the next case.
            for path in falling:
                path.append(block)
            found.append([block])
            last = self.i - 1 - (self.after(self.i - 1) == ";")
            falls = self.after(last) == "fallthrough"
            falling = [*falling, found[-1]][-MAX_FALLS:] if falls else []
        return found, default, tuple(tests)

    @staticmethod
    def by_type(shapes, subject):
        shapes = [bare(shape) for shape in shapes]
        body = [
            Call(shape.line, shape.column, Name(name=ASSERTED), [Other(), shape])
            for shape in shapes
        ]
        if isinstance(subject, Assign) and len(shapes) == 1:
            value = Call(func=Name(name=TYPED), args=shapes)
            body.append(Assign(target=subject.target, value=value, declares=True))
        return body

    # Expressions

    def expressions(self):
        items = [self.expression()]
        while self.kind == ",":
            self.i += 1
            items.append(self.expression())
        return items

    def arguments(self):
        items = []
        while self.i < self.end:
            before = self.i
            items.append(self.expression())
            if self.kind == "...":
                self.i += 1
            if self.kind != ",":
                break
            self.i += 1
            if self.i == before:
                break
        return items

    def expression(self):
        first = self.operand()
        if self.kind not in BINARY:
            return first
        items, operators = [first], []
        while self.kind in BINARY:
            operators.append(self.kind)
            self.i += 1
            items.append(self.operand())
        return self.joined(first, operators, items)

    def joined(self, first, operators, items):
        place = first.line, first.column
        kinds = set(operators)
        if len(kinds) == 1 and kinds <= SUMS:
            return Join(*place, operators[0], items)
        if kinds & COMPARISONS:
            found = Call(*place, Name(name=COMPARED), items)
            return self.tests.add(found, self.tests.flat(operators, items))
        if not kinds <= SUMS or len(items) > 12:
            return Other(items=items)
        # Products and shifts bind closer than sums, and all go from left to right.
        total, sign, part = None, None, items[0]
        for operator, item in zip([*operators, "+"], [*items[1:], None], strict=True):
            if operator in ("*", "<<"):
                part = Join(*place, operator, [part, item])
                continue
            total = Join(*place, sign, [total, part]) if sign else part
            sign, part = operator, item
        return total

    def operand(self):
        signs = []
        while self.kind in SIGNS:
            signs.append(self.kind)
            self.i += 1
        node = self.primary()
        if not set(signs) <= {"*", "&", "+"}:
            test = self.tests.of(node) if signs == ["!"] else None
            return self.tests.add(Other(items=[node]), test and ("not", test))
        last = next((sign for sign in signs if sign != "+"), None)
        if last is None or isinstance(node, (Const, Other)):
            return node
        return (Address if last == "&" else Followed)(
            node.line, node.column, bare(node)
        )

    def primary(self):
        kind, place = self.kind, self.here()
        if kind == "name":
            name = self.values[self.i]
            self.i += 1
            node = Name(*place, name)
            if name in CONSTANTS:
                node = Const(*place, CONSTANTS[name])
            elif name == "iota" and self.number is not None:
                node = Const(*place, self.number)
        elif kind in ("number", "text"):
            value = self.values[self.i]
            self.i += 1
            node = Const(*place, value) if value is not None else Other()
        elif kind == "rune":
            self.i += 1
            node = Other()
        elif kind == "(":
            node = self.within(self.expression) or Other()
        elif kind == "func":
            outer, self.number = self.number, None
            node = self.deeper(self.function) or Other()
            self.number = outer
        elif kind in ("[", "map", "struct", "chan", "interface"):
            node = self.deeper(self.made) or Other()
        else:
            self.broken = True
            return Other()
        return self.suffixes(node, place)

    def made(self):
        """A type, usually followed by its content or a value to convert."""
        kind, inner = self.kind, None
        if kind == "map":
            self.i += 1
            if self.kind == "[":
                self.within(self.type)
            inner = self.type()
        elif kind == "[":
            shape = self.type()
            inner = shape.items[0] if isinstance(shape, Group) else None
        else:
            self.type()
        if self.kind == "{":
            if isinstance(inner, Name) and self.kinds[self.i - 2] == "*":
                inner = Address(value=inner)
            return self.content(kind, inner)
        if self.kind == "(":
            given = self.within(self.arguments) or [Other()]
            plain = isinstance(inner, Name) and inner.name == "byte"
            return Call(func=Name(name=BYTES), args=given) if plain else given[0]
        return Other()

    def suffixes(self, node, place):
        links = 0
        while True:
            kind = self.kind
            if kind in (".", "(", "["):
                node = bare(node)
            if kind == ".":
                node = self.selected(node, place)
            elif kind == "(":
                node = Call(*place, node, self.within(self.arguments) or [])
            elif kind == "[":
                node = self.indexed(node, place)
            elif kind == "{" and not self.header and isinstance(node, (Name, Attr)):
                node = self.literal(node, place)
            else:
                return node
            links += 1
            if links % MAX_CHAIN == 0:
                whole = self.temporary()
                whole.line, whole.column = place
                self.pending.append(Assign(target=whole, value=node, declares=True))
                node = whole

    def selected(self, node, place):
        following = self.after(self.i + 1)
        if following == "(":
            self.i += 1
            if self.after(self.i + 1) == "type":
                self.i = min(self.partners[self.i] + 1, self.end)
                self.switched = True
                return node
            shape = self.within(self.type) or Other()
            return Call(*place, Name(name=ASSERTED), [node, shape])
        self.i += 1
        if following != "name":
            self.broken = True
            return node
        name = self.values[self.i]
        self.i += 1
        return Attr(*place, node, name)

    def indexed(self, node, place):
        parts, sliced = self.within(self.indexes) or ([], False)
        library = isinstance(node, Attr) and isinstance(node.base, Name)
        if library and node.base.name in self.imports and self.kind in ("(", "{"):
            return node
        if self.kind == "{" and not self.header and isinstance(node, Name):
            return node
        if sliced:
            return Either(items=[node, Other(items=parts)])
        return Index(*place, node, parts[0] if parts else Other())

    def indexes(self):
        parts, sliced = [], False
        while self.i < self.end:
            if self.kind in (":", ","):
                sliced = sliced or self.kind == ":"
                self.i += 1
                continue
            before = self.i
            parts.append(self.expression())
            if self.i == before:
                break
        return parts, sliced

    def literal(self, shape, place):
        """The content of a struct with a name: pkg.Type{Field: value}."""
        rows = self.within(self.rows, None) or []
        named = {
            key.name: Either(key.line, key.column, [value])
            for key, value in rows
            if isinstance(key, Name)
        }
        others = [value for key, value in rows if not isinstance(key, Name)]
        if isinstance(shape, Name) and others:
            whole = Either(*place, [self.listed(rows)])
            if not named:
                self.unnamed.append((shape, place, others, whole))
            return whole
        if isinstance(shape, Name):
            self.wanted.setdefault(shape.name, place)
        return Call(*place, shape, others, named)

    def content(self, kind, inner):
        rows = self.within(self.rows, inner) or []
        if kind == "[":
            return Group(items=[value for _, value in rows])
        return self.listed(rows)

    @staticmethod
    def listed(rows):
        """A map, a list, or a struct without a name."""
        if not any(key for key, _ in rows):
            return Group(items=[value for _, value in rows])
        pairs = [
            (Const(key.line, key.column, key.name), value)
            if isinstance(key, Name)
            else (key or Other(), value)
            for key, value in rows
        ]
        return Table(pairs=pairs)

    def rows(self, inner):
        found = []
        while self.i < self.end:
            before, key, value = self.i, None, self.element(inner)
            if self.kind == ":":
                self.i += 1
                key, value = value, self.element(inner)
            found.append((key, value))
            if self.kind != "," or self.i == before:
                break
            self.i += 1
        return found

    def element(self, inner):
        if self.kind != "{":
            return self.expression()
        place = self.here()
        if isinstance(inner, Address):
            return Address(*place, self.literal(inner.value, place))
        if isinstance(inner, (Name, Attr)):
            return self.literal(inner, place)
        elided = inner.items[0] if isinstance(inner, Group) else None
        return self.content("", elided)
