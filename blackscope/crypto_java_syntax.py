"""Turn Java source into the nodes that crypto_flow follows.

First a tokenizer, so that comments, strings, text blocks and character escapes cannot be
taken for code. Then a tolerant parser: it knows where declarations, statements and
expressions begin and end, and goes on after a mistake. Each step moves forward, brackets
are paired once beforehand and nesting has a limit, so time grows with the file only.
"""

import re
from bisect import bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .crypto_analysis import BROKEN, COMPLEX, NESTED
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
    Try,
)
from .crypto_outline import children

MAX_DEPTH = 60
MAX_CHAIN = 60
MAX_NAME = 4096
MAX_INHERITED = 2000
MAX_ENUM = 5000
MAX_OVERLOADS = 300
MAX_FALLS = 8
# Helpers that crypto_java defines. A dollar sign and a dot cannot come from a file.
TYPED, CONCAT, QUIET, HANDED = "$.typed", "$.concat", "$.quiet", "$.handed"
# Methods of a list that give the same values, such as list.toArray(new String[0]).
LISTED, SAME_LIST = "$.listed", ("toArray", "stream")

TOKEN = re.compile(
    r"""
    (?P<space>[ \t\f\r\n]+ | //[^\r\n]* | /\*(?>.*?\*/))
    | (?P<w>(?:[^\W\d]|[$\u00a2-\u00a5\u20a0-\u20c0])[\w$\u00a2-\u00a5\u20a0-\u20c0]*)
    | (?P<block>\"\"\"[ \t\f]*(?:\r\n|\r|\n)(?:[^"\\]++|\\.|"(?!""))*+\"\"\")
    | (?P<open>/\*|\"\"\"[ \t\f]*[\r\n])
    | (?P<s>"(?:[^"\\\r\n]++|\\[^\r\n])*+")
    | (?P<c>'(?:[^'\\\r\n]|\\[^\r\n][0-7]{0,2})')
    | (?P<cut>["'][^\r\n]*)
    | (?P<n>0[xX][0-9a-fA-F_]*(?:\.[0-9a-fA-F_]*)?(?:[pP][+-]?\w*|[lL])?
        | \.?[0-9](?:[eE][+-]|[\w.])*)
    | (?P<o>->|::|\.\.\.|\+\+|--|&&|\|\||<<=|<<|[=!<>+\-*/&|^%]=
        | [(){}\[\];,.@=<>!~?:+\-*/&|^%])
    | (?P<bad>.)
    """,
    re.VERBOSE | re.DOTALL,
)
UNICODE = re.compile(r"\\(?:u+([0-9a-fA-F]{4})|(.))", re.DOTALL)
LINE = re.compile(r"\r\n|\r|\n")
ESCAPE = re.compile(r"\\(?:([0-3]?[0-7]{1,2})|(\r\n|.))", re.DOTALL)
ESCAPED = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "s": " "}
INTEGER = re.compile(r"(0[xX][0-9a-fA-F]+|0[bB][01]+|0[0-7]*|[1-9][0-9]*)[lL]?")
UNDECODED = re.compile("[\udc80-\udcff]")

PRIMITIVES = frozenset("boolean byte char double float int long short void".split())
KEYWORDS = PRIMITIVES | frozenset(
    "abstract assert break case catch class const continue default do else enum "
    "extends final finally for goto if implements import instanceof interface native "
    "new package private protected public return static strictfp super switch "
    "synchronized this throw throws transient try volatile while true false null "
    "_".split()
)
MODIFIERS = frozenset(
    "public protected private static abstract final native synchronized transient "
    "volatile strictfp default".split()
)
TYPES = ("class", "interface", "enum")
ASSIGNMENTS = frozenset("+= -= *= /= &= |= ^= %= <<= >>= >>>=".split())
BINARY = frozenset("+ - * / % << >> >>> < > <= >= == != & | ^ && || instanceof".split())
# Methods that only compare their argument with something.
COMPARISONS = frozenset(
    "equals equalsIgnoreCase contentEquals compareTo compareToIgnoreCase startsWith "
    "endsWith contains containsKey containsValue indexOf remove assertEquals "
    "assertNotEquals assertSame assertNotSame assertThat isEqualTo isNotEqualTo "
    "isSameAs equalTo is not".split()
)
# Tokens that can stand between the angle brackets of a type.
IN_ANGLES = frozenset(", . ? & [ ] @".split())
CLOSING = {")": "(", "]": "[", "}": "{"}


def decode(content):
    """Return the text. Bytes that are not UTF-8 become single surrogates."""
    if content[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return content.decode("utf-16", "replace")
    return content.decode("utf-8", "surrogateescape").removeprefix("\ufeff")


def unescape(text):
    if "\\" not in text:
        return text

    def one(match):
        if match[1]:
            return chr(int(match[1], 8))
        if match[2] in ("\r\n", "\r", "\n"):
            return ""
        return ESCAPED.get(match[2], match[2])

    return ESCAPE.sub(one, text)


def text_block(raw):
    """The value of a text block, without its common indentation."""
    lines = LINE.split(raw[3:-3])[1:]
    counted = [line for line in lines[:-1] if line.strip()] + lines[-1:]
    indent = min(len(line) - len(line.lstrip()) for line in counted)
    return unescape(
        "\n".join(
            [*(line[indent:].rstrip() for line in lines[:-1]), lines[-1][indent:]]
        )
    )


class Tokens:
    """The words, literals and signs of one file, with their places."""

    def __init__(self, source):
        self.broken = False
        self.lines = [0, *(match.end() for match in LINE.finditer(source))]
        self.new, self.old = [0], [0]
        self.undecoded = UNDECODED.search(source) is not None
        text = self._unicode(source) if "\\u" in source else source
        self.kinds, self.texts, self.starts, self.values = [], [], [], {}
        self._split(text)
        self._pair()

    def _unicode(self, source):
        """Java replaces \\uXXXX before anything else, even in comments."""
        parts, last, length = [], 0, 0
        for match in UNICODE.finditer(source):
            if match[1] is None:
                self.broken = self.broken or match[2] == "u"
                continue
            parts += (source[last : match.start()], chr(int(match[1], 16)))
            length += match.start() - last + 1
            last = match.end()
            self.new.append(length)
            self.old.append(last)
        return "".join([*parts, source[last:]])

    def _split(self, text):
        for match in TOKEN.finditer(text):
            kind = match.lastgroup
            if kind == "space":
                continue
            raw = match[0]
            if kind == "open":
                self.broken = True
                return
            if kind in ("bad", "cut"):
                # Editors on old systems end a file with this sign.
                self.broken = self.broken or raw != "\x1a"
                continue
            if kind in ("s", "c", "block"):
                self.values[len(self.kinds)] = self._literal(kind, raw)
                kind, raw = "s", '"'
            elif kind == "n":
                self.values[len(self.kinds)] = self._number(raw)
                raw = "0"
            self.kinds.append(kind)
            self.texts.append(raw)
            self.starts.append(match.start())

    def _literal(self, kind, raw):
        if self.undecoded and UNDECODED.search(raw):
            self.broken = True
            return None
        if len(raw) > MAX_NAME:
            return None
        return text_block(raw) if kind == "block" else unescape(raw[1:-1])

    @staticmethod
    def _number(raw):
        match = INTEGER.fullmatch(raw.replace("_", "")) if len(raw) < 80 else None
        if match is None:
            return None
        digits = match[1]
        return int(digits, 8 if digits[0] == "0" and digits.isdigit() else 0)

    def _pair(self):
        """Find the partner of each bracket, and of < and > where a type can stand."""
        self.close, self.angle = {}, {}
        stack, angles, braces = [], [], 0
        for index, (kind, text) in enumerate(zip(self.kinds, self.texts, strict=True)):
            if kind == "o":
                if text in "([{":
                    stack.append(index)
                    braces += text == "{"
                elif text in CLOSING:
                    braces -= self._closed(stack, index, text, braces)
                elif text == "<":
                    angles.append(index)
                    continue
                elif text == ">":
                    if angles:
                        self.angle[angles.pop()] = index
                    continue
                if text not in IN_ANGLES:
                    angles.clear()
            elif kind != "w" or text in KEYWORDS - PRIMITIVES - {"extends", "super"}:
                angles.clear()
        for index in stack:
            self.close[index] = len(self.kinds)
            self.broken = True

    def _closed(self, stack, index, text, braces):
        """Pair one closing bracket. Return how many braces that closes."""
        if stack and self.texts[stack[-1]] == CLOSING[text]:
            self.close[stack.pop()] = index
            return text == "}"
        self.broken = True
        if text != "}" or not braces:
            return 0
        while self.texts[stack[-1]] != "{":
            self.close[stack.pop()] = index
        self.close[stack.pop()] = index
        return 1

    def place(self, index):
        """Line and column of a token, from 1, in the file as it is stored."""
        offset = self.starts[index]
        step = bisect_right(self.new, offset) - 1
        offset += self.old[step] - self.new[step]
        line = bisect_right(self.lines, offset)
        return line, offset - self.lines[line - 1] + 1


class Getter(Return):
    """The only statement of a method that is called in this file: return a field."""

    __slots__ = ()


class Frame:
    """What one class declares, needed to tell its own methods from others."""

    def __init__(self, name, kind="class"):
        self.name, self.kind = name, kind
        self.methods, self.varargs = {}, {}
        self.fields, self.supers = [], []
        self.first, self.pending = {}, []
        self.overloads = Counter()
        self.node = None
        # Members taken over from other classes, and all that a class below takes over.
        self.inherited = self.visible = None

    def find(self, name, count):
        """The name under which a method of this class is known, or None."""
        found = self.methods.get((name, count))
        if found is None and name in self.varargs:
            least, known = self.varargs[name]
            found = known if count >= least else None
        return found


@dataclass(slots=True)
class Names:
    """What the classes of a file give to others, or those of all other files.

    methods: {(name, number of parameters): name in the nodes}. varargs: {name: (least
    number of values, name in the nodes)}. asked: (name, number of values) of calls that
    no class of the file has. called: names in the nodes that some file calls.
    """

    methods: dict = field(default_factory=dict)
    varargs: dict = field(default_factory=dict)
    enums: set = field(default_factory=set)
    classes: set = field(default_factory=set)
    asked: set = field(default_factory=set)
    called: set = field(default_factory=set)

    def add(self, other):
        """Add the names of a file. A name that two files give stays the first one."""
        self.methods = other.methods | self.methods
        self.varargs = other.varargs | self.varargs
        self.enums |= other.enums
        self.classes |= other.classes
        self.asked |= other.asked

    def settle(self):
        for name, count in self.asked:
            full = self.find(name, count)
            if full:
                self.called.add(full)

    def find(self, name, count):
        full = self.methods.get((name, count))
        if full is None and name in self.varargs:
            least, known = self.varargs[name]
            full = known if count >= least else None
        return full


class Reader:
    """A parser that keeps going. self.at is the next token.

    outside: the Names of the project, if several files are followed. start is added to
    every line number.
    """

    def __init__(self, tokens, packages, known, outside=None, start=0):
        self.tokens, self.outside, self.start = tokens, outside or Names(), start
        self.kinds, self.texts = tokens.kinds, tokens.texts
        self.close, self.angle = tokens.close, tokens.angle
        self.packages, self.known = packages, known
        self.size = len(self.texts)
        self.at = self.depth = self.count = 0
        self.broken, self.nested, self.cut = tokens.broken, False, False
        self.frames, self.classes = [], defaultdict(list)
        self.qualified, self.returns, self.called = [], [], set()
        self.made = []
        self.method = None
        self.side, self.chosen = [], []
        self.tests = Tests()
        self.enums, self.words = set(), frozenset(self.texts)
        self.declared = {
            self.texts[i + 1]
            for i in range(self.size - 1)
            if self.kinds[i + 1] == "w"
            and self.kinds[i] == "w"
            and (self.texts[i] in TYPES or self.texts[i] == "record")
        }
        self.package, self.given = None, Names(classes=set(self.declared))
        self.near = self.declared | self.outside.classes & self.words

    # Small helpers

    def text(self, index=None):
        index = self.at if index is None else index
        return self.texts[index] if index < self.size else ""

    def word(self, index):
        """Is this a name that the code gives, not a keyword?"""
        return (
            index < self.size
            and self.kinds[index] == "w"
            and self.texts[index] not in KEYWORDS
        )

    def place(self, index):
        line, column = self.tokens.place(min(index, self.size - 1))
        return line + self.start, column

    def name(self, index, text=None):
        return Name(*self.place(index), self.texts[index] if text is None else text)

    def fail(self):
        self.broken = True

    def accept(self, text, end):
        if self.at < end and self.texts[self.at] == text:
            self.at += 1
            return True
        return False

    def expect(self, text, end):
        if not self.accept(text, end):
            self.fail()

    def closing(self, index, end):
        return min(self.close.get(index, end), end)

    def quiet(self, node):
        """Look into an expression whose value is only compared or tested."""
        return Other(items=[node], quiet=True)

    # Types and names

    def type_at(self, index, end):
        """The place after a type that starts here, or None. Nothing is consumed."""
        index = self.skip_annotations(index, end)
        if index >= end or self.kinds[index] != "w":
            return None
        if self.texts[index] in PRIMITIVES:
            index += 1
        else:
            while True:
                if index >= end or not self.word(index):
                    return None
                index += 1
                if self.text(index) == "<" and index < end:
                    if index not in self.angle or self.angle[index] >= end:
                        return None
                    index = self.angle[index] + 1
                if index + 1 >= end or self.texts[index] != ".":
                    break
                index = self.skip_annotations(index + 1, end)
        while index < end:
            after = self.skip_annotations(index, end)
            if self.text(after) == "[" and self.text(after + 1) == "]":
                index = after + 2
            else:
                break
        return index

    def skip_annotations(self, index, end):
        while (
            index + 1 < end
            and self.texts[index] == "@"
            and self.kinds[index + 1] == "w"
        ):
            if self.texts[index + 1] == "interface":
                break
            index += 2
            while index + 1 < end and self.texts[index] == ".":
                index += 2
            if self.text(index) == "(" and index < end:
                index = self.closing(index, end) + 1
        return min(index, end)

    def type_name(self, start, end):
        """The names of a type without arguments, or None for arrays and basic types."""
        index = self.skip_annotations(start, end)
        node, last = None, None
        while index < end:
            if self.texts[index] == "<":
                index = self.angle.get(index, end)
            elif self.texts[index] == "[":
                return None, None
            elif self.word(index):
                last = self.texts[index]
                node = (
                    Attr(*self.place(index), node, last) if node else self.name(index)
                )
            elif self.texts[index] != ".":
                return None, None
            index += 1
        return node, last

    def typed(self, value, start, end):
        """A value whose declared type may say more than the code that made it."""
        node, last = self.type_name(start, end)
        if last is None or last not in self.known and last not in self.near:
            return value
        return Call(func=Name(name=TYPED), args=[value or Const(), node])

    # The file, classes and their members

    def unit(self):
        """The nodes of the whole file."""
        if (
            self.text() == "module"
            or self.text() == "open"
            and self.text(1) == "module"
        ):
            return []
        body, stars = [], []
        frame = Frame(None)
        self.frames.append(frame)
        while self.at < self.size:
            start = self.at
            self.at = self.skip_annotations(self.at, self.size)
            if self.text() == "package":
                first = self.at + 1
                self.skip_to_semicolon()
                self.package = "".join(self.texts[first : self.at - 1])[:MAX_NAME]
            elif self.text() == "import":
                self.imported(stars, body)
            else:
                body += self.member(self.size, frame)
            if self.at == start:
                self.at += 1
                self.fail()
        if frame.methods:
            # A file with methods outside of classes sees all of java.base.
            for name in sorted(self.packages):
                if name.startswith(("java.", "javax.")):
                    self.star(stars, name, (1, 1))
        self.frames.pop()
        self.settle(frame)
        return [*stars, *body]

    def skip_to_semicolon(self):
        while self.at < self.size and self.texts[self.at] not in ";{":
            self.at += 1
        self.expect(";", self.size)

    def imported(self, stars, body):
        place = self.place(self.at)
        self.at += 1
        module = self.text() == "module" and self.word(self.at + 1)
        if module or self.text() == "static":
            self.at += 1
        start = self.at
        while self.at < self.size and (
            self.kinds[self.at] == "w"
            and self.text() != "import"
            or self.text() in ".*"
        ):
            self.at += 1
        names = self.texts[start : self.at]
        self.expect(";", self.size)
        full = "".join(names)
        if len(full) > MAX_NAME or not names:
            return
        if module:
            for name in sorted(self.packages):
                if name.startswith(("java.", "javax.")):
                    self.star(stars, name, place)
        elif names[-1] == "*":
            self.star(stars, full[:-2], place)
        else:
            body.append(Import(*place, names[-1], full, full))

    def star(self, stars, package, place):
        for name in self.packages.get(package, ()):
            if name in self.words and name not in self.declared:
                full = f"{package}.{name}"
                stars.append(Import(*place, name, full, full))
        # Each package is opened once. The name cannot be used by the file.
        self.packages = self.packages | {package: ()}
        stars.append(Import(*place, "*", package, package))

    def modifiers(self, end):
        found = set()
        while self.at < end:
            self.at = self.skip_annotations(self.at, end)
            text = self.text()
            if text == "non" and self.text(self.at + 1) == "-":
                self.at += 3
            elif self.kinds[min(self.at, self.size - 1)] == "w" and (
                text in MODIFIERS
                or text == "sealed"
                and self.kinds[min(self.at + 1, self.size - 1)] == "w"
            ):
                found.add(text)
                self.at += 1
            else:
                break
        return found

    def is_class(self, index):
        text = self.text(index)
        if text in TYPES:
            return self.word(index + 1)
        if text == "@":
            return self.text(index + 1) == "interface"
        return (
            text == "record"
            and self.word(index + 1)
            and self.text(index + 2) in ("(", "<")
        )

    def member(self, end, frame):
        """One member of a class, or whatever else stands there."""
        if self.accept(";", end):
            return []
        self.modifiers(end)
        if self.at >= end:
            return []
        if self.is_class(self.at):
            return [self.class_(end)]
        if self.text() == "{":
            close = self.closing(self.at, end)
            self.at += 1
            return [Function(body=self.block(close))]
        if self.text() == "<":
            self.at = self.angle.get(self.at, self.at) + 1
        start = self.at
        if self.word(start) and self.text(start) == frame.name:
            if self.text(start + 1) == "(":
                return self.function("<init>", start, start, start + 1, end, frame)
            if self.text(start + 1) == "{" and frame.kind == "record":
                self.at += 2
                return self.compact(self.block(self.closing(start + 1, end)), frame)
        after = self.type_at(start, end)
        if after is not None and self.word(after):
            if self.text(after + 1) == "(":
                return self.function(
                    self.texts[after], start, after, after + 1, end, frame
                )
            self.at = after
            return self.declarators(start, after, end)
        return self.statement(end)

    @staticmethod
    def compact(body, frame):
        """record P(int b) { P { b -= 1; } } changes what the fields get."""
        for name, maker in frame.first.items():
            if name.startswith("<init>()") and maker.body:
                maker.body[:0] = body
                return []
        return [Function(body=body)]

    def declarators(self, start, after, end):
        """name = value, name = value;"""
        found = []
        field = self.frames[-1] if self.method is None else None
        while self.at < end and self.word(self.at):
            name = self.name(self.at)
            self.at += 1
            array = False
            while self.text() == "[" and self.at < end:
                self.at = self.closing(self.at, end) + 1
                array = True
            value = None
            if self.accept("=", end):
                value = self.value(end)
            if not array:
                value = self.typed(value, start, after)
            if field is not None:
                field.fields.append(name.name)
            found.append(Assign(*self.place(after), name, value, True))
            if not self.accept(",", end):
                break
        self.semicolon(end)
        return found

    def value(self, end):
        """The first value of a variable, which can be a plain list in braces."""
        return self.group(end) if self.text() == "{" else self.expression(end)

    def group(self, end):
        place, close = self.place(self.at), self.closing(self.at, end)
        self.at += 1
        items = []
        if self.enter(close):
            while self.at < close:
                start = self.at
                items.append(self.value(close))
                if not self.accept(",", close) and self.at < close:
                    self.fail()
                    self.at += self.at == start
        self.depth -= 1
        self.at = min(close + 1, end)
        return Group(*place, [item for item in items if item])

    def enter(self, end):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            self.nested = True
            self.at = end
        return self.depth <= MAX_DEPTH

    def parameters(self, opening, end):
        """(name, node) of each parameter. The last can take any number of values."""
        close = self.closing(opening, end)
        found, many = [], False
        self.at = opening + 1
        while self.at < close:
            start = self.at
            self.modifiers(close)
            first = self.at
            after = self.type_at(first, close)
            dots = close if after is None else self.skip_annotations(after, close)
            if self.text(dots) == "...":
                many = True
                after = dots + 1
            if after is not None and after < close and self.word(after):
                array = many or self.text(after + 1) == "["
                node = None if array else self.typed(None, first, after)
                found.append((self.texts[after], node))
                self.at = after + 1
                while self.text() == "[" and self.at < close:
                    self.at = self.closing(self.at, close) + 1
            elif after is not None and self.text(after) == "this":
                self.at = after + 1
            else:
                self.fail()
                while self.at < close and self.text() != ",":
                    self.at = self.closing(self.at, close) + 1
            if self.at < close:
                self.expect(",", close)
            self.at += self.at == start
        self.at = min(close + 1, end)
        return found, many

    def function(self, name, start, place, opening, end, frame):
        parameters, many = self.parameters(opening, end)
        count = len(parameters)
        known = f"{name}(){count}"
        previous = frame.methods.get((name, count))
        if many:
            known = f"{name}()*{count}"
            previous = frame.varargs.get(name, (0, None))[1]
            if previous is None:
                frame.varargs[name] = count - 1, known
        elif previous is None:
            frame.methods[name, count] = known
        while self.at < end and self.text() not in ("{", ";"):
            if self.kinds[self.at] != "w" and self.text() not in ".,[]@":
                break
            if self.text() == "default":
                self.at += 1
                self.value(end)
                break
            self.at += 1
        returns = self.typed(None, start, place)
        node = Function(*self.place(place), known, parameters, [], True, returns)
        if self.text() == "{" and self.at < end:
            close = self.closing(self.at, end)
            self.at += 1
            outer, self.method = self.method, node
            node.body = self.block(close)
            self.method = outer
        else:
            self.expect(";", end)
        if previous is None:
            frame.first[known] = node
            return [node]
        # Methods with equally many parameters share one name. The first passes on.
        self.count += 1
        node.name = f"{known}#{self.count}"
        if previous not in frame.first:
            # It stands inside that first one, because a closing brace is missing.
            return [node]
        frame.overloads[previous] += 1
        if frame.overloads[previous] > MAX_OVERLOADS:
            self.cut = True
            return [node]
        first = frame.first[previous]
        if name == "<init>":
            # Which one runs is not known here, so each is a path of the first.
            if frame.overloads[previous] == 1:
                first.body = [Branch(paths=[first.body], complete=True)]
            self.other_maker(first, node)
            return []
        call = Call(
            func=Name(name=node.name),
            args=[Name(name=parameter) for parameter, _ in first.parameters],
        )
        first.body.append(Return(value=call))
        return [node]

    def other_maker(self, first, other):
        # The same names can stand for other parameters, so all are read before any is set.
        given, named = [], []
        for (name, _), (own, _) in zip(
            first.parameters, other.parameters, strict=False
        ):
            if name != own:
                kept = Name(name=f"$.given.{name}")
                given.append(Assign(target=kept, value=Name(name=name), declares=True))
                named.append(Assign(target=Name(name=own), value=kept, declares=True))
        first.body[0].paths.append([*given, *named, *other.body])

    def class_(self, end):
        """A class, interface, enum, record or annotation type."""
        kind = self.text()
        self.at += 2 if kind == "@" else 1
        name = self.name(self.at)
        self.at += 1
        frame = Frame(name.name, kind)
        if self.text() == "<":
            self.at = self.angle.get(self.at, self.at) + 1
        parameters, supers = [], {}
        if kind == "record" and self.text() == "(":
            parameters, _ = self.parameters(self.at, end)
        while self.at < end and self.text() not in ("{", ";", "}"):
            if self.text() in ("extends", "implements", "permits", ","):
                wanted = self.text() != "permits"
                self.at += 1
                after = self.type_at(self.at, end)
                if after is not None:
                    _, base = self.type_name(self.at, after)
                    if wanted and base in self.near:
                        supers[base] = None
                    self.at = after
                    continue
            self.fail()
            self.at += 1
        node, frame.supers = Class(name.line, name.column, name.name, []), [*supers]
        node.bases = [Name(name=base) for base in frame.supers]
        if self.text() != "{" or self.at >= end:
            self.fail()
            return node
        if parameters:
            frame.methods["<init>", len(parameters)] = known = (
                f"<init>(){len(parameters)}"
            )
            body = [
                Assign(target=Attr(base=Name(name="this"), name=n), value=Name(name=n))
                for n, _ in parameters
            ]
            frame.first[known] = Function(
                name=known, parameters=parameters, body=body, method=True
            )
            node.body.append(frame.first[known])
        for name, _ in parameters:
            frame.fields.append(name)
            known = f"{name}()0"
            frame.methods[name, 0] = known
            own = Attr(base=Name(name="this"), name=name)
            frame.first[known] = Function(
                name=known, body=[Return(value=own)], method=True
            )
            node.body.append(frame.first[known])
        close = self.closing(self.at, end)
        self.at += 1
        self.class_body(node, frame, close)
        self.at = min(close + 1, end)
        return node

    def class_body(self, node, frame, close):
        frame.node = node
        method, self.method = self.method, None
        self.frames.append(frame)
        if self.enter(close):
            constants = self.constants(close, frame) if frame.kind == "enum" else []
            while self.at < close:
                start = self.at
                found = self.member(close, frame)
                node.body += [*self.aside(), *found]
                if self.at == start:
                    self.at += 1
                    self.fail()
            if frame.kind == "enum":
                node.body += self.enum(frame, constants)
        self.depth -= 1
        self.frames.pop()
        self.method = method
        if frame.name:
            self.classes[frame.name].append(frame)
        self.settle(frame)

    def settle(self, frame):
        """Calls without an object reach a method of this class or one around it."""
        for call, name, count in frame.pending:
            known = frame.find(name, count)
            if known:
                self.own_call(call, Name(call.line, call.column, known), known)
            elif self.frames:
                self.frames[-1].pending.append((call, name, count))
            else:
                self.qualified.append((call, name, count))
        frame.pending = []

    def own_call(self, call, func, known):
        """A call of a method in this file."""
        self.called.add(known)
        call.func = func
        if "*" in known:
            least = int(known.rpartition("*")[2]) - 1
            call.args[least:] = [Group(items=call.args[least:])]

    def constants(self, close, frame):
        """The constants of an enum: (name, arguments, frame of its own body)."""
        found = []
        while self.at < close:
            self.at = self.skip_annotations(self.at, close)
            if not self.word(self.at) or self.at >= close:
                break
            name = self.name(self.at)
            self.at += 1
            args, body = [], None
            if self.text() == "(" and self.at < close:
                args = self.arguments(close)
            if self.text() == "{" and self.at < close:
                body = Class(*self.place(self.at), None, [])
                inner = Frame(None)
                last = self.closing(self.at, close)
                self.at += 1
                self.class_body(body, inner, last)
                self.at = min(last + 1, close)
            found.append((name, args, body))
            if not self.accept(",", close):
                break
        if self.at < close:
            self.expect(";", close)
        return found

    def enum(self, frame, constants):
        """Give each constant its own fields, and the class the values of all."""
        nodes, values = [], defaultdict(list)
        getters = [
            (known, field)
            for (_, count), known in frame.methods.items()
            if count == 0 and (field := self.getter(frame.first[known]))
        ]
        shared = [
            known
            for (name, count), known in frame.methods.items()
            if count == 0 and name != "<init>"
        ]
        stored, returning, room = {}, {}, MAX_ENUM
        for name, args, body in constants:
            pairs, count = [], len(args)
            if count not in stored:
                maker = frame.first.get(f"<init>(){count}")
                places = stored[count] = self.stored(maker) if maker else {}
                returning[count] = [(k, f) for k, f in getters if f in places]
            room -= len(stored[count]) + max(len(returning[count]), len(shared))
            if room < 0:
                self.cut = True
                nodes.append(Other(items=args))
                continue
            given = {
                field: Call(func=Name(name=QUIET), args=[args[index]])
                for field, index in stored[count].items()
            }
            for field, arg in given.items():
                values[field].append(arg)
                pairs.append((Const(value=field), arg))
            text = Const(value=name.name)
            returned = [("name()0", text), ("toString()0", text)]
            returned += [(k, given[field]) for k, field in returning[count]]
            functions = [
                (key, Function(body=[Return(value=value)])) for key, value in returned
            ]
            for item in body.body if body else ():
                if isinstance(item, Function) and item.name:
                    functions.append((item.name, item))
            pairs += [(Const(value=key), function) for key, function in functions]
            own = {key for key, _ in functions}
            for key in shared:
                if key not in own:
                    pairs.append((Const(value=key), self.one_of(key)))
            if not given:
                nodes.append(Other(items=args))
            nodes.append(Assign(target=name, value=Table(pairs=pairs), declares=True))
        for field, items in values.items():
            # Without knowing the constant it is one of these, chosen at run time.
            one = Index(base=Group(items=items), key=Other())
            nodes.append(Assign(target=Name(name=field), value=one, declares=True))
        names = dict.fromkeys(name.name for name, _, _ in constants)
        everything = [Name(name=name) for name in names]
        nodes += [
            Function(name="values", body=[Return(value=Group(items=everything))]),
            Function(name="valueOf", body=[Return(value=Name(name=frame.name))]),
        ]
        self.enums.add(frame.name)
        return nodes

    @staticmethod
    def one_of(key):
        """A method of an enum. It can return something else for each constant, so what it
        returns counts as chosen at run time."""
        result = Group(items=[Call(func=Name(name=key))])
        return Function(body=[Return(value=Index(base=result, key=Other()))])

    @staticmethod
    def field(node):
        """The field that a node names, as x or this.x."""
        if isinstance(node, Attr) and isinstance(node.base, Name):
            return node.name if node.base.name == "this" else None
        return node.name if isinstance(node, Name) else None

    def getter(self, function):
        body = function.body
        if len(body) == 1 and isinstance(body[0], Return):
            return self.field(body[0].value)
        return None

    def stored(self, maker):
        """The place of the argument that a field gets, if it is only stored. A field or
        a parameter that is changed as well has a value that nobody knows."""
        places = {name: index for index, (name, _) in enumerate(maker.parameters)}
        found, body = {}, maker.body
        if len(body) == 1 and isinstance(body[0], Branch):
            # The first of several constructors with as many parameters.
            body = body[0].paths[0]
        for node in body:
            if isinstance(node, Assign) and isinstance(node.value, Name):
                field, index = self.field(node.target), places.get(node.value.name)
                if field and index is not None:
                    found[field] = index
        changed, waiting = Counter(), [*maker.body]
        while waiting:
            node = waiting.pop()
            if isinstance(node, (Assign, Adjust)):
                changed[self.field(node.target)] += 1
            if isinstance(node, Node):
                waiting += children(node)
        names = [name for name, _ in maker.parameters]
        return {
            field: index
            for field, index in found.items()
            if changed[field] == 1
            and (names[index] == field or not changed[names[index]])
        }

    def finish(self):
        """Connect calls and classes once the whole file is known."""
        known, varargs, fields = {}, {}, set()
        for frames in self.classes.values():
            for frame in frames:
                fields.update(frame.fields)
                known |= frame.methods
                varargs |= frame.varargs
        self.given.methods, self.given.varargs = dict(known), varargs
        self.given.enums = self.enums
        self.called |= self.outside.called
        self.enums = self.enums | self.outside.enums
        if self.enums:
            known.setdefault(("name", 0), "name()0")
            known.setdefault(("toString", 0), "toString()0")
        for call, name, count in self.qualified:
            full = known.get((name, count))
            if full is None and name in varargs and count >= varargs[name][0]:
                full = varargs[name][1]
            func = call.func
            if full is None:
                self.given.asked.add((name, count))
                full = self.elsewhere(func, name, count)
            if full is None:
                if name in SAME_LIST and isinstance(func, Attr):
                    call.func = Name(func.line, func.column, LISTED)
                    call.args = [func.base, *call.args]
                continue
            if isinstance(func, Attr):
                func.name = full
            else:
                func = Either(items=[func, Name(name=full)])
            self.own_call(call, func, full)
        makers = {}
        for name, count, call in self.made:
            if (name, count) not in makers:
                found = (f.find("<init>", count) for f in self.classes[name])
                makers[name, count] = next(filter(None, found), None)
            if full := makers[name, count]:
                self.own_call(call, call.func, full)
        for method, node in self.returns:
            if method.name.partition("#")[0] not in self.called:
                continue
            if method.body == [node] and self.field(node.value) in fields:
                # The core follows this for each object, if it is a plain Return.
                method.body = [Getter(value=node.value)]
            elif isinstance(node.value, (Name, Attr, Either)):
                node.value = Call(func=Name(name=QUIET), args=[node.value])
        self.count = 0
        for frames in [*self.classes.values()]:
            for frame in frames:
                self.choices(frame)
                self.inherit(frame, 0)

    def elsewhere(self, func, name, count):
        """The name of a method of another file, unless a library is asked for it."""
        full = self.outside.find(name, count) if name not in SAME_LIST else None
        base = func.base if full and isinstance(func, Attr) else None
        while isinstance(base, Attr):
            base = base.base
        if isinstance(base, Name) and base.name[:1].isupper():
            return full if base.name in self.near else None
        return full

    def choices(self, frame):
        """A constant that a call in this file gives says more than its type."""
        for function in frame.first.values():
            if function.name in self.called:
                function.parameters = [
                    (name, None if self.is_enum(node) else node)
                    for name, node in function.parameters
                ]

    def is_enum(self, node):
        return isinstance(node, Call) and self.enum_name(node.args[1]) in self.enums

    @staticmethod
    def enum_name(node):
        return node.name if isinstance(node, (Name, Attr)) else None

    def inherit(self, frame, depth):
        """Names that a class takes over from another class of this file."""
        if frame.visible is not None:
            return frame.visible
        frame.visible, frame.inherited = {}, {}
        own = {*frame.fields, *frame.methods.values()}
        own.update(known for _, known in frame.varargs.values())
        for base in frame.supers if depth < MAX_DEPTH else ():
            for other in self.classes[base][:1]:
                for name, owner in self.inherit(other, depth + 1).items():
                    if self.count >= MAX_INHERITED:
                        break
                    if name not in own:
                        frame.inherited.setdefault(name, owner)
                        self.count += 1
        frame.node.body[:0] = [
            Assign(
                target=Name(name=name),
                value=Attr(base=Name(name=base), name=name),
                declares=True,
            )
            for name, base in frame.inherited.items()
        ]
        frame.visible = dict.fromkeys(sorted(own), frame.name) | frame.inherited
        return frame.visible

    # Statements

    def aside(self):
        """Parts of long expressions, which are looked at before the statement."""
        found, self.side = self.side, []
        return found

    def block(self, close):
        """Statements up to a closing brace, which is consumed."""
        body = []
        if self.enter(close):
            while self.at < close:
                start = self.at
                found = self.statement(close)
                body += self.aside()
                body += found
                if self.at == start:
                    self.at += 1
                    self.fail()
        self.depth -= 1
        self.at = min(close + 1, self.size)
        return body

    def statement(self, end):
        text, kind = self.text(), self.kinds[self.at]
        if text == "{":
            return self.braces(end)
        if self.accept(";", end):
            return []
        if kind == "w" and text in STATEMENTS:
            return STATEMENTS[text](self, end)
        if text == "yield" and self.chosen and self.text(self.at + 1) not in YIELDED:
            self.at += 1
            value = self.expression(end)
            self.semicolon(end)
            return [Assign(target=Name(name=self.chosen[-1]), value=value)]
        if self.word(self.at) and self.text(self.at + 1) == ":":
            return self.labelled(end)
        if text in MODIFIERS and text != "default" or text == "@":
            self.modifiers(end)
            if self.at >= end:
                return []
        if self.is_class(self.at):
            return [self.class_(end)]
        start = self.at
        after = self.type_at(start, end)
        if after is not None and after < end and self.word(after):
            following = self.text(after + 1)
            if following == "(":
                # A method inside a method: a closing brace is missing before it.
                self.fail()
                frame = self.frames[-1]
                return self.function(
                    self.texts[after], start, after, after + 1, end, frame
                )
            if following in ("=", ";", ",", "["):
                self.at = after
                return self.declarators(start, after, end)
        node = self.expression(end)
        self.semicolon(end)
        return [node] if node else []

    def labelled(self, end):
        """name: statement. A break or continue further inside can give the name."""
        name = self.text()
        self.at += 2
        loop = self.text()
        body = self.body(end)
        if loop in ("for", "while", "do") and body:
            # What a for loop starts with is around the loop.
            node = body[-1].body[-1] if loop == "for" else body[-1]
            node.label = name
            return body
        return [Block(body=body, always=True, label=name)]

    def semicolon(self, end):
        """The end of a statement, or of the parentheses that hold it."""
        if self.at < end or self.text(end) in ("}", ""):
            self.expect(";", end)

    def body(self, end):
        """The statement below an if or a loop, which may not run."""
        if self.at >= end:
            self.fail()
            return []
        found = []
        if self.enter(end):
            found = self.statement(end)
            found = [*self.aside(), *found]
        self.depth -= 1
        return found

    def condition(self, end):
        """An expression in parentheses that is only looked at."""
        if self.text() != "(" or self.at >= end:
            self.fail()
            return []
        close = self.closing(self.at, end)
        self.at += 1
        node = self.expression(close)
        if self.at < close:
            self.fail()
        self.at = min(close + 1, end)
        return [self.quiet(node)] if node else []

    def _if(self, end):
        self.at += 1
        branch = Branch(first=self.condition(end))
        path, tested = [], branch.first
        while True:
            branch.tests += (self.tests.of(tested[0]) if tested else None,)
            branch.paths.append(path + self.body(end))
            if not self.accept("else", end):
                return [branch]
            if self.text() != "if" or self.at >= end:
                branch.paths.append(self.body(end))
                branch.complete, branch.tests = True, (*branch.tests, ELSE)
                return [branch]
            self.at += 1
            path = tested = self.condition(end)

    def _while(self, end):
        self.at += 1
        endless = self.is_true(self.at + 1, ")")
        body = self.condition(end)
        body += self.body(end)
        return [Block(body=body, scoped=True, loop=True, endless=endless)]

    def _do(self, end):
        self.at += 1
        body, endless = self.body(end), False
        if self.accept("while", end):
            endless = self.is_true(self.at + 1, ")")
            body += self.condition(end)
        self.semicolon(end)
        return [Block(body=body, scoped=True, always=True, loop=True, endless=endless)]

    def is_true(self, index, last):
        return self.text(index) == "true" and self.text(index + 1) == last

    def _for(self, end):
        self.at += 1
        if self.text() != "(" or self.at >= end:
            self.fail()
            return []
        close = self.closing(self.at, end)
        self.at += 1
        self.modifiers(close)
        start = self.at
        after = self.type_at(start, close)
        found, repeated = [], []
        test = None
        if after is not None and self.word(after) and self.text(after + 1) == ":":
            self.at = after + 2
            each = Index(base=self.expression(close))
            repeated.append(
                Assign(
                    target=self.name(after),
                    value=self.typed(each, start, after),
                    declares=True,
                )
            )
        else:
            if (
                after is not None
                and self.word(after)
                and self.text(after + 1) in ("=", ";", ",", "[")
            ):
                self.at = after
                found += self.declarators(start, after, close)
                test = self.at
            while self.at < close:
                start = self.at
                if self.accept(";", close):
                    test = test or self.at
                    continue
                if self.accept(",", close):
                    continue
                node = self.expression(close)
                repeated += [node] if node else []
                self.at += self.at == start
        self.at = min(close + 1, end)
        repeated += self.body(end)
        node = Block(body=repeated, scoped=True, loop=True)
        node.endless = test is not None and (
            self.text(test) == ";" or self.is_true(test, ";")
        )
        found.append(node)
        return [Block(body=found, scoped=True, always=True)]

    def _try(self, end):
        self.at += 1
        found = []
        if self.text() == "(" and self.at < end:
            close = self.closing(self.at, end)
            self.at += 1
            while self.at < close:
                start = self.at
                found += self.statement(close)
                if self.at == start:
                    self.fail()
                    self.at += 1
            self.at = min(close + 1, end)
        body = [*found, *self.braces(end)]
        node = Try(body=[Block(body=body, scoped=True, always=True)])
        while self.at < end and self.text() == "catch":
            self.at += 1
            if self.text() == "(":
                self.at = self.closing(self.at, end) + 1
            else:
                self.fail()
            node.handlers.append(self.braces(end))
        if self.accept("finally", end):
            node.last = self.braces(end)
        return [node]

    def braces(self, end):
        if self.at < end and self.text() == "{":
            close = self.closing(self.at, end)
            self.at += 1
            return [Block(body=self.block(close), scoped=True, always=True)]
        self.fail()
        return []

    def _synchronized(self, end):
        self.at += 1
        return [*self.condition(end), *self.braces(end)]

    def _return(self, end):
        self.at += 1
        value = None if self.text() == ";" else self.expression(end)
        self.semicolon(end)
        node = Return(value=value)
        if self.method is not None:
            self.returns.append((self.method, node))
        return [node]

    def _throw(self, end):
        self.at += 1
        node = self.expression(end)
        self.semicolon(end)
        return [Other(items=[node] if node else []), Exit()]

    def _jump(self, end):
        node = Exit(loop=True, again=self.text() == "continue")
        self.at += 1
        if self.word(self.at) and self.at < end:
            node.label = self.text()
            self.at += 1
        self.semicolon(end)
        return [node]

    def _assert(self, end):
        self.at += 1
        found = []
        while self.at < end:
            node = self.expression(end)
            found += [self.quiet(node)] if node else []
            if not self.accept(":", end):
                break
        self.semicolon(end)
        return found

    def _switch(self, end):
        """A switch as a statement. A result of its cases is not used."""
        node = self.postfix(end)
        self.accept(";", end)
        return [node.items[0]] if isinstance(node, Either) else [node]

    def switch(self, end):
        self.at += 1
        self.count += 1
        name = f"$.chosen{self.count}"
        found = [Assign(target=Name(name=name), declares=True)]
        branch = Branch(first=self.condition(end))
        found.append(Block(body=[branch], scoped=True, always=True, leaves=True))
        whole = Either(items=[Block(body=found, always=True), Name(name=name)])
        if self.text() != "{" or self.at >= end:
            self.fail()
            return whole
        close = self.closing(self.at, end)
        self.at += 1
        self.chosen.append(name)
        paths, on = [], next(iter(branch.first), None)
        on = on.items[0] if isinstance(on, Other) and on.quiet else on
        if self.enter(close):
            body = []
            while self.at < close:
                start = self.at
                if self.text() in ("case", "default"):
                    last = self.is_default(close)
                    branch.complete |= last
                    body, first = [], self.at + 1
                    arrow = self.label(close, body)
                    test = ELSE if last else self.meant(on, first, self.at - 1)
                    paths.append((body, arrow, test))
                    if arrow and self.text() not in ("{", "throw"):
                        value = self.expression(close)
                        self.semicolon(close)
                        body.append(Assign(target=Name(name=name), value=value))
                else:
                    more = self.statement(close)
                    body += [*self.aside(), *more]
                if self.at == start:
                    self.fail()
                    self.at += 1
        self.depth -= 1
        self.chosen.pop()
        branch.paths, branch.tests = self.fall_through(paths)
        self.at = min(close + 1, end)
        return whole

    def is_default(self, end):
        """Does this label also stand for every other value?"""
        at = self.at
        if self.text(at) == "case" and self.text(at + 1) == "null":
            at += 3
        return at < end and self.text(at) == "default"

    @staticmethod
    def fall_through(paths):
        """What runs in each case, with the cases below it until one ends."""
        found, following, tests = [], [], []
        for body, arrow, test in reversed(paths):
            last = body
            while last and isinstance(last[-1], Block) and last[-1].always:
                last = last[-1].body
            if arrow or last and isinstance(last[-1], (Exit, Return)):
                following = []
            if body or not following:
                following = [body, *following][:MAX_FALLS]
                found.append([node for part in following for node in part])
                tests.append([])
            tests[-1].append(test)
        known = (ELSE if ELSE in some else ("or", some) for some in reversed(tests))
        return found[::-1], tuple(known)

    def meant(self, on, start, end):
        """What has to hold for "case A, B": plain values, or constants of an enum."""
        found = []
        for index in range(start, end, 2) if on else ():
            kind, after = self.kinds[index], self.text(index + 1)
            if after not in (",", "->", ":") or not (kind in "sn" or self.word(index)):
                return None
            if kind in "sn":
                value = Const(value=self.tokens.values[index])
                found.append(self.tests.pair("==", on, value))
            else:
                found.append(("case", on, Name(name=self.texts[index])))
        return ("or", found) if found else None

    def label(self, end, body):
        """Skip "case x, y ->". Return whether an arrow follows, not a colon."""
        self.at += 1
        start = self.at
        after = self.type_at(start, end)
        if after is not None and self.word(after) and self.text(after) != "when":
            node = self.typed(None, start, after)
            body.append(Assign(target=self.name(after), value=node, declares=True))
        while self.at < end:
            text = self.text()
            self.at += 1
            if text in ("->", ":"):
                return text == "->"
            if text in ("(", "[", "{"):
                self.at = self.closing(self.at - 1, end) + 1
        self.fail()
        return False

    # Expressions

    def expression(self, end):
        """Read one expression. None if there is none, and then nothing is consumed."""
        if self.at >= end:
            self.fail()
            return None
        node = self.choice(end) if self.enter(end) else None
        self.depth -= 1
        return node

    def is_lambda(self, index, end):
        if self.text(index) == "(" and index < end:
            return self.text(self.close.get(index, end) + 1) == "->"
        return (
            self.text(index + 1) == "->"
            and self.kinds[index] == "w"
            and (self.word(index) or self.texts[index] == "_")
        )

    def choice(self, end):
        """Assignments, conditional expressions and functions."""
        found = []
        while True:
            node = self.function_value(end) or self.binary(end)
            if node is None or self.at >= end or self.text() != "?":
                break
            self.at += 1
            found.append(self.quiet(node))
            chosen = self.expression(end)
            found += [chosen] if chosen else []
            self.expect(":", end)
            if self.at >= end:
                node = None
                break
        if found:
            return Either(items=[*found, node] if node else found)
        if node is None or self.at >= end:
            return node
        place, text = self.at, self.text()
        if text == "=":
            self.at += 1
            return Assign(*self.place(place), node, self.value(end))
        sign, size = self.operator(end)
        if sign in ASSIGNMENTS:
            self.at += size
            value = self.expression(end)
            if sign == "+=" and isinstance(node, Name) and value:
                value = Call(func=Name(name=CONCAT), args=[node, value])
                return Assign(*self.place(place), node, value)
            return Adjust(*self.place(place), node, sign[:-1], value)
        return node

    def operator(self, end):
        """The operator that starts here and how many tokens it has."""
        text = self.text()
        if text != ">" or self.at >= end:
            return text, 1
        starts, size = self.tokens.starts, 1
        while (
            size < 4
            and self.at + size < end
            and starts[self.at + size] == starts[self.at] + size
            and self.texts[self.at + size] in (">", ">=")
        ):
            text += self.texts[self.at + size]
            size += 1
            if text[-1] == "=":
                break
        return text, size

    def function_value(self, end):
        """x -> value, or (x, y) -> { statements }"""
        if not self.is_lambda(self.at, end):
            return None
        place = self.place(self.at)
        if self.text() == "(":
            close = self.closing(self.at, end)
            if self.text(self.at + 2) in (",", ")") and self.at + 1 < close:
                names = self.texts[self.at + 1 : close : 2]
                parameters = [(name, None) for name in names]
                self.at = close + 1
            else:
                parameters, _ = self.parameters(self.at, end)
        else:
            parameters = [(self.text(), None)]
            self.at += 1
        self.at += 1
        method, self.method = self.method, None
        if self.text() == "{" and self.at < end:
            close = self.closing(self.at, end)
            self.at += 1
            body = self.block(close)
        else:
            body = [Return(value=self.expression(end))]
        self.method = method
        return Function(*place, None, parameters, body)

    def binary(self, end):
        """Values between operators, all at one level first."""
        start = self.at
        node = self.unary(end)
        if node is None:
            return None
        items, signs = [node], []
        while self.at < end:
            sign, size = self.operator(end)
            if sign not in BINARY:
                break
            self.at += size
            if sign == "instanceof":
                self.modifiers(end)
                first = self.at
                after = self.type_at(first, end)
                if after is None:
                    self.fail()
                    break
                self.at = after
                if self.text() == "(" and after < end:
                    self.at = self.closing(after, end) + 1
                elif after < end and self.word(after):
                    value = self.typed(items[-1], first, after)
                    items[-1] = Assign(
                        target=self.name(after), value=value, declares=True
                    )
                    self.at += 1
                signs.append(sign)
                continue
            node = self.unary(end)
            if node is None:
                break
            items.append(node)
            signs.append(sign)
        return self.combined(start, items, signs) if signs else items[0]

    def combined(self, start, items, signs):
        """Text and small numbers are put together. The rest is only looked at."""
        place = self.place(start)
        kinds = set(signs)
        if kinds == {"+"}:
            return Call(func=Name(name=CONCAT), args=items)
        if kinds in ({"<<"}, {"*"}, {"-"}):
            return Join(*place, signs[0], items)
        if kinds == {"+", "*"}:
            parts = [[items[0]]]
            for sign, item in zip(signs, items[1:], strict=True):
                if sign == "*":
                    parts[-1].append(item)
                else:
                    parts.append([item])
            terms = [
                Join(operator="*", items=part) if len(part) > 1 else part[0]
                for part in parts
            ]
            return Call(func=Name(name=CONCAT), args=terms)
        found = Other(items=[self.quiet(item) for item in items])
        return self.tests.add(found, self.tests.flat(signs, items))

    def cast(self, end):
        """The type in parentheses before a value: its first and last place."""
        close = self.close.get(self.at, end)
        if close + 1 >= end:
            return None
        after = self.type_at(self.at + 1, close)
        first = after
        while after is not None and after < close and self.texts[after] == "&":
            after = self.type_at(after + 1, close)
        if after != close:
            return None
        following, kind = self.text(close + 1), self.kinds[close + 1]
        basic = self.texts[first - 1] in PRIMITIVES
        if (
            kind in "sn"
            or kind == "w"
            and following != "instanceof"
            or following in ("(", "!", "~")
            or basic
            and following in ("+", "-", "++", "--")
        ):
            return self.at + 1, first
        return None

    def unary(self, end):
        casts, marks, changes = [], [], False
        node = None
        while self.at < end:
            text = self.text()
            if self.kinds[self.at] == "o" and text in ("+", "-", "!", "~", "++", "--"):
                marks.append(text)
                changes = text in ("++", "--")
                self.at += 1
            elif text == "(" and not self.is_lambda(self.at, end):
                cast = self.cast(end)
                if cast is None:
                    break
                casts.append(cast)
                self.at = self.close[self.at] + 1
            else:
                break
        if self.at < end:
            node = self.function_value(end) if casts else None
            node = node or self.postfix(end)
        if node is None:
            self.fail()
            return None
        if marks:
            test = self.tests.of(node) if marks == ["!"] else None
            node = Adjust(target=node) if changes else node
            found = Other(items=[self.quiet(node)])
            return self.tests.add(found, test and ("not", test))
        return self.typed(node, *casts[0]) if casts else node

    def primary(self, end):
        """The start of an expression, or None."""
        index, text = self.at, self.text()
        kind = self.kinds[index]
        if kind in "sn":
            self.at += 1
            return Const(*self.place(index), self.tokens.values[index])
        if text == "(":
            close = self.closing(index, end)
            self.at += 1
            node = self.expression(close)
            if self.at < close:
                self.fail()
            self.at = min(close + 1, end)
            return node or Other()
        if text == "{":
            return self.group(end)
        if kind != "w":
            return None
        if text == "new":
            return self.creation(end)
        if text == "switch":
            return self.switch(end)
        if text in ("true", "false", "null"):
            self.at += 1
            value = None if text == "null" else text == "true"
            return Const(*self.place(index), value)
        if text in ("this", "super"):
            self.at += 1
            if self.text() == "(" and self.at < end:
                frame, func = self.frames[-1], self.name(index, text)
                call = Call(*self.place(index), func, self.arguments(end))
                for name in [frame.name] if text == "this" else frame.supers[:1]:
                    self.made.append((name, len(call.args), call))
                return call
            return self.name(index, "this")
        if self.word(index) or text in PRIMITIVES:
            # A type with [] or <> before .class or ::new, not a value.
            if self.text(index + 1) in ("[", "<") or text in PRIMITIVES:
                after = self.type_at(index, end)
                if after is not None and self.text(after) in ("::", "."):
                    self.at = after
                    if text in PRIMITIVES or self.texts[after - 1] == "]":
                        self.at = min(after + 2, end)
                        return Other()
                    return self.type_name(index, after)[0]
        if not self.word(index):
            return None
        self.at += 1
        if self.text() == "(" and self.at < end:
            return self.called_with(index, self.name(index), end)
        return self.name(index)

    def called_with(self, start, func, end):
        """A call. Its place is the start of the whole expression."""
        args = self.arguments(end)
        if func.name in COMPARISONS:
            args = [self.quiet(arg) for arg in args]
        call = Call(*self.place(start), func, args)
        entry = call, func.name, len(call.args)
        if isinstance(func, Name):
            self.frames[-1].pending.append(entry)
        else:
            self.qualified.append(entry)
        return call

    def arguments(self, end):
        close = self.closing(self.at, end)
        self.at += 1
        found = []
        while self.at < close:
            start = self.at
            node = self.expression(close)
            found.append(node or Other())
            if self.at < close:
                if not self.accept(",", close):
                    self.fail()
                    self.at += self.at == start
                elif self.at == close:
                    self.fail()
        self.at = min(close + 1, end)
        return found

    def creation(self, end):
        """new T(...), new T(...) { members } or new T[] { values }"""
        start = self.at
        self.at = self.skip_annotations(self.at + 1, end)
        if self.text() == "<":
            self.at = self.angle.get(self.at, self.at) + 1
        first = index = self.at
        while index < end and (self.word(index) or self.texts[index] in PRIMITIVES):
            index += 1
            if self.text(index) == "<" and index < end:
                index = self.angle.get(index, index) + 1
            if self.text(index) != "." or index >= end:
                break
            index = self.skip_annotations(index + 1, end)
        node, last = self.type_name(first, index)
        self.at = index
        if self.at >= end or index == first:
            self.fail()
            return Other()
        if self.text() in ("[", "@"):
            sizes = []
            self.at = self.skip_annotations(self.at, end)
            while self.text() == "[" and self.at < end:
                close = self.closing(self.at, end)
                self.at += 1
                if self.at < close:
                    sizes.append(self.expression(close) or Other())
                self.at = min(close + 1, end)
            if self.text() == "{" and self.at < end:
                return self.group(end)
            return Other(items=[self.quiet(size) for size in sizes])
        if self.text() != "(":
            self.fail()
            return Other()
        call = Call(*self.place(start), node, self.arguments(end))
        if last in self.declared:
            self.made.append((last, len(call.args), call))
        if self.text() == "{" and self.at < end:
            close = self.closing(self.at, end)
            inner = Class(*self.place(self.at), None, [])
            frame = Frame(None)
            frame.supers = [last] if last in self.declared else []
            inner.bases = [Name(name=base) for base in frame.supers]
            self.at += 1
            self.class_body(inner, frame, close)
            self.classes[None].append(frame)
            self.at = min(close + 1, end)
            return Either(items=[call, Block(body=[inner], always=True)])
        return call

    def postfix(self, end):
        """A value followed by names, calls, places in arrays and ++."""
        start, links = self.at, 0
        node = self.primary(end)
        while node is not None and self.at < end:
            text = self.text()
            links += 1
            if links > MAX_CHAIN:
                self.side.append(self.quiet(node))
                node, links = Other(), 0
            if text == ".":
                self.at += 1
                if self.text() == "<":
                    self.at = self.angle.get(self.at, self.at) + 1
                index, name = self.at, self.text()
                if index >= end or self.kinds[index] != "w":
                    self.fail()
                    break
                if name == "new":
                    node = Either(items=[self.quiet(node), self.creation(end)])
                    continue
                self.at += 1
                if name == "class":
                    node = Other()
                elif name in ("this", "super"):
                    continue
                elif name in KEYWORDS:
                    self.fail()
                elif self.text() == "(" and self.at < end:
                    func = Attr(*self.place(start), node, name)
                    node = self.called_with(start, func, end)
                else:
                    node = Attr(*self.place(start), node, name)
            elif text == "[":
                close = self.closing(self.at, end)
                self.at += 1
                key = self.expression(close) or Other()
                self.at = min(close + 1, end)
                node = Index(*self.place(start), node, key)
            elif text == "::":
                self.at += 1
                if self.text() == "<":
                    self.at = self.angle.get(self.at, self.at) + 1
                if self.text() != "new":
                    if not self.word(self.at):
                        self.fail()
                        break
                    node = Attr(*self.place(start), node, self.text())
                    node = Call(*self.place(start), Name(name=HANDED), [node])
                self.at += 1
            elif text == "<" and self.text(self.angle.get(self.at, end) + 1) == "::":
                self.at = self.angle[self.at] + 1
            elif text in ("++", "--"):
                self.at += 1
                node = Adjust(target=node, after=True)
            else:
                break
        return node


STATEMENTS = {
    "if": Reader._if,
    "while": Reader._while,
    "do": Reader._do,
    "for": Reader._for,
    "try": Reader._try,
    "synchronized": Reader._synchronized,
    "return": Reader._return,
    "throw": Reader._throw,
    "break": Reader._jump,
    "continue": Reader._jump,
    "assert": Reader._assert,
    "switch": Reader._switch,
}
YIELDED = ASSIGNMENTS | {"=", "++", "--", ".", "[", ")", ";", ",", "?", "->"}


def read(content, packages, known, outside=None, start=0):
    """Return the nodes of one file, its reader, and why part of it was left out, or
    None.

    packages says which names of a library stand below which other name, so that an
    import with a star can be resolved. known holds the types whose objects matter.
    """
    tokens = Tokens(decode(content))
    reader = Reader(tokens, packages, known, outside, start)
    nodes = reader.unit()
    reader.finish()
    problem = NESTED if reader.nested else BROKEN if reader.broken else None
    return nodes, reader, problem or (COMPLEX if reader.cut else None)
