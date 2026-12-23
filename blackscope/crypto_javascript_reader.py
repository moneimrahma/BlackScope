"""Turn the tokens of JavaScript and TypeScript into the nodes of crypto_flow.

This is not a compiler. Types are skipped, unknown syntax is stepped over, and what
follows is still read. Function bodies are read later, so that code with many callbacks
does not become a deep recursion.
"""

from bisect import bisect_left
from dataclasses import dataclass, field

from .crypto_analysis import BROKEN, NESTED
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
    Export,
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
    Typed,
)
from .crypto_javascript_tokens import KINDS, NUMBER, PATTERN, TEXT

STRING, DIGITS, REGULAR = KINDS[TEXT], KINDS[NUMBER], KINDS[PATTERN]
MAX_LOOKS = 1_000_000  # tokens looked at for the : of a conditional expression
MAX_DEPTH = 120  # expressions and statements inside each other
MAX_HEIGHT = 200  # nodes below a node, such as the calls of one long chain
MAX_FUNCTIONS = 60  # functions inside each other
MAX_CASES = 32  # cases of a switch that run into each other
MAX_LAST = 3  # finally inside finally: each is read again for every way to it
LEVELS = (
    ("**",),
    ("*", "/", "%"),
    ("+", "-"),
    ("<<", ">>", ">>>"),
    ("<", ">", "<=", ">=", "in", "instanceof"),
    ("==", "!=", "===", "!=="),
    ("&", "^", "|"),
    ("&&",),
    ("||", "??"),
)
LEVEL = {mark: level for level, marks in enumerate(LEVELS) for mark in marks}
JOINS = ("+", "*", "<<", "-")
SETS = frozenset(
    "= += -= *= /= %= **= <<= >>= >>>= &= |= ^= &&= ||= ??=".split(),
)
CHANGES = SETS - {"=", "+=", "&&=", "||=", "??="}
AFTER_NAME = SETS | {".", "?.", ":", ",", ")"}
DECLARED = frozenset(
    ("function", "class", "async", "abstract", "interface", "@", "enum")
)
ENDS = frozenset((";", "}", ")", "]"))
PREFIXES = frozenset(("!", "~", "+", "-", "++", "--", "typeof", "void", "delete"))
VALUES = {"null": None, "undefined": None, "true": True, "false": False}
MODIFIERS = frozenset(
    "static async get set public private protected readonly abstract override "
    "declare accessor *".split()
)
TYPE_WORDS = frozenset(
    ("keyof", "typeof", "readonly", "unique", "infer", "asserts", "abstract", "new")
)
PLAIN = frozenset(
    "any bigint boolean never null number object string symbol undefined unknown "
    "void true false".split()
)
# A bracket behind these belongs to a type or a statement.
NO_CALL = TYPE_WORDS | frozenset(
    "import extends is as satisfies in of if for while switch catch with function "
    "return case async await".split()
)
OPENERS = ("(", "[", "{", "`", "<jsx", "${")


@dataclass(slots=True, eq=False)
class TypeImport(Node):
    """A name that is imported as a type only. That is no use of the library."""

    name: str = ""
    target: str = ""
    full: str = ""


@dataclass(slots=True, eq=False)
class Known(Node):
    """Names of var declarations in inner blocks. The whole function knows them."""

    names: list = field(default_factory=list)


def is_name(what):
    """Names start with a letter, $, _ or #. The kinds of other tokens have a space."""
    return what[:1].isalpha() and what[-1] != " " or what[:1] in ("$", "_", "#")


def leaves(body):
    """Whether the last statement always goes somewhere else."""
    while body and isinstance(body[-1], Block) and body[-1].always:
        body = body[-1].body
    return bool(body) and isinstance(body[-1], (Exit, Return))


def named(target):
    """The names that an assignment sets."""
    if isinstance(target, Name):
        return [target.name]
    if isinstance(target, Assign):
        return named(target.target)
    items = target.items if isinstance(target, Group) else ()
    if isinstance(target, Table):
        items = [item for _, item in target.pairs]
    return [name for item in items for name in named(item)]


def declared(node):
    """The names that a statement declares."""
    if isinstance(node, Class):
        return [node.name] if node.name else []
    if isinstance(node, Other):
        return [name for item in node.items for name in declared(item)]
    return named(node) if isinstance(node, Assign) and node.declares else []


class Reader:
    """start is added to every line number."""

    def __init__(self, tokens, start=0):
        self.tokens, self.start = tokens, start
        self.what = [*tokens.what, "", "", ""]
        self.values, self.match = tokens.values, tokens.match
        self.fresh = [*tokens.fresh, True, True, True]
        self.typed, self.angles = tokens.typed, tokens.angles
        self.size = len(tokens.what)
        self.i = 0
        self.depth = self.height = self.level = 0
        self.chosen = False  # between ? and : of a conditional expression
        self.looks = MAX_LOOKS
        self.calls = None  # brackets with the arguments of a call
        self.later, self.spilled, self.hoisted = [], [], []
        self.unclear = self.nested = False
        self.made = 0  # compound assignments, such as +=
        self.inside, self.wide = 0, []  # inner blocks, and the var names in them
        self.tests = Tests()
        self.cases = {}  # case and default by id: the node, whether it is default
        self.labels = {}  # of several labels for one statement, the last stands for all
        self.last = 0  # finally blocks around this place
        self.flat = False  # whether last statements stand behind their try
        self.heritage = 0, -1  # where the last class header was looked for

    def read(self):
        body = self.function_block(self.size)
        while self.later:
            function, start, end, self.level = self.later.pop()
            self.i, self.depth, self.chosen = start, 0, False
            function.body += self.function_block(end)
        return body

    def function_block(self, end):
        self.inside, self.wide = 0, []
        body = self.block(end)
        return [Known(names=self.wide), *body] if self.wide else body

    def problem(self):
        if self.nested:
            return NESTED
        return BROKEN if self.unclear or self.tokens.broken else None

    # Helpers

    def at(self, index):
        line, column = self.tokens.place(index)
        return line + self.start, column

    def skip(self, index=None):
        """The position behind a token, or behind a whole bracket."""
        index = self.i if index is None else index
        if self.what[index] in OPENERS:
            return self.match.get(index, index) + 1
        return index + 1

    def low(self, node, height):
        """Note how high a node is. One that is too high is read on its own."""
        self.height = height
        if height > MAX_HEIGHT:
            self.nested = True
            self.spilled.append(node)
            self.height = 0
            return Other()
        return node

    def other(self, items, height):
        items = [item for item in items if item is not None]
        return self.low(Other(items=items), height + 1)

    def rest(self, end, items):
        """Read what is left before a closing bracket and stand behind the bracket."""
        height = self.height
        while self.i < end:
            if self.what[self.i] not in (",", ";"):
                self.unclear = True
            before = self.i
            items.append(self.assign(end))
            height = max(height, self.height)
            if self.i == before:
                self.i = min(self.skip(), end)
        self.i = min(end + 1, self.size)
        self.height = height
        return items

    # Statements

    def block(self, end):
        """Statements up to end. Functions come first, as they are known everywhere."""
        outer, self.hoisted = self.hoisted, []
        spilled, self.spilled = self.spilled, []
        body, height = [], 0
        while self.i < end:
            before = self.i
            node = self.statement(end)
            height = max(height, self.height)
            if self.spilled:
                body += self.spilled
                self.spilled = []
                height = MAX_HEIGHT
            if node is not None:
                body.append(node)
            if self.i <= before:
                if self.what[before] not in ("}", ")", "]"):
                    self.unclear = True
                self.i = min(self.skip(before), end)
        self.i = max(self.i, end)
        body = self.hoisted + body
        self.hoisted, self.spilled = outer, spilled
        self.height = height
        return body

    def scope(self, body):
        return self.low(Block(body=body, scoped=True, always=True), self.height + 1)

    def statement(self, end):
        self.depth += 1
        try:
            if self.depth > MAX_DEPTH:
                self.nested = True
                self.i = min(self.skip(), end)
                self.height = 0
                return None
            node = self._statement(end)
            if self.i < end and self.what[self.i] == ";":
                self.i += 1
            return node
        finally:
            self.depth -= 1

    def _statement(self, end):
        self.height = 0
        i, what = self.i, self.what
        word, after = what[i], what[i + 1]
        if word == ";":
            self.i += 1
            return None
        if word == "{":
            return self.braces()
        method = STATEMENTS.get(word)
        if method and (after not in AFTER_NAME or word in ("export", "default")):
            node = getattr(self, method.__name__)(end)
            if node is not NotImplemented:
                return node
        if after == ":" and is_name(word):
            return self.labelled(end)
        node = self.expression(end)
        if self.i < end and not self.fresh[self.i] and what[self.i] not in ENDS:
            self.unclear = True
        return self.maybe(node)

    def labelled(self, end):
        what, names = self.what, []
        while self.i < end and what[self.i + 1] == ":" and is_name(what[self.i]):
            names.append(what[self.i])
            self.i += 2
        if self.i >= end:
            return None
        self.labels.update(dict.fromkeys(names, names[-1]))
        loops = what[self.i] in ("for", "while", "do")
        node = self.statement(end)
        if node is None:
            return None
        for block in (node, *node.body[-1:]) if loops and hasattr(node, "body") else ():
            if isinstance(block, Block) and block.loop:
                block.label = names[-1]
                return node
        node = Block(body=[node], always=True, label=names[-1])
        return self.low(node, self.height + 1)

    @staticmethod
    def maybe(node):
        """a && b, a || b and a ? b : c as statements: not every part runs."""
        if not isinstance(node, Either):
            return node
        first, *rest = node.items
        tested = isinstance(first, Other) and first.quiet
        if not rest or isinstance(first, Other) and not tested:
            return node
        if not tested:
            return Branch(first=[first], paths=[rest])
        paths = [[item] for item in rest]
        return Branch(first=[first], paths=paths, complete=len(rest) > 1)

    def braces(self):
        end = self.match[self.i]
        self.i += 1
        self.inside += 1
        body = self.block(end)
        self.inside -= 1
        self.i = min(end + 1, self.size)
        return self.scope(body)

    def _export(self, end):
        self.i += 1
        what = self.what
        if what[self.i] == "default":
            self.i += 1
            if what[self.i] in DECLARED:
                return self.statement(end)
            return self.expression(end)
        elif what[self.i] == "type" and what[self.i + 1] in ("{", "*"):
            self.i += 1
        if what[self.i] in ("*", "{"):
            # Names that are passed on. "export {a} from 'b'" uses nothing.
            self.i = self.skip()
            while self.i < end and not self.fresh[self.i] and what[self.i] != ";":
                self.i = self.skip()
            return None
        if what[self.i] == "=":
            self.i += 1
            return self.expression(end)
        if what[self.i] == "as":  # export as namespace X
            self.i = min(self.i + 3, end)
            return None
        return self.statement(end)

    def _import(self, end):
        what, start = self.what, self.i
        if what[start + 1] in ("(", "."):
            return NotImplemented
        place = self.at(start)
        self.i += 1
        types = what[self.i] == "type" and what[self.i + 1] not in ("from", ",", "=")
        kinds = []
        if types or what[self.i] in ("defer", "source") and what[self.i + 1] != "from":
            self.i += 1
        if what[self.i + 1] == "=" and is_name(what[self.i]):
            # TypeScript: import x = require("y"), or a short name for a.b
            target = Name(*self.at(self.i), what[self.i])
            self.i += 2
            value = self.assign(end)
            return self.set(target, value, declares=True)
        names, braces = [], False
        while self.i < end and what[self.i] not in (STRING, ";"):
            word = what[self.i]
            if word == "{":
                names += self.imported(self.i + 1, self.match[self.i], kinds)
                braces = True
            elif word == "*" and what[self.i + 1] == "as":
                names.append((what[self.i + 2], ""))
                self.i += 2
            elif is_name(word) and word != "from":
                names.append((word, ".default"))
            elif word == "from" and what[self.i + 1] in ("from", ","):
                names.append((word, ".default"))
            self.i = self.skip()
        module = self.values[self.i] if what[self.i] == STRING else None
        self.i += 1
        if what[self.i] in ("with", "assert") and what[self.i + 1] == "{":
            self.i = self.skip(self.i + 1)
        if types:
            kinds, names = names + kinds, []
        if module is None:
            return None
        # A type alone is no use of a library, but says what a value is.
        items = [TypeImport(*place, name, module + t, module) for name, t in kinds]
        if not names and not braces and not types:
            return Import(*place, "import of " + module, module, module)
        items += [Import(*place, n, module + t, module) for n, t in names]
        return Block(body=items, always=True) if items else None

    def imported(self, i, end, kinds):
        """The names in the braces of an import, with what they stand for."""
        what, names = self.what, []
        while i < end:
            first = i
            while i < end and what[i] != ",":
                i += 1
            part = what[first:i]
            i += 1
            if not part:
                continue
            if part[0] == "type" and part[1:] and part[1] != "as":
                kinds.append((part[-1], f".{part[1]}"))
                continue
            known = self.values[first] if part[0] == STRING else part[0]
            names.append((part[-1], f".{known}"))
        return names

    def declares(self):
        """Whether variables follow, or let and using are names themselves."""
        word, after = self.what[self.i], self.what[self.i + 1]
        if word == "using" and self.fresh[self.i + 1]:
            return False
        named = is_name(after) and after not in ("in", "instanceof")
        return named or word != "using" and after in ("{", "[")

    def _variables(self, end):
        what = self.what
        if what[self.i] == "const" and what[self.i + 1] == "enum":
            self.i += 1
            return self._enum(end)
        if not self.declares():
            return NotImplemented
        wide = what[self.i] == "var"
        self.i += 1
        return self.declared(end, wide=wide)

    def widen(self, node):
        """A var in an inner block belongs to the whole function."""
        waiting = [node.target] if isinstance(node, Assign) else []
        if waiting:
            node.declares = False
        while waiting:
            target = waiting.pop()
            if isinstance(target, Name):
                self.wide.append(target.name)
            elif isinstance(target, Assign):
                waiting.append(target.target)
            elif isinstance(target, Table):
                waiting += [item for _, item in target.pairs]
            elif isinstance(target, Group):
                waiting += target.items

    def declared(self, end, each=False, wide=False):
        """The variables behind const, let or var. each: in the head of a loop."""
        what, items, height = self.what, [], 0
        while self.i < end:
            target, more = self.pattern(end)
            height = max(height, self.height)
            if what[self.i] == "!":
                self.i += 1
            kind = self.annotation(end)
            if each and what[self.i] in ("of", "in"):
                self.i += 1
                value = Index(base=self.expression(end))
                items.append(self.set(target, value, declares=True))
            elif what[self.i] == "=":
                self.i += 1
                value = self.assign(end)
                if kind:
                    value = Typed(value=value, type=kind)
                items.append(self.set(target, value, declares=True))
            elif wide and not each and not kind:
                # "var x;" changes nothing if the function knows x already.
                self.widen(Assign(target=target))
            elif target is not None and not each:
                value = Typed(type=kind) if kind else None
                items.append(self.set(target, value, declares=True))
            height = max(height, self.height)
            items += more
            if wide and self.inside:
                for item in items:
                    self.widen(item)
            if what[self.i] != ",":
                break
            self.i += 1
        self.height = height
        return items[0] if len(items) == 1 else self.other(items, height)

    def set(self, target, value, *, declares=False):
        node = Assign(*self.where(target), self.target(target), value, declares)
        return self.low(node, self.height + 1)

    @staticmethod
    def where(node):
        return (node.line, node.column) if node is not None else (0, 0)

    def target(self, node):
        """What an assignment can fill. Anything else is looked at only."""
        if isinstance(node, Index) and isinstance(node.key, Const):
            if isinstance(node.key.value, str):
                return Attr(node.line, node.column, node.base, node.key.value)
        if isinstance(node, Table):
            pairs = []
            for name, value in node.pairs:
                if name is None:
                    pairs.append((None, self.target(value)))
                elif isinstance(name, Const) and isinstance(name.value, str):
                    item = self.target(value)
                    if isinstance(value, Assign):
                        # {name: item = default}
                        item = Assign(value.line, value.column, item, value.value)
                    pairs.append((name, item))
            return Table(node.line, node.column, pairs)
        if isinstance(node, Group):
            items = [self.target(item) for item in node.items]
            return Group(node.line, node.column, items)
        if isinstance(node, Assign):
            return self.target(node.target)
        return node

    def pattern(self, end):
        """A name, or names in {} or []. Return it and the assignments of defaults."""
        self.depth += 1
        try:
            return self._pattern(end)
        finally:
            self.depth -= 1

    def _pattern(self, end):
        what, start = self.what, self.i
        place = self.at(start)
        self.height = 0
        if self.depth > MAX_DEPTH:
            self.nested = True
            self.i = min(self.skip(), end)
            return None, []
        if what[start] not in ("{", "["):
            if not is_name(what[start]):
                return None, []
            self.i += 1
            return Name(*place, what[start]), []
        close, more, found, height = self.match[start], [], [], 0
        self.i += 1
        while self.i < close:
            before = self.i
            if what[before] == ",":
                if what[start] == "[" and what[before - 1] in (",", "["):
                    found.append(None)
                self.i += 1
                continue
            name = None
            if what[before] == "...":
                self.i += 1
                target, extra = self.pattern(close)
                name = Other()
            elif what[start] == "[":
                target, extra = self.pattern(close)
            else:
                name = self.key(close)
                if what[self.i] == ":":
                    self.i += 1
                    target, extra = self.pattern(close)
                else:
                    target, extra = Name(*self.at(before), what[before]), []
            height = max(height, self.height)
            more += extra
            if what[before] == "[" and what[start] == "{":
                more.append(name)
            if what[self.i] == "=":
                self.i += 1
                default = self.assign(close)
                height = max(height, self.height + 1)
                if isinstance(name, Const) and isinstance(name.value, str) and target:
                    target = Assign(*self.where(target), target, default)
                elif isinstance(target, Name):
                    again = Name(target.line, target.column, target.name)
                    value = Either(items=[again, default])
                    more.append(Assign(*self.where(target), target, value, True))
                else:
                    more.append(default)
            if what[start] == "[":
                found.append(None if name else target)
            elif isinstance(name, Const) and isinstance(name.value, str):
                found.append((name, target))
            elif what[before] == "...":
                found.append((None, target))
            elif target is not None:
                more.insert(0, Assign(*self.where(target), target, None, True))
            if self.i == before:
                self.unclear = True
                self.i = self.skip()
        self.i = min(close + 1, self.size)
        self.height = height + 2
        shape = Table if what[start] == "{" else Group
        return shape(*place, found), more

    def _function_statement(self, end):
        start = self.i
        if self.what[start] == "async":
            if self.what[start + 1] != "function" or self.fresh[start + 1]:
                return NotImplemented
            self.i += 1
        node = self.function(start, end)
        if node.name is None:
            return self.chain(node, start, end)
        self.hoisted.append(node)
        return None

    def _class_statement(self, end):
        if self.what[self.i] == "abstract":
            if self.what[self.i + 1] != "class":
                return NotImplemented
            self.i += 1
        return self.class_(end)

    def _enum(self, end):
        what = self.what
        if not self.typed or not is_name(what[self.i + 1]) or what[self.i + 2] != "{":
            return NotImplemented
        target = Name(*self.at(self.i + 1), what[self.i + 1])
        self.i += 2
        close, start, pairs, height = self.match[self.i], self.i, [], 0
        self.i += 1
        while self.i < close:
            before = self.i
            key = self.key(close)
            if what[self.i] == "=":
                self.i += 1
                pairs.append((key, self.assign(close)))
                height = max(height, self.height)
            if what[self.i] == ",":
                self.i += 1
            if self.i == before:
                self.unclear = True
                self.i = self.skip()
        self.i = min(close + 1, self.size)
        self.height = height + 1
        return self.set(target, Table(*self.at(start), pairs), declares=True)

    def _type_statement(self, end):
        """interface X {}, type X = ..., and declarations without a value."""
        what, i = self.what, self.i
        if not self.typed or self.fresh[i + 1] or not is_name(what[i + 1]):
            return NotImplemented
        if what[i] == "declare":
            self.i += 1
            return self.declaration(end)
        if what[i] == "interface":
            return self.outline(end)
        if what[i + 2] not in ("=", "<"):
            return NotImplemented
        self.i = self.angle_end(i + 2) if what[i + 2] == "<" else i + 2
        if what[self.i] == "=":
            self.i = self.type_end(self.i + 1, end)
        return None

    def declaration(self, end):
        """What stands behind declare. It says nothing about a value."""
        what, word = self.what, self.what[self.i]
        if word in ("type", "interface"):
            return self._type_statement(end)
        if word in ("const", "let", "var", "using") and what[self.i + 1] != "enum":
            self.i += 1
            self.declared(end)
        elif word == "function":
            self.i += 1 + is_name(what[self.i + 1])
            if what[self.i] == "<":
                self.i = self.angle_end(self.i)
            if what[self.i] == "(":
                self.i = self.skip()
            self.annotation(end)
        elif what[self.i + 1] != STRING or what[self.i + 2] == "{":
            return self.outline(end)
        else:
            self.i += 2  # declare module "x";
        return None

    def outline(self, end):
        """Step over a class or interface that has no code."""
        self.i = min(self.skip(self.class_start(end)), end)
        return None

    def _with(self, end):
        if self.what[self.i + 1] != "(":
            return NotImplemented
        self.i += 1
        items = [self.condition(end)]
        height = self.height
        items.append(self.body(end))
        return self.other(items, max(height, self.height))

    def _await(self, end):
        """await using x = ..., or a value."""
        if self.what[self.i + 1] != "using" or not is_name(self.what[self.i + 2]):
            return NotImplemented
        self.i += 1
        return self._variables(end)

    def _namespace(self, end):
        if not self.typed or self.fresh[self.i + 1]:
            return NotImplemented
        i = self.i + 1
        if self.what[i] == STRING and self.what[i + 1] == "{":
            i += 1
        while is_name(self.what[i]) or self.what[i] == ".":
            i += 1
        if self.what[i] != "{" or i == self.i + 1:
            return NotImplemented
        self.i = i
        return self.braces()

    def _decorated(self, end):
        items = self.decorators(end)
        height = self.height
        items.append(self.statement(end))
        return self.other(items, max(height, self.height))

    def decorators(self, end):
        items, height = [], 0
        while self.what[self.i] == "@" and self.i < end:
            self.i += 1
            # [name] behind a decorator is the next member.
            items.append(self.operand(end, keys=False))
            height = max(height, self.height)
        self.height = height
        return items

    def condition(self, end):
        """What stands in the round brackets behind if, while or switch."""
        if self.what[self.i] != "(":
            self.unclear = True
            self.height = 0
            return Other()
        close = self.match[self.i]
        self.i += 1
        items = [self.expression(close)] if self.i < close else []
        items = self.rest(close, items)
        return self.low(Other(items=items, quiet=True), self.height + 1)

    def always(self, start, end):
        """Whether the condition of a loop always holds."""
        words = self.what[start:end]
        if words == [DIGITS]:
            return self.values[start] == 1
        return words == ["true"]

    def body(self, end):
        """The one statement of an if or a loop."""
        self.inside += 1
        node = self.statement(end)
        self.inside -= 1
        return self.scope([node] if node else [])

    def _if(self, end):
        tests, paths, height, complete = [], [], 0, False
        while True:
            self.i += 1
            tests.append(self.condition(end))
            height = max(height, self.height)
            paths.append([self.body(end)])
            height = max(height, self.height)
            if self.what[self.i] != "else" or self.i >= end:
                break
            self.i += 1
            if self.what[self.i] != "if":
                paths.append([self.body(end)])
                height, complete = max(height, self.height), True
                break
        known = [*map(self.tests.of, tests), ELSE][: len(paths)]
        node = Branch(first=tests, paths=paths, complete=complete, tests=(*known,))
        return self.low(node, height + 1)

    def _for(self, end):
        what = self.what
        self.i += 1
        if what[self.i] == "await":
            self.i += 1
        if what[self.i] != "(":
            self.unclear = True
            return None
        close = self.match[self.i]
        self.i += 1
        items, height = [], 0
        self.i += what[self.i] == "await" and what[self.i + 1] == "using"
        word, after = what[self.i], what[self.i + 1]
        known = word in ("const", "let", "var", "using") and self.declares()
        if known and (word, after) != ("using", "of"):
            wide = what[self.i] == "var"
            self.i += 1
            self.inside += 1
            items.append(self.declared(close, each=True, wide=wide))
            self.inside -= 1
        elif self.i < close and what[self.i] != ";":
            items.append(self.expression(close))
            if what[self.i] == "of" and self.i < close:
                self.i += 1
                value = Index(base=self.expression(close))
                items = [self.set(items[0], value)]
        height = self.height
        # for (start; test; step) begins once. Otherwise each turn sets the variable.
        start = items if what[self.i] == ";" and self.i < close else []
        endless = start is items
        items = [] if endless else items
        if endless:
            semicolon = self.i + 1
            while semicolon < min(close, self.i + 3) and what[semicolon] != ";":
                semicolon += 1
            endless = what[semicolon] == ";" and (
                semicolon == self.i + 1 or self.always(self.i + 1, semicolon)
            )
        while what[self.i] == ";" and self.i < close:
            self.i += 1
            if self.i < close and what[self.i] != ";":
                items.append(self.expression(close))
                height = max(height, self.height)
        self.height = height
        self.rest(close, items)
        height = self.height
        items.append(self.body(end))
        loop = Block(body=items, loop=True, endless=endless)
        node = Block(body=[*start, loop], scoped=True, always=True)
        return self.low(node, max(height, self.height) + 2)

    def _while(self, end):
        self.i += 1
        endless = self.always(self.i + 1, self.skip() - 1)
        test = self.condition(end)
        height = self.height
        body = self.body(end)
        node = Block(body=[test, body], loop=True, endless=endless)
        return self.low(node, max(height, self.height) + 1)

    def _do(self, end):
        self.i += 1
        body = self.body(end)
        height = self.height
        if self.what[self.i] != "while":
            return body
        self.i += 1
        endless = self.always(self.i + 1, self.skip() - 1)
        test = self.condition(end)
        node = Block(body=[body, test], always=True, loop=True, endless=endless)
        return self.low(node, max(height, self.height) + 1)

    def _try(self, end):
        what, parts, height, caught, part = self.what, {}, 0, [], "try"
        self.i += 1
        while self.i < end:
            if what[self.i] == "{":
                self.last += part == "finally"
                node = self.braces()
                self.last -= part == "finally"
                if caught and isinstance(node, Block):
                    node.body[:0] = caught
                parts[part] = [node]
                height, caught = max(height, self.height), []
            if what[self.i] == "catch":
                self.i += 1
                if what[self.i] == "(":
                    if is_name(what[self.i + 1]):
                        name = Name(*self.at(self.i + 1), what[self.i + 1])
                        caught = [Assign(name.line, name.column, name, None, True)]
                    self.i = self.skip()
                part = "catch"
            elif what[self.i] == "finally":
                self.i += 1
                part = "finally"
            else:
                break
            if what[self.i] != "{":
                self.unclear = True
                break
        handlers = [parts["catch"]] if "catch" in parts else []
        node = Try(body=parts.get("try", []), handlers=handlers)
        last = parts.get("finally", [])
        if self.last < MAX_LAST:
            node.last, last = last, []
        self.flat = self.flat or bool(last)
        return self.low(Block(body=[node, *last], always=True), height + 2)

    def _switch(self, end):
        self.i += 1
        test = self.condition(end)
        height = self.height
        if self.what[self.i] != "{":
            self.unclear = True
            return test
        body = self.braces()
        height = max(height, self.height)
        if not isinstance(body, Block):
            return self.low(Block(body=[test, body], always=True), height + 1)
        on = test.items[0] if len(test.items) == 1 else None
        tests, groups, complete, known = [test], [], False, []
        for node in body.body:
            if id(node) in self.cases:
                complete = complete or self.cases[id(node)][1]
                tests.append(node)
                if not groups or groups[-1]:
                    groups.append([])
                    known.append([])
                known[-1].append(self.meant(on, node))
            else:
                (groups[-1] if groups else tests).append(node)
        known = tuple(ELSE if ELSE in some else ("or", some) for some in known)
        paths = self.falling(groups)
        node = Branch(first=tests, paths=paths, complete=complete, tests=known)
        body.body, body.leaves = [node], True
        return self.low(body, height + 2)

    def meant(self, on, case):
        """What has to hold for a case, or ELSE for the default."""
        if self.cases[id(case)][1]:
            return ELSE
        value = case.items[0]
        if isinstance(on, Const) and on.value is True:
            return self.tests.of(value)
        return on and self.tests.pair("==", on, value)

    def falling(self, groups):
        """The statements of each case, with those of the next ones up to a break."""
        paths = []
        for number, group in enumerate(groups):
            path = [*group]
            for later in groups[number + 1 : number + MAX_CASES]:
                if leaves(path):
                    break
                path += later
            else:
                if number + MAX_CASES < len(groups):
                    self.nested = True
            paths.append(path)
        return paths

    def _case(self, end):
        self.i += 1
        if self.what[self.i - 1] == "default":
            node = Other(quiet=True)
            self.cases[id(node)] = node, True
        else:
            outer, self.chosen = self.chosen, True
            node = Other(items=[self.expression(end)], quiet=True)
            self.cases[id(node)] = node, False
            self.chosen = outer
        if self.what[self.i] == ":":
            self.i += 1
        else:
            self.unclear = True
        return node

    def _return(self, end):
        self.i += 1
        value = None
        if self.i < end and not self.fresh[self.i] and self.what[self.i] != ";":
            value = self.expression(end)
        return self.low(Return(value=value), self.height + 1)

    def _throw(self, end):
        self.i += 1
        node = self.expression(end)
        return self.low(Block(body=[node, Exit()], always=True), self.height + 1)

    def _jump(self, end):
        again = self.what[self.i] == "continue"
        self.i += 1
        label = None
        if is_name(self.what[self.i]) and not self.fresh[self.i]:
            label = self.labels.get(self.what[self.i])
            self.i += 1
        return Exit(loop=True, again=again, label=label)

    # Types

    def angle_end(self, i):
        """The position behind the type arguments that begin at i."""
        close = self.angles.get(i)
        return i + 1 if close is None else close + 1

    def type_end(self, i, end):
        """The position behind a type."""
        what, wanted = self.what, True
        while i < end:
            word = what[i]
            if word == "<" and i in self.angles and (wanted or self.generic(i - 1)):
                i = self.angle_end(i)
                if wanted and what[i] == "(":
                    i = self.skip(i)
                    i += what[i] == "=>"
                else:
                    wanted = False
            elif wanted:
                if word in ("|", "&", "-", "...") or word in TYPE_WORDS:
                    # "asserts" and the others can also be the name of a type.
                    follows = what[i + 1]
                    more = is_name(follows) and follows not in ("is", "extends")
                    if is_name(word) and not (
                        more or follows in ("(", "[", "{", "<", "`", STRING)
                    ):
                        wanted = False
                    i += 1
                elif word == "(" and (what[i - 1] == "new" or self.takes(i)):
                    i = self.skip(i)
                    wanted = what[i] == "=>"
                    i += wanted
                elif word in ("(", "[", "{", "`"):
                    i, wanted = self.skip(i), False
                elif word == "import" and what[i + 1] == "(":
                    i, wanted = self.skip(i + 1), False
                elif is_name(word) or word in (STRING, DIGITS):
                    i, wanted = i + 1, False
                else:
                    break
            elif word in ("|", "&", "."):
                i, wanted = i + 1, True
            elif word in ("extends", "is") and not self.fresh[i]:
                i, wanted = i + 1, True
                if word == "extends":
                    # A conditional type: A extends B ? C : D
                    i = self.type_end(i, end)
                    if what[i] == "?":
                        i = self.type_end(i + 1, end)
                        if what[i] == ":":
                            i += 1
                            continue
                    wanted = False
            elif word == "[" and not self.fresh[i]:
                i = self.skip(i)
            else:
                break
        return min(i, end)

    def generic(self, i):
        """Whether the type that ends at i can have type arguments."""
        word = self.what[i]
        if word == ")":
            return self.what[self.match.get(i, 0) - 1] == "import"
        return is_name(word) and (word not in PLAIN or self.what[i - 1] == ".")

    def annotation(self, end):
        """Step over a type. One that is a single name can say what a value is."""
        if self.what[self.i] != ":" or not self.typed:
            return None
        start = self.i + 1
        self.i = self.type_end(start, end)
        return self.type_name(start, self.i)

    def takes(self, i):
        """Whether the bracket at i in a type holds the parameters of a function."""
        what, first = self.what, i + 1
        if what[first] in (")", "..."):
            return True
        if what[first] in ("{", "["):
            after = self.skip(first)
            if what[after] == ")" and not self.is_pattern(first):
                return False
        elif is_name(what[first]):
            after = first + 1
        else:
            return False
        if what[after] in (":", ",", "?", "="):
            return True
        return what[after] == ")" and what[after + 1] == "=>"

    def call_in(self, start, end):
        """The first call between two places, or None. Types and names hold none."""
        what = self.what
        if self.calls is None:
            openers = {close: i for i, close in self.angles.items()}
            self.calls = [
                i
                for i, word in enumerate(what)
                if word == "(" and self.is_call(i, openers)
            ]
        found = bisect_left(self.calls, start)
        if found < len(self.calls) and self.calls[found] < end:
            return self.calls[found]
        return None

    def is_call(self, i, openers):
        """Whether the bracket at i holds arguments. { a(): B } declares a method."""
        what, after = self.what, self.what[self.skip(i)]
        start = openers.get(i - 1, i)
        fresh = self.fresh[i] or self.fresh[start]
        if fresh and after == ":" and self.takes(i):
            return False  # { a: B (c: D): E } over several lines
        i = start - 1
        if i < 0 or after == "=>":
            return False
        if what[i] not in (")", "]") and (not is_name(what[i]) or what[i] in NO_CALL):
            return False
        if what[i] == "]":
            i = self.match.get(i, i)  # { [a](): B }
        before = what[i - 1] if i else ""
        member = before in ("{", ";", ",", "get", "set")
        if self.fresh[i] and (is_name(before) or before in (")", "}", "]", ">")):
            member = True
        return not member or after not in (":", ";", ",", "}")

    def holds_types(self, i):
        """Whether only types stand between the < at i and its >."""
        close = self.angles[i]
        if self.call_in(i, close) is not None:
            return False
        i = self.tokens.halves.get(i, i)
        while i < close:
            start = i + 1
            i = self.type_end(start, close)
            if i < close and self.what[i] != "," or i == start and i < close:
                return False
        return True

    def over(self, i):
        """The position behind a token, a bracket or type arguments."""
        if i in self.angles and self.holds_types(i):
            return self.angle_end(i)
        return self.skip(i)

    def holds_parameters(self, i):
        """Whether the bracket at i can hold parameters, and not a value."""
        what, close = self.what, self.match[i]
        i += 1
        while i < close:
            i += what[i] == "..."
            if what[i] in ("{", "["):
                start, i = i, self.skip(i)
                call = self.call_in(start, i)
                if call is not None and "=" not in what[max(start, call - 50) : call]:
                    return False
            elif is_name(what[i]):
                i += 1
            else:
                return False
            i += what[i] == "?"
            if what[i] == ":":
                i = self.type_end(i + 1, close)
            if what[i] == "=":
                while i < close and what[i] != ",":
                    i = self.over(i)
            if i < close and what[i] != ",":
                return False
            i += 1
        return True

    def is_pattern(self, i):
        """Whether { } or [ ] can name parameters, and is not itself a type."""
        what, close = self.what, self.match.get(i, i)
        i += 1
        while i < close and what[i] != "=":
            if what[i] in (";", ".", "|", "&", "<", "?", "("):
                return False
            i = self.skip(i)
        return True

    def divided(self, i, end):
        """Whether the : of a conditional expression comes after its first value."""
        what, inner = self.what, 0
        while i < end and what[i] not in (",", ";") and self.looks > 0:
            self.looks -= 1 + max(self.angles.get(i, 0) - i, 0)
            if what[i] == "?":
                inner += 1
            elif what[i] == ":":
                if not inner:
                    return True
                inner -= 1
            i = self.over(i)
        return False

    def type_name(self, i, end):
        """The names in a type such as A, a.B, A<T> or A | B | undefined."""
        what, found = self.what, []
        i += what[i] == "|"
        while i < end and len(found) < 10:
            if not is_name(what[i]) and what[i] != STRING:
                return None
            start, node = i, Name(*self.at(i), what[i])
            i += 1
            while i + 1 < end and what[i] == "." and i < start + 12:
                node = Attr(node.line, node.column, node, what[i + 1])
                i += 2
            if i < end and what[i] == "<":
                i = self.angle_end(i)
            if isinstance(node, Attr) or not what[start][:1].islower():
                found += [node] if what[start] != STRING else []
            while i + 1 < end and what[i] == "[" and self.match.get(i) == i + 1:
                found, i = [], i + 2
            if i < end and what[i] != "|":
                return None
            i += 1
        if len(found) < 2:
            return found[0] if found and i > end else None
        return Either(items=found) if i > end else None

    # Expressions

    def expression(self, end):
        node = self.assign(end)
        if self.what[self.i] != "," or self.i >= end:
            return node
        items, height = [node], self.height
        while self.what[self.i] == "," and self.i < end:
            self.i += 1
            items.append(self.assign(end))
            height = max(height, self.height)
        last = items.pop()
        return self.low(Either(items=[Other(items=items), last]), height + 2)

    def assign(self, end):
        self.depth += 1
        try:
            if self.depth > MAX_DEPTH:
                self.nested = True
                self.i = min(self.skip(), end)
                self.height = 0
                return Other()
            if self.i >= end:
                self.height = 0
                return Other()
            return self._assign(end)
        finally:
            self.depth -= 1

    def _assign(self, end):
        what = self.what
        arrow = self.arrow(end)
        if arrow is not None:
            return arrow
        if what[self.i] == "yield":
            self.i += 1
            if what[self.i] == "*":
                self.i += 1
            if self.fresh[self.i] or what[self.i] in (")", "]", "}", ",", ";", ""):
                self.height = 0
                return Other()
            return self.assign(end)
        made = self.made
        node = self.conditional(end)
        if what[self.i] not in SETS or self.i >= end:
            return node
        parts, height = [], self.height
        while what[self.i] in SETS and self.i < end:
            # The old value stands for itself, unless the target sets something as well:
            # each level of x[x[0] += 1] += 1 would double the tree.
            parts.append((node, what[self.i], node if self.made == made else Other()))
            self.i += 1
            made = self.made
            if what[self.i] == "yield":
                node = self.assign(end)
            else:
                node = self.arrow(end) or self.conditional(end)
            height = max(height, self.height)
        self.height = height
        self.made += 1
        for target, mark, old in reversed(parts):
            if mark in ("||=", "??=", "&&="):
                node = Either(items=[old, node])
            elif mark == "+=":
                node = Join(0, 0, "+", [old, node])
            elif mark != "=" and old is not target:
                node = Other(items=[old, node])
            self.height += 1
            if mark in CHANGES and old is target:
                place = self.where(target)
                node = Adjust(*place, self.target(target), mark[:-1], node)
                node = self.low(node, self.height + 1)
            else:
                node = self.set(target, node)
        return node

    def conditional(self, end):
        node = self.binary(end)
        if self.what[self.i] != "?" or self.i >= end:
            return node
        tests, results, height = [node], [], self.height
        while self.what[self.i] == "?" and self.i < end:
            self.i += 1
            outer, self.chosen = self.chosen, True
            results.append(self.assign(end))
            self.chosen = outer
            height = max(height, self.height)
            if self.what[self.i] != ":" or self.i >= end:
                self.unclear = True
                break
            self.i += 1
            node = self.arrow(end)
            if node is None:
                node = self.binary(end)
            height = max(height, self.height)
            (tests if self.what[self.i] == "?" else results).append(node)
        node = Either(items=[Other(items=tests, quiet=True), *results])
        node = self.low(node, height + 2)
        return node

    def binary(self, end):
        what = self.what
        items, marks = [self.operand(end)], []
        height = self.height
        while self.i < end:
            mark = what[self.i]
            if mark in ("as", "satisfies") and self.typed and not self.fresh[self.i]:
                if what[self.i + 1] == "const":
                    self.i += 2
                else:
                    start = self.i + 1
                    self.i = self.type_end(start, end)
                    kind = self.type_name(start, self.i)
                    if kind and not marks:
                        items = [self.low(Typed(value=items[0], type=kind), height + 1)]
                        height = self.height
                continue
            if mark not in LEVEL:
                break
            self.i += 1
            if mark == ">":
                while what[self.i] == ">" and len(mark) < 3:
                    mark += ">"
                    self.i += 1
            marks.append(mark)
            items.append(self.operand(end))
            height = max(height, self.height)
        self.height = height
        if not marks:
            return items[0]
        for level in sorted({LEVEL[mark] for mark in marks}):
            items, marks = self.combine(items, marks, level)
        return items[0]

    def combine(self, items, marks, level):
        """Put neighbours together that are joined by the marks of one level."""
        kept, open_marks, run, used = [], [], [items[0]], set()
        height = self.height

        def finish():
            if used:
                node = self.joined(run, used)
                kept.append(self.tests.add(node, self.compared(run, used)))
            else:
                kept.append(run[0])

        for mark, item in zip(marks, items[1:], strict=True):
            if LEVEL[mark] == level:
                run.append(item)
                used.add(mark)
            else:
                finish()
                open_marks.append(mark)
                run, used = [item], set()
        finish()
        self.height = height + 2
        if self.height > MAX_HEIGHT:
            self.nested = True
            self.spilled += kept
            kept, self.height = [Other() for _ in kept], 0
        return kept, open_marks

    def compared(self, items, used):
        """What has to hold for items between these marks, see Tests."""
        if len(used) > 1:
            return None
        (mark,) = used
        if mark in ("||", "&&"):
            return "or" if mark == "||" else "and", [*map(self.tests.of, items)]
        return self.tests.pair(mark, *items) if len(items) == 2 else None

    @staticmethod
    def joined(items, used):
        place = items[0].line, items[0].column
        if used <= {"||", "??"}:
            return Either(items=items)
        if used == {"&&"}:
            return Either(items=[Other(items=items[:-1], quiet=True), items[-1]])
        (mark,) = used if len(used) == 1 else ("",)
        if mark in JOINS:
            return Join(*place, mark, items)
        return Other(items=items, quiet=True)

    def operand(self, end, keys=True):
        """Marks in front, a value, and what is called or read on it."""
        what, plain, changes, start = self.what, True, False, self.i
        while self.i < end:
            word = what[self.i]
            if word in PREFIXES and what[self.i + 1] not in (",", ")", ":", "=>"):
                plain, changes = False, word in ("++", "--")
            elif word == "<" and self.i in self.angles and self.holds_types(self.i):
                self.i = self.angle_end(self.i) - 1  # <Type>value
            elif word != "await" or what[self.i + 1] in (",", ")", ";", "=>", "."):
                break
            self.i += 1
        if self.i >= end:
            self.height = 0
            return Other()
        first = self.i
        node = self.chain(self.primary(end), first, end, keys=keys)
        if changes:
            node = self.low(Adjust(target=node), self.height + 1)
        if plain:
            return node
        test = self.tests.of(node) if what[start:first] == ["!"] else None
        node = self.tests.add(Other(items=[node], quiet=True), test and ("not", test))
        return self.low(node, self.height + 1)

    def primary(self, end):
        what, i = self.what, self.i
        word, place = what[i], self.at(i)
        self.height = 0
        if word == STRING or word == DIGITS:
            self.i += 1
            return Const(*place, self.values[i])
        if word == "(":
            return self.parentheses()
        if word == "{":
            return self.object()
        if word == "[":
            return self.array()
        if word == "`":
            return self.template()
        if word == "<jsx":
            return self.element()
        if word == REGULAR:
            self.i += 1
            return Other()
        if word == "function" or word == "async" and what[i + 1] == "function":
            self.i += word == "async"
            return self.function(i, end)
        if word == "class":
            return self.class_(end)
        if word == "new":
            return self.new(end)
        if word in VALUES:
            self.i += 1
            return Const(*place, VALUES[word])
        if word == "@":
            items = self.decorators(end)
            items.append(self.primary(end))
            return Either(items=items)
        if is_name(word):
            self.i += 1
            return Name(*place, word)
        return Other()

    def new(self, end):
        """new X(...). The arguments belong to X and not to what X would return."""
        start, count = self.i, 0
        while self.what[self.i] == "new" and self.i < end:
            self.i += 1
            count += 1
            if self.what[self.i] == ".":  # new.target
                self.i += 2
                return Other()
        first = self.i
        node = self.chain(self.primary(end), first, end, calls=False)
        for _ in range(min(count, 3)):
            args, height = [], self.height
            if self.what[self.i] == "(" and self.i < end:
                args = self.arguments()
            call = Call(*self.at(start), node, args)
            node = self.low(call, max(height, self.height) + 1)
        return node

    def chain(self, node, start, end, calls=True, keys=True):
        """.name, [key], (arguments) and a template behind a value."""
        what = self.what
        line, column = self.at(start)
        while self.i < end:
            i, word, height = self.i, what[self.i], self.height
            if word == "?." and what[i + 1] in ("(", "[", "<", "`"):
                self.i += 1
                if isinstance(node, Attr):
                    node.maybe = True
            elif word in (".", "?."):
                if not is_name(what[i + 1]):
                    self.i += 1
                    self.unclear = True
                    break
                self.i += 2
                node = self.low(Attr(line, column, node, what[i + 1]), height + 1)
            elif word == "(" and calls:
                args = self.arguments()
                node = Call(line, column, node, args)
                node = self.low(node, max(height, self.height) + 1)
            elif word == "[" and keys:
                close = self.match[i]
                self.i += 1
                key = self.expression(close)
                extra = self.rest(close, [])
                node = Index(line, column, node, key)
                if extra:
                    node = Either(items=[node, Other(items=extra)])
                node = self.low(node, max(height, self.height) + 2)
            elif word == "`" and calls:
                text = self.template()
                node = self.tagged(node, text, max(height, self.height))
            elif word == "!" and self.typed and not self.fresh[i]:
                self.i += 1
            elif (
                word == "<"
                and i in self.angles
                and (not calls or self.applied(self.angle_end(i)))
                and self.holds_types(i)
            ):
                self.i = self.angle_end(i)
            elif word in ("++", "--") and not self.fresh[i]:
                self.i += 1
                node = self.low(Adjust(target=node, after=True), height + 1)
            else:
                break
        return node

    def tagged(self, node, text, height):
        """A template behind a value. The value is a function that gets the text."""
        return self.other([node, text], height)

    def applied(self, i):
        """Whether the < > before i were type arguments, and not two comparisons."""
        word = self.what[i]
        if word in ("(", "`") or not self.typed:
            return word in ("(", "`")
        if word in ("<", ">", "+", "-"):
            return False
        if self.fresh[i] or word in ("in", "instanceof", "as", "satisfies"):
            return True
        begins = word in PREFIXES or word in OPENERS or word in KINDS.values()
        return not begins and not is_name(word) and word not in ("/", "@")

    def listed(self):
        """The values between two brackets, separated by commas."""
        what, close = self.what, self.match[self.i]
        outer, self.chosen = self.chosen, False
        self.i += 1
        items, height = [], 0
        while self.i < close:
            before = self.i
            if what[before] == ",":
                if what[before - 1] in (",", "["):
                    items.append(Other())
                self.i += 1
                continue
            spread = what[before] == "..."
            self.i += spread
            node = self.assign(close)
            if spread:
                node = Index(base=node)
                self.height += 1
            items.append(node)
            height = max(height, self.height)
            if self.i < close and what[self.i] != ",":
                self.unclear = True
                if self.i == before:
                    self.i = self.skip()
        self.i = min(close + 1, self.size)
        self.height, self.chosen = height, outer
        return items

    arguments = listed

    def array(self):
        place = self.at(self.i)
        items = self.listed()
        return self.low(Group(*place, items), self.height + 1)

    def parentheses(self):
        close = self.match[self.i]
        outer, self.chosen = self.chosen, False
        self.i += 1
        node = self.expression(close)
        extra = self.rest(close, [])
        self.chosen = outer
        if extra:
            node = self.low(Either(items=[node, Other(items=extra)]), self.height + 2)
        return node

    def template(self):
        """Text with values in it."""
        what, start, close = self.what, self.i, self.match[self.i]
        self.i += 1
        items, height = [], 0
        while self.i < close:
            if what[self.i] == "${":
                end = self.match[self.i]
                self.i += 1
                items.append(self.expression(end))
                height = max(height, self.height)
                self.rest(end, items)
            elif what[self.i] == STRING:
                items.append(Const(*self.at(self.i), self.values[self.i]))
                self.i += 1
            else:
                self.i = self.skip()
        self.i = min(close + 1, self.size)
        self.height = max(height, self.height)
        place = self.at(start)
        if len(items) == 1 and isinstance(items[0], Const):
            return items[0]
        items = items or [Const(*place, "")]
        # Text around a value makes text of a number as well.
        return self.low(Join(*place, "text", items), self.height + 1)

    def element(self):
        """JSX. Only what stands in braces is code."""
        what, close = self.what, self.match[self.i]
        self.i += 1
        items, height = [], 0
        while self.i < close:
            if what[self.i] == "{":
                end = self.match[self.i]
                self.i += 1
                if what[self.i] == "...":
                    self.i += 1
                if self.i < end:
                    items.append(self.expression(end))
                    height = max(height, self.height)
                self.rest(end, items)
            else:
                self.i = self.skip()
        self.i = min(close + 1, self.size)
        return self.other(items, max(height, self.height))

    def key(self, end):
        """The name of a property."""
        what, i = self.what, self.i
        place = self.at(i)
        self.height = 0
        if what[i] == "[":
            close = self.match[i]
            self.i += 1
            node = self.expression(close)
            self.rest(close, [])
            return node
        self.i += 1
        if what[i] in (STRING, DIGITS):
            value = self.values[i]
            return Const(*place, None if value is None else str(value))
        if is_name(what[i]):
            return Const(*place, what[i])
        self.i = i
        return Other()

    def modifiers(self):
        """Step over words such as async and static in front of a key."""
        what = self.what
        while what[self.i] in MODIFIERS and what[self.i + 1] not in (
            *("(", ",", ":", "=", "}", ";", "?", "!", "<"),
            "",
        ):
            if what[self.i] != "*" and self.fresh[self.i + 1]:
                break
            self.i += 1

    def object(self):
        what, start, close = self.what, self.i, self.match[self.i]
        outer, self.chosen = self.chosen, False
        self.i += 1
        pairs, height = [], 0
        while self.i < close:
            before = self.i
            if what[before] == ",":
                self.i += 1
                continue
            if what[before] == "...":
                self.i += 1
                pairs.append((None, self.assign(close)))
                height = max(height, self.height)
                continue
            self.modifiers()
            first = self.i
            key = self.key(close)
            height = max(height, self.height)
            word = what[self.i]
            if word == ":" and self.i < close:
                self.i += 1
                value = self.assign(close)
            elif word in ("(", "<") and self.i < close:
                value = self.function(first, close, method=True)
                value.name = None
            elif self.i > first and is_name(what[first]):
                value = Name(*self.at(first), what[first])
                if word == "=":
                    self.i += 1
                    value = Assign(*self.at(first), value, self.assign(close))
            else:
                value = None
            if value is not None:
                height = max(height, self.height + 1)
                pairs.append((key, value))
            if self.i < close and what[self.i] != ",":
                self.unclear = True
                if what[self.i] == ";":
                    # Not an object: its end is missing, and statements follow.
                    self.spilled += self.block(close)
                elif self.i == before:
                    self.i = self.skip()
        self.i = min(close + 1, self.size)
        self.chosen = outer
        return self.low(Table(*self.at(start), pairs), height + 1)

    # Functions and classes

    def arrow(self, end):
        """An arrow function if one starts here, or None."""
        what, start = self.what, self.i
        i, returns = (
            start + (what[start] == "async" and not self.fresh[start + 1]),
            None,
        )
        if what[i] == "=>":
            i = start  # async => ...
        if self.typed and what[i] == "<" and i in self.angles:
            i = self.angle_end(i)
        if is_name(what[i]) and what[i + 1] == "=>" and i + 1 < end:
            parameters, before = [(what[i], None)], []
            self.i, self.height = i + 2, 0
        elif what[i] == "(" and i in self.match:
            after = self.match[i] + 1
            if what[after] == ":" and self.typed:
                first, last = after + 1, self.type_end(after + 1, end)
                if not self.chosen or (
                    what[last] == "=>"
                    and self.holds_parameters(i)
                    and self.divided(last, end)
                ):
                    returns, after = self.type_name(first, last), last
            if what[after] != "=>" or after >= end:
                return None
            parameters, before = self.parameters(i)
            self.i = after + 1
        else:
            return None
        node = Function(*self.at(start), None, parameters)
        node.returns = Typed(type=returns) if returns else None
        height = self.height
        if what[self.i] == "{":
            node.body = before
            self.delay(node)
        else:
            outer = self.spilled, self.hoisted
            self.spilled, self.hoisted = [], []
            value = self.assign(end)
            node.body = [*before, *self.spilled, Return(value=value)]
            self.spilled, self.hoisted = outer
        # The body is followed on its own, so it adds nothing to the height.
        return self.low(node, height + 1)

    def delay(self, function):
        """Read the body in braces later."""
        end = self.match[self.i]
        if self.level >= MAX_FUNCTIONS:
            self.nested = True
        else:
            self.later.append((function, self.i + 1, end, self.level + 1))
        self.i = min(end + 1, self.size)

    def function(self, start, end, *, method=False):
        """function name(...) {...}, or a method from behind its name."""
        what, name = self.what, None
        if not method:
            self.i += 1
            if what[self.i] == "*":
                self.i += 1
            if is_name(what[self.i]):
                name = what[self.i]
                self.i += 1
        elif is_name(what[start]):
            name = what[start]
        if what[self.i] == "<":
            self.i = self.angle_end(self.i)
        node = Function(*self.at(start), name, method=method)
        self.height = 0
        if what[self.i] != "(" or self.i >= end:
            self.unclear = True
            return node
        node.parameters, node.body = self.parameters(self.i)
        self.i = min(self.match[self.i] + 1, self.size)
        kind = self.annotation(end)
        node.returns = Typed(type=kind) if kind else None
        if what[self.i] == "{" and self.i < end:
            self.delay(node)
        elif not self.typed:
            self.unclear = True
        self.height += 1
        return node

    def parameters(self, start):
        """Names with their defaults, and what has to happen before the body.

        The position of the reader stays at the opening bracket.
        """
        what, close = self.what, self.match[start]
        here, outer, self.chosen = self.i, self.chosen, False
        self.i, height = start + 1, 0
        found, before = [], []
        while self.i < close:
            first = self.i
            if what[first] == ",":
                self.i += 1
                continue
            marks = self.decorators(close) if what[first] == "@" else []
            before += marks
            field = False
            while what[self.i] in MODIFIERS and (
                is_name(what[self.i + 1]) or what[self.i + 1] in ("[", "{", "...")
            ):
                field = True
                self.i += 1
            rest = what[self.i] == "..."
            self.i += rest
            place = self.at(self.i)
            target, more = self.pattern(close)
            height = max(height, self.height)
            if what[self.i] == "?":
                self.i += 1
            kind = self.annotation(close)
            default = Typed(type=kind) if kind else None
            if what[self.i] == "=" and self.i < close:
                self.i += 1
                default = self.assign(close)
                height = max(height, self.height)
                if kind:
                    default = Typed(value=default, type=kind)
            if isinstance(target, Name):
                name = target.name
            else:
                name = f"parameter {len(found)}"
                if target is not None:
                    before.append(Assign(*place, target, Name(*place, name), True))
            before += more
            if marks:
                self.parameter(marks, name)
            if field and isinstance(target, Name):
                own = Attr(*place, Name(*place, "this"), name)
                before.append(Assign(*place, own, Name(*place, name)))
            # A module wrapper gets the real require.
            if name not in ("this", "require"):
                found.append((self.further(name) if rest else name, default))
            if self.i < close and what[self.i] != ",":
                self.unclear = True
                if self.i == first:
                    self.i = self.skip()
        self.i, self.chosen = here, outer
        self.height = height
        return found, before

    def further(self, name):
        """The name of a parameter that takes every further argument."""
        return name

    def parameter(self, marks, name):
        """Called for a parameter with decorators."""

    def class_(self, end):
        what, start = self.what, self.i
        self.i += 1
        name, base, height = None, None, 0
        if is_name(what[self.i]) and what[self.i] not in ("extends", "implements"):
            name = what[self.i]
            self.i += 1
        if what[self.i] == "<":
            self.i = self.angle_end(self.i)
        if what[self.i] == "extends":
            self.i += 1
            if what[self.i] == "class" and self.depth < MAX_DEPTH:
                self.depth += 1
                base = self.class_(end)
                self.depth -= 1
            else:
                base = self.operand(self.class_start(end))
            height = self.height
            if what[self.i] == "<":
                self.i = self.angle_end(self.i)
        self.i = self.class_start(end)
        if what[self.i] != "{" or self.i >= end:
            self.unclear = True
            self.height = height
            return base
        body = [Assign(0, 0, Name(name="super"), base, True)] if base else []
        close = self.match[self.i]
        self.i += 1
        while self.i < close:
            before = self.i
            self.member(close, body)
            height = max(height, self.height)
            if self.i == before:
                self.unclear = True
                self.i = self.skip()
        self.i = min(close + 1, self.size)
        node = Class(*self.at(start), name, body)
        return self.low(node, height + 2)

    def class_start(self, end):
        """The brace of the class body. An object in the heritage is in brackets."""
        i = self.i
        start, found = self.heritage
        if start <= i <= found <= end:  # classes in the heritage of classes
            return found
        while i < end and self.what[i] not in ("{", ";"):
            i = self.angle_end(i) if self.what[i] == "<" else self.skip(i)
        self.heritage = self.i, min(i, end)
        return min(i, end)

    def member(self, close, body):
        what = self.what
        self.height = 0
        if what[self.i] in (";", ","):
            self.i += 1
            return
        if what[self.i] == "@":
            body += self.decorators(close)
            return
        self.modifiers()
        if what[self.i] == "static" and what[self.i + 1] == "{":
            self.i += 1
        if what[self.i] == "{":
            body.append(self.braces())
            return
        first = self.i
        if what[first] == "[" and what[first + 2] == ":" and self.typed:
            self.i = self.type_end(self.skip() + 1, close)  # [key: string]: any
            return
        key = self.key(close)
        height = self.height
        if self.i == first:
            return
        if not isinstance(key, Const):
            body.append(key)
        while what[self.i] in ("?", "!"):
            self.i += 1
        if what[self.i] in ("(", "<") and self.i < close:
            node = self.function(first, close, method=True)
            if isinstance(key, Const) and isinstance(key.value, str):
                node.name = key.value
            body.append(node)
            self.height = max(height, self.height)
            return
        kind = self.annotation(close)
        value = Typed(type=kind) if kind else None
        if what[self.i] == "=" and self.i < close:
            self.i += 1
            value = self.assign(close)
            if kind:
                value = Typed(value=value, type=kind)
        if value is not None:
            if isinstance(key, Const) and isinstance(key.value, str):
                target = Name(key.line, key.column, key.value)
                value = Assign(key.line, key.column, target, value, True)
            body.append(value)
            self.height = max(height, self.height) + 1
        if self.i < close and what[self.i] != ";" and not self.fresh[self.i]:
            self.unclear = True


STATEMENTS = {
    "export": Reader._export,
    "import": Reader._import,
    **dict.fromkeys(("const", "let", "var", "using"), Reader._variables),
    **dict.fromkeys(("function", "async"), Reader._function_statement),
    **dict.fromkeys(("class", "abstract"), Reader._class_statement),
    **dict.fromkeys(("interface", "type", "declare"), Reader._type_statement),
    **dict.fromkeys(("namespace", "module"), Reader._namespace),
    "enum": Reader._enum,
    "with": Reader._with,
    "await": Reader._await,
    "@": Reader._decorated,
    "if": Reader._if,
    "for": Reader._for,
    "while": Reader._while,
    "do": Reader._do,
    "try": Reader._try,
    "switch": Reader._switch,
    **dict.fromkeys(("case", "default"), Reader._case),
    "return": Reader._return,
    "throw": Reader._throw,
    **dict.fromkeys(("break", "continue"), Reader._jump),
}


class LinkedReader(Reader):
    """Also tells what a file exports, for those that follow several files."""

    def _export(self, end):
        place = self.at(self.i)
        self.i += 1
        what, before = self.what, len(self.hoisted)
        if what[self.i] in ("default", "="):
            self.i += 1
            declares = what[self.i - 1] == "default" and what[self.i] in DECLARED
            node = self.statement(end) if declares else self.expression(end)
            if node is None and len(self.hoisted) > before:
                return Export(*place, "default", self.hoisted[-1].name)
            if node is None:
                return None
            node = Export(*place, "default", None, None, node)
            return self.low(node, self.height + 1)
        elif what[self.i] == "type" and what[self.i + 1] in ("{", "*"):
            self.i = self.skip(self.i + 1)
            self.over_source(end)
            return None
        if what[self.i] in ("*", "{"):
            return self.passed_on(place, end)
        if what[self.i] == "as":  # export as namespace X
            self.i = min(self.i + 3, end)
            return None
        node = self.statement(end)
        names = [f.name for f in self.hoisted[before:]] + declared(node)
        items = [Export(*place, name, name) for name in names]
        if not items or node is None:
            return Block(body=items, always=True) if items else node
        return self.low(Block(body=[node, *items], always=True), self.height + 1)

    def over_source(self, end):
        """Step over what is left of a statement that passes names on."""
        what = self.what
        while self.i < end and not self.fresh[self.i] and what[self.i] != ";":
            self.i = self.skip()

    def passed_on(self, place, end):
        """export {a as b}, export {a} from "x" and export * from "x" use nothing."""
        what, found = self.what, []
        if what[self.i] == "{":
            names = self.imported(self.i + 1, self.match[self.i], [])
            found = [(name, local[1:]) for name, local in names]
        elif what[self.i + 1] == "as":
            found = [(what[self.i + 2], "")]
        else:
            found = [("*", "*")]
        self.i = self.skip()
        while self.i < end and not self.fresh[self.i] and what[self.i] == "as":
            self.i += 2
        target = None
        if what[self.i] == "from" and what[self.i + 1] == STRING:
            target = self.values[self.i + 1]
        self.over_source(end)
        items = [Export(*place, name, local, target) for name, local in found]
        self.height = 1
        return Block(body=items, always=True) if items else None
