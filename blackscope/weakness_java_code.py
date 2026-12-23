"""Java as the tree of the weakness scan.

The tokens and the tolerant parser are those of crypto_java_syntax. That one drops what
cryptography does not need. The subclass here keeps it: annotations, written types,
comparisons, conditions, all base classes and what a class is.
"""

from dataclasses import dataclass, field

from .crypto_analysis import BROKEN, COMPLEX, NESTED
from .crypto_flow import (
    Adjust,
    Assign,
    Attr,
    Block,
    Branch,
    Call,
    Class,
    Const,
    Exit,
    Function,
    Import,
    Index,
    Join,
    Name,
    Node,
    Other,
    Return,
    Try,
    Typed,
)
from .crypto_java_syntax import (
    ASSIGNMENTS,
    IN_ANGLES,
    KEYWORDS,
    MAX_CHAIN,
    MAX_NAME,
    PRIMITIVES,
    STATEMENTS,
    Frame,
    Tokens,
    decode,
)
from .crypto_java_syntax import Reader as Shared
from .weakness_code import Choice, Code, Compare, Logic, Not, walk

LANGUAGE = "java"
SUFFIX = ".java"
# From loose to tight. Signs of one row have the same rank.
RANKS = (("||",), ("&&",), ("|",), ("^",), ("&",), ("==", "!="))
RANKS += (("<", ">", "<=", ">=", "instanceof"), ("<<", ">>", ">>>"), ("+", "-"))
RANKS += (("*", "/", "%"),)
NOT_IN_TYPES = KEYWORDS - PRIMITIVES - {"extends", "super"}
RANK = {sign: rank for rank, signs in enumerate(RANKS) for sign in signs}


@dataclass(slots=True, eq=False)
class Type(Name):
    """A written type. args: the types between < and >. array: it ends with [].

    marks: its annotations, if it stands between < and >."""

    args: tuple = ()
    array: bool = False
    marks: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Mark(Node):
    """An annotation. named: values by name, and "value" for the only one."""

    name: str = ""
    named: dict = field(default_factory=dict)


@dataclass(slots=True, eq=False)
class Method(Function):
    """marks: annotations. given: {parameter: annotations}. flags: static and others.

    returns is a Type, or None for a constructor. open: it has no body.
    """

    marks: list = field(default_factory=list)
    given: dict = field(default_factory=dict)
    flags: frozenset = frozenset()
    many: bool = False
    open: bool = False


@dataclass(slots=True, eq=False)
class Kind(Class):
    """kind: class, interface, enum, record or @. fields: {name: (Type, marks, flags)}.

    supers: every base as a Type."""

    kind: str = "class"
    marks: list = field(default_factory=list)
    supers: list = field(default_factory=list)
    fields: dict = field(default_factory=dict)
    flags: frozenset = frozenset()


@dataclass(slots=True, eq=False)
class Made(Call):
    """new T(...). inner: the class that is written in braces behind it."""

    inner: Node = None


@dataclass(slots=True, eq=False)
class Chosen(Node):
    """A switch that has a value. block runs, and then name holds it."""

    block: Node = None
    name: str = ""


@dataclass(slots=True, eq=False)
class Literal(Node):
    """T.class"""

    type: Node = None


@dataclass(slots=True, eq=False)
class Handed(Node):
    """base::name"""

    base: Node = None
    name: str = ""


@dataclass(slots=True)
class JavaCode(Code):
    package: str = ""


class Signs(Tokens):
    """The shared tokens lose a type such as List<@Size(max = 3) String>."""

    def _pair(self):
        texts, inside, kept = self.texts, [], {}
        super()._pair()
        # The same again for < and > only, with annotations left out.
        angles, index, size = [], 0, len(texts)
        while index < size:
            kind, text = self.kinds[index], texts[index]
            if text == "@" and angles and self.texts[index + 1 : index + 2]:
                index += 2
                while index + 1 < size and texts[index] == ".":
                    index += 2
                if index < size and texts[index] == "(":
                    index = self.close.get(index, index) + 1
                    inside = [*angles]
                continue
            if kind == "o" and text == "<":
                angles.append(index)
            elif kind == "o" and text == ">":
                if angles and (start := angles.pop()) in inside:
                    kept[start] = index
            elif kind == "o" and text not in IN_ANGLES:
                angles.clear()
            elif kind != "w" and kind != "o" or text in NOT_IN_TYPES:
                angles.clear()
            index += 1
        self.angle.update(kept)


class Reader(Shared):
    def __init__(self, tokens):
        super().__init__(tokens, {}, frozenset())
        self.package, self.noted = "", []
        self.kinds_of = []

    # Annotations and types

    def note(self, end):
        """Read the annotation that starts here."""
        start = self.at
        self.at += 1
        parts = [self.text()]
        self.at += 1
        while self.at + 1 < end and self.text() == ".":
            parts.append(self.texts[self.at + 1])
            self.at += 2
        mark = Mark(*self.place(start), ".".join(parts))
        if self.text() == "(" and self.at < end:
            close = self.closing(self.at, end)
            self.at += 1
            while self.at < close:
                before, name = self.at, "value"
                if self.word(self.at) and self.text(self.at + 1) == "=":
                    name = self.text()
                    self.at += 2
                value = self.marked(close)
                if value is not None:
                    mark.named.setdefault(name, value)
                while self.at < close and self.text() != ",":
                    self.at = self.closing(self.at, close) + 1
                self.at += 1
                if self.at <= before:
                    break
            self.at = min(close + 1, end)
        return mark

    def marked(self, end):
        """A value in an annotation: also a list in braces, or an annotation."""
        if self.text() == "@" and self.at < end:
            return self.note(end)
        if self.text() == "{":
            place, close = self.place(self.at), self.closing(self.at, end)
            self.at += 1
            items = []
            while self.at < close:
                before = self.at
                item = self.marked(close)
                if item is not None:
                    items.append(item)
                self.accept(",", close)
                if self.at == before:
                    self.at += 1
            self.at = min(close + 1, end)
            return Other(*place, items)
        return self.expression(end)

    def modifiers(self, end):
        found, self.noted = set(), []
        while self.at < end:
            if (
                self.text() == "@"
                and self.at + 1 < end
                and self.kinds[self.at + 1] == "w"
                and self.text(self.at + 1) != "interface"
            ):
                self.noted.append(self.note(end))
                continue
            before, noted = self.at, self.noted
            stop = self.at  # private @Name String name
            while stop < end and self.kinds[stop] == "w" and stop < before + 12:
                stop += 1
            stop = stop if stop < end and self.texts[stop] == "@" else end
            found |= super().modifiers(stop)
            self.noted = noted
            if self.at == before:
                break
        return found

    def written(self, start, end):
        """The Type between two places."""
        index = self.skip_annotations(start, end)
        parts, args, array = [], (), False
        place = self.place(index)
        while index < end:
            text = self.texts[index]
            if text == "<":
                close = min(self.angle.get(index, end), end)
                args = self.between(index + 1, close)
                index = close
            elif text == "[":
                array = True
            elif self.kinds[index] == "w":
                parts.append(text)
            elif text == "@":
                index = self.skip_annotations(index, end) - 1
            elif text == "...":
                array = True
            index += 1
        return Type(*place, ".".join(parts), args, array)

    def between(self, index, close):
        found = []
        while index < close and len(found) < 4:
            while index < close and self.texts[index] in ("?", "extends", "super", "&"):
                index += 1
            after = self.type_at(index, close)
            if after is None or after <= index:
                break
            found.append(self.written(index, after))
            found[-1].marks = self.marks_at(index, after)
            index = after
            while index < close and self.texts[index] != ",":
                index += 1
            index += 1
        return tuple(found)

    def marks_at(self, index, end):
        """The annotations that begin at this place. Nothing is consumed."""
        at, noted, self.at = self.at, self.noted, index
        self.modifiers(end)
        found = self.noted
        self.at, self.noted = at, noted
        return found

    def typed(self, value, start, end):
        kind = self.written(start, end)
        if kind.name == "var":
            return value
        return Typed(kind.line, kind.column, kind, value)

    # The file, classes and their members

    def unit(self):
        if self.text() == "module" or (self.text(), self.text(1)) == ("open", "module"):
            return []
        body = []
        frame = Frame(None)
        self.frames.append(frame)
        while self.at < self.size:
            start = self.at
            if self.text() == "@":
                after = self.skip_annotations(self.at, self.size)
                self.at = after if self.text(after) == "package" else self.at
            if self.text() == "package":
                self.at += 1
                first = self.at
                self.skip_to_semicolon()
                self.package = "".join(self.texts[first : self.at - 1])
            elif self.text() == "import":
                self.imported([], body)
            else:
                body += self.member(self.size, frame)
            if self.at == start:
                self.at += 1
                self.fail()
        self.frames.pop()
        return body

    def imported(self, stars, body):
        place = self.place(self.at)
        self.at += 1
        static = self.accept("static", self.size)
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
        if names[-1] == "*":
            body.append(Import(*place, None, full[:-2], "static" if static else ""))
        else:
            body.append(Import(*place, names[-1], full, "static" if static else ""))

    def member(self, end, frame):
        if self.accept(";", end):
            return []
        flags = self.modifiers(end)
        marks = self.noted
        if self.at >= end:
            return []
        if self.is_class(self.at):
            node = self.class_(end)
            node.marks, node.flags = marks, frozenset(flags)
            return [node]
        if self.text() == "{":
            self.at += 1
            body = self.block(self.closing(self.at - 1, end))
            return [Block(body=body, always=True)]
        if self.text() == "<":
            self.at = self.angle.get(self.at, self.at) + 1
        start = self.at
        if self.word(start) and self.text(start) == frame.name:
            if self.text(start + 1) == "(":
                return self.method_("<init>", None, start, start + 1, end, flags, marks)
            if self.text(start + 1) == "{" and frame.kind == "record":
                self.at += 2
                body = self.block(self.closing(start + 1, end))
                return [Block(body=body, always=True)]
        after = self.type_at(start, end)
        if after is not None and self.word(after):
            if self.text(after + 1) == "(":
                kind = self.written(start, after)
                return self.method_(
                    self.texts[after], kind, after, after + 1, end, flags, marks
                )
            self.at = after
            found = self.declarators(start, after, end)
            if self.kinds_of:
                kind = self.written(start, after)
                for node in found:
                    fields = self.kinds_of[-1].fields
                    fields[node.target.name] = kind, marks, frozenset(flags)
            return found
        return self.statement(end)

    def function(self, name, start, place, opening, end, frame):
        # Only for a method inside a method, where a closing brace is missing.
        return self.method_(
            name, self.written(start, place), place, opening, end, set(), []
        )

    def method_(self, name, kind, place, opening, end, flags, marks):
        given = {}
        parameters, many = self.parameters(opening, end, given)
        while self.at < end and self.text() not in ("{", ";"):
            if self.kinds[self.at] != "w" and self.text() not in ".,[]@<>?":
                break
            if self.text() == "default":
                self.at += 1
                self.marked(end)
                break
            self.at += 1
        node = Method(*self.place(place), name, parameters, [], True, kind)
        node.marks, node.given, node.many = marks, given, many
        node.flags = frozenset(flags)
        if self.text() == "{" and self.at < end:
            close = self.closing(self.at, end)
            self.at += 1
            outer, self.method = self.method, node
            node.body = self.block(close)
            self.method = outer
        else:
            node.open = True
            self.expect(";", end)
        return [node]

    def parameters(self, opening, end, given=None):
        close = self.closing(opening, end)
        found, many = [], False
        self.at = opening + 1
        while self.at < close:
            start = self.at
            self.modifiers(close)
            marks = self.noted
            first = self.at
            after = self.type_at(first, close)
            dots = close if after is None else self.skip_annotations(after, close)
            if self.text(dots) == "...":
                many = True
                after = dots + 1
            if after is not None and after < close and self.word(after):
                name = self.texts[after]
                kind = self.written(first, after)
                self.at = after + 1
                while self.text() == "[" and self.at < close:
                    self.at = self.closing(self.at, close) + 1
                    kind.array = True
                node = Typed(kind.line, kind.column, kind) if kind.name else None
                found.append((name, node))
                if given is not None and marks:
                    given[name] = marks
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

    def class_(self, end):
        kind = self.text()
        self.at += 2 if kind == "@" else 1
        name = self.name(self.at)
        self.at += 1
        frame = Frame(name.name, kind)
        node = Kind(name.line, name.column, name.name, [], [], kind)
        if self.text() == "<":
            self.at = self.angle.get(self.at, self.at) + 1
        parameters = []
        if kind == "record" and self.text() == "(":
            given = {}
            parameters, _ = self.parameters(self.at, end, given)
            for one, typed in parameters:
                if typed is not None:
                    node.fields[one] = typed.type, given.get(one, []), frozenset()
        while self.at < end and self.text() not in ("{", ";", "}"):
            if self.text() in ("extends", "implements", "permits", ","):
                wanted = self.text() != "permits"
                self.at += 1
                after = self.type_at(self.at, end)
                if after is not None:
                    if wanted:
                        node.supers.append(self.written(self.at, after))
                    self.at = after
                    continue
            self.fail()
            self.at += 1
        node.bases = [*node.supers]
        if self.text() != "{" or self.at >= end:
            self.fail()
            return node
        if parameters:
            body = [
                Assign(target=Attr(base=Name(name="this"), name=n), value=Name(name=n))
                for n, _ in parameters
            ]
            maker = Method(node.line, node.column, "<init>", parameters, body, True)
            node.body.append(maker)
            for one, typed in parameters:
                own = Attr(base=Name(name="this"), name=one)
                kind = typed.type if typed is not None else None
                node.body.append(
                    Method(
                        *(node.line, node.column, one, []),
                        [Return(value=own)],
                        True,
                        kind,
                    )
                )
        close = self.closing(self.at, end)
        self.at += 1
        self.class_body(node, frame, close)
        self.at = min(close + 1, end)
        return node

    def class_body(self, node, frame, close):
        method, self.method = self.method, None
        self.frames.append(frame)
        self.kinds_of.append(node)
        if self.enter(close):
            if frame.kind == "enum":
                for name, args, body in self.constants(close, frame):
                    made = Made(name.line, name.column, Name(name=frame.name), args)
                    made.inner = body
                    node.body.append(Assign(name.line, name.column, name, made, True))
                    node.fields[name.name] = (
                        Type(name=frame.name),
                        [],
                        frozenset(("static", "final")),
                    )
            while self.at < close:
                start = self.at
                found = self.member(close, frame)
                node.body += [*self.aside(), *found]
                if self.at == start:
                    self.at += 1
                    self.fail()
        self.depth -= 1
        self.kinds_of.pop()
        self.frames.pop()
        self.method = method

    def constants(self, close, frame):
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
                body = Kind(*self.place(self.at), None, [])
                last = self.closing(self.at, close)
                self.at += 1
                self.class_body(body, Frame(None), last)
                self.at = min(last + 1, close)
            found.append((name, args, body))
            if not self.accept(",", close):
                break
        if self.at < close:
            self.expect(";", close)
        return found

    def settle(self, frame):
        frame.pending = []

    # Statements

    def condition(self, end):
        if self.text() != "(" or self.at >= end:
            self.fail()
            return []
        close = self.closing(self.at, end)
        self.at += 1
        node = self.expression(close)
        if self.at < close:
            self.fail()
        self.at = min(close + 1, end)
        return [node] if node else []

    def _if(self, end):
        start = self.at
        self.at += 1
        branch = Branch(*self.place(start), self.condition(end) or [Other()])
        while True:
            branch.paths.append(self.body(end))
            if not self.accept("else", end):
                return [branch]
            if self.text() != "if" or self.at >= end:
                branch.paths.append(self.body(end))
                branch.complete = True
                return [branch]
            self.at += 1
            branch.first += self.condition(end) or [Other()]

    def _while(self, end):
        """The test holds in the body, and not after the loop unless that is left."""
        start = self.at
        self.at += 1
        endless = self.is_true(self.at + 1, ")")
        test = self.condition(end)
        body = [Branch(*self.place(start), test, [self.body(end)])] if test else []
        return [Block(body=body, scoped=True, loop=True, endless=endless)]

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
            caught = []
            if self.text() == "(":
                close = self.closing(self.at, end)
                if self.word(close - 1):
                    name = self.name(close - 1)
                    kind = Type(name="java.lang.Exception")
                    caught.append(Assign(target=name, value=Typed(type=kind)))
                self.at = close + 1
            else:
                self.fail()
            node.handlers.append([*caught, *self.braces(end)])
        if self.accept("finally", end):
            node.last = self.braces(end)
        return [node]

    def _return(self, end):
        start = self.at
        self.at += 1
        value = None if self.text() == ";" else self.expression(end)
        self.semicolon(end)
        return [Return(*self.place(start), value)]

    def _throw(self, end):
        self.at += 1
        node = self.expression(end)
        self.semicolon(end)
        return [Other(items=[node] if node else [], quiet=True), Exit()]

    def _switch(self, end):
        node = self.postfix(end)
        self.accept(";", end)
        return [node.block] if isinstance(node, Chosen) else [node]

    def switch(self, end):
        whole = super().switch(end)
        block, name = whole.items
        return Chosen(block.line, block.column, block, name.name)

    # Expressions

    def quiet(self, node):
        return node

    def choice(self, end):
        node = self.function_value(end) or self.binary(end)
        if node is None or self.at >= end:
            return node
        place, text = self.place(self.at), self.text()
        if text == "?":
            self.at += 1
            yes = self.expression(end)
            self.expect(":", end)
            no = self.expression(end) if self.at < end else None
            return Choice(*place, node, yes, no)
        if text == "=":
            self.at += 1
            return Assign(*place, node, self.value(end))
        sign, size = self.operator(end)
        if sign in ASSIGNMENTS:
            self.at += size
            value = self.expression(end)
            if sign == "+=" and value is not None:
                return Assign(*place, node, Join(*place, "+", [node, value]))
            return Adjust(*place, node, sign[:-1], value)
        return node

    def binary(self, end):
        start = self.at
        node = self.unary(end)
        if node is None:
            return None
        items, signs = [node], []
        while self.at < end:
            sign, size = self.operator(end)
            if sign not in RANK:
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
                kind = self.written(first, after)
                if self.text() == "(" and after < end:
                    self.at = self.closing(after, end) + 1
                elif after < end and self.word(after):
                    value = Typed(kind.line, kind.column, kind, items[-1])
                    items[-1] = Assign(*self.place(after), self.name(after), value)
                    self.at += 1
                items.append(Literal(kind.line, kind.column, kind))
                signs.append(sign)
                continue
            node = self.unary(end)
            if node is None:
                break
            items.append(node)
            signs.append(sign)
        return self.ranked(self.place(start), items, signs) if signs else items[0]

    def ranked(self, place, items, signs):
        """Put values together, the signs that bind most first."""
        values, waiting = [items[0]], []
        for sign, item in zip(signs, items[1:], strict=True):
            while waiting and RANK[waiting[-1]] >= RANK[sign]:
                self.reduce(place, values, waiting.pop())
            waiting.append(sign)
            values.append(item)
        while waiting:
            self.reduce(place, values, waiting.pop())
        return values[0]

    @staticmethod
    def reduce(place, values, sign):
        right, left = values.pop(), values.pop()
        if sign in ("&&", "||"):
            mark = "and" if sign == "&&" else "or"
            if isinstance(left, Logic) and left.operator == mark:
                left.items.append(right)
                values.append(left)
            else:
                values.append(Logic(*place, mark, [left, right]))
        elif sign in ("==", "!=", "<", ">", "<=", ">=", "instanceof"):
            mark = sign if sign in ("==", "!=") else "<"
            values.append(Compare(*place, [mark], [left, right]))
        elif sign == "+":
            if type(left) is Join and left.operator == "+" and left.line == -1:
                left.items.append(right)
                values.append(left)
            else:
                values.append(Join(-1, 0, "+", [left, right]))
        else:
            values.append(Other(*place, [left, right], True))

    def unary(self, end):
        casts, denied, signs, changes = [], 0, False, False
        node = None
        while self.at < end:
            text = self.text()
            if self.kinds[self.at] == "o" and text in ("+", "-", "!", "~", "++", "--"):
                denied += text == "!"
                signs, changes = signs or text != "!", text in ("++", "--")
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
        if signs:
            node = Adjust(node.line, node.column, node) if changes else node
            return Other(node.line, node.column, [node], True)
        if casts:
            node = self.typed(node, *casts[0])
        return Not(node.line, node.column, node) if denied % 2 else node

    def primary(self, end):
        index, text = self.at, self.text()
        if index < end and text == "super" and self.text(index + 1) == ".":
            self.at += 1
            return self.name(index, "super")
        if text in ("this", "super") and self.text(index + 1) == "(":
            self.at += 1
            func = self.name(index, text)
            return Call(*self.place(index), func, self.arguments(end))
        if self.word(index) or text in PRIMITIVES:
            after = self.type_at(index, end)
            if (
                after is not None
                and after < end
                and self.texts[after - 1] in ("]", ">")
            ):
                if self.text(after) in ("::", "."):
                    self.at = after
                    return self.written(index, after)
            if text in PRIMITIVES:
                if self.text(index + 1) == ".":
                    self.at += 1
                    return Type(*self.place(index), text)
                return None
            self.at += 1
            if self.text() == "(" and self.at < end:
                return self.called_with(index, self.name(index), end)
            return self.name(index)
        return super().primary(end)

    def called_with(self, start, func, end):
        return Call(*self.place(start), func, self.arguments(end))

    def creation(self, end):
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
        kind = self.written(first, index)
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
            return Other(items=sizes, quiet=True)
        if self.text() != "(":
            self.fail()
            return Other()
        call = Made(*self.place(start), kind, self.arguments(end))
        if self.text() == "{" and self.at < end:
            close = self.closing(self.at, end)
            inner = Kind(*self.place(self.at), None, [], [kind])
            inner.supers = [kind]
            self.at += 1
            self.class_body(inner, Frame(None), close)
            self.at = min(close + 1, end)
            call.inner = inner
        return call

    def postfix(self, end):
        start, links = self.at, 0
        node = self.primary(end)
        while node is not None and self.at < end:
            text = self.text()
            links += 1
            if links > MAX_CHAIN * 4:
                self.side.append(node)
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
                    node = self.creation(end)
                    continue
                self.at += 1
                if name == "class":
                    kind = node
                    if not isinstance(node, Type):
                        kind = Type(*self.place(start), _dotted(node))
                    node = Literal(*self.place(start), kind)
                elif name in ("this", "super"):
                    # Outer.this is the object around this one.
                    node = Attr(*self.place(start), node, "this")
                elif name in KEYWORDS:
                    self.fail()
                elif self.text() == "(" and self.at < end:
                    func = Attr(*self.place(index), node, name)
                    node = self.called_with(index, func, end)
                else:
                    node = Attr(*self.place(index), node, name)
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
                node = Handed(*self.place(start), node, self.text())
                self.at += 1
            elif text == "<" and self.text(self.angle.get(self.at, end) + 1) == "::":
                self.at = self.angle[self.at] + 1
            elif text in ("++", "--"):
                self.at += 1
                node = Adjust(*self.place(start), node, after=True)
            else:
                break
        return node


def _dotted(node):
    parts = []
    while isinstance(node, Attr):
        parts.append(node.name)
        node = node.base
    if isinstance(node, Name):
        parts.append(node.name)
    return ".".join(reversed(parts))


# The table of the shared reader names its own functions.
STATEMENTS = STATEMENTS | {
    "if": Reader._if,
    "while": Reader._while,
    "try": Reader._try,
    "return": Reader._return,
    "throw": Reader._throw,
    "switch": Reader._switch,
}


def _statement(self, end):
    """As in the shared reader, but with the statements of this one."""
    text, kind = self.text(), self.kinds[self.at]
    if kind == "w" and text in STATEMENTS:
        return STATEMENTS[text](self, end)
    return Shared.statement(self, end)


Reader.statement = _statement


def switched_off(body):
    """Empty what stands behind if (false), or a constant of the class that is false."""
    nodes, off = [*walk(body)], set()
    for kind in nodes:
        for node in kind.body if isinstance(kind, Kind) else ():
            value = getattr(getattr(node, "value", None), "value", None)
            if isinstance(node, Assign) and isinstance(value, Const):
                name = getattr(node.target, "name", None)
                *_, flags = kind.fields.get(name, ((),))
                if value.value is False and {"static", "final"} <= {*flags}:
                    off.add(name)
    for node in nodes:
        test = node.first[-1] if isinstance(node, Branch) and node.first else None
        if (
            isinstance(test, Const)
            and test.value is False
            or (isinstance(test, Name) and test.name in off)
        ):
            node.paths[0] = []


def read(file):
    """The JavaCode of one file."""
    reader = Reader(Signs(decode(file.content)))
    body = reader.unit()
    switched_off(body)
    problem = NESTED if reader.nested else BROKEN if reader.broken else None
    problem = problem or (COMPLEX if reader.cut else None)
    return JavaCode(LANGUAGE, body, problem, {}, reader.package)
