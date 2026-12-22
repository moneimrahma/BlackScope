"""Split JavaScript and TypeScript into tokens, with matching brackets.

Comments, regular expressions, the text of templates and the text of JSX never look
like code to the reader. Every step moves forward, and after a mistake in the source the
rest is still read, so the time grows with the size of the text only.
"""

import re
from bisect import bisect_right

NAME, TEXT, NUMBER, PATTERN, MARK = range(5)
# What stands for a token that is not a name or a mark, so that text is never a keyword.
KINDS = {TEXT: "text ", NUMBER: "number ", PATTERN: "pattern "}
ESCAPED = r"\\u(?:[0-9a-fA-F]{4}|\{[0-9a-fA-F]{1,8}\})"
TOKEN = re.compile(
    r"(?P<space>[\s\ufeff]+)"
    r"|(?P<comment>//[^\n\r\u2028\u2029]*)"
    r"|(?P<long>/\*)"
    rf"|(?P<name>#?(?:[^\W\d]|\$|{ESCAPED})(?:[\w$\u200c\u200d]|{ESCAPED})*+)"
    r"|(?P<number>0[xX][0-9a-fA-F_]+n?|0[oO][0-7_]+n?|0[bB][01_]+n?"
    r"|(?:[0-9][0-9_]*+(?:\.[0-9_]*+)?|\.[0-9][0-9_]*+)(?:[eE][+-]?[0-9_]+)?n?)"
    r"|(?P<text>\"(?:[^\"\\\n\r]++|\\(?:\r\n|[\s\S]))*+\"|'(?:[^'\\\n\r]++|\\(?:\r\n|[\s\S]))*+')"
    r"|(?P<mark>=>|\.\.\.|\?\.(?![0-9])|\?\?=?|\|\|=?|&&=?|[=!]==?|\*\*=?|\+\+|--"
    r"|<<=?|>{1,3}=|[-+*%&|^<]=|[]{}()\[;,.<>?:=!+*%&|^~@`-])"
    r"|(?P<slash>/)"
)
REGULAR = re.compile(
    r"/(?:[^/\\\[\n\r\u2028\u2029]|\\[^\n\r\u2028\u2029]"
    r"|\[(?:[^\]\\\n\r\u2028\u2029]|\\[^\n\r\u2028\u2029])*+\])++/[\w$]*"
)
TEMPLATE = re.compile(r"(?:[^`\\$]++|\\[\s\S]|\$(?!\{))*+")
ESCAPE = re.compile(
    r"\\(?:u\{([0-9a-fA-F]{1,8})\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})"
    r"|(\r\n|[\n\r\u2028\u2029])|([\s\S]))"
)
SINGLE = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}
ELEMENT = re.compile(r"<\s*+(?:>|[^\W\d]|\$)")
GENERIC = re.compile(r"<\s*+(?:const\s++)?[\w$]++\s*+(?:[,=]|extends\s++[^=\s])")
CALLED = re.compile(r"<\s*+([\w$]++)\s*+>\s*+\(")
CLOSED = re.compile(r"</\s*+([\w$]++)")
IN_TAG = re.compile(
    r"\s++|/\*(?:[^*]|\*(?!/))*+\*/|//[^\n\r]*|[\w$:.-]++|\"[^\"]*+\"|'[^']*+'"
    r"|(?P<end>/\s*+>)|(?P<mark>[{<>])|[\s\S]"
)
CHILDREN = re.compile(r"[^{<]*+")
CLOSING_TAG = re.compile(r"</[^>]*+>")
LINE_END = re.compile(r"\r\n|\n|\r")
# After these a slash starts a regular expression and < an element.
BEFORE_VALUE = frozenset(
    "return typeof instanceof in new delete void throw case do else yield await "
    "default extends".split()
)
CONDITIONS = frozenset(("if", "while", "for", "with", "switch", "catch"))
CLOSERS = {"(": ")", "[": "]", "{": "}", "${": "}", "`": "`", "<jsx": "jsx>"}


def unescape(text):
    """The value of a string. Marks of a broken escape stay as they are."""
    if "\\" not in text:
        return text

    def replace(match):
        code = match[1] or match[2] or match[3]
        if code:
            number = int(code, 16)
            return chr(number) if number < 0x110000 else ""
        return "" if match[4] else SINGLE.get(match[5], match[5])

    return ESCAPE.sub(replace, text)


class Tokens:
    """Lists with one entry for each token.

    what: the text of names and marks, or the kind. values: strings and numbers.
    starts: offsets. fresh: whether a new line begins before the token.
    match: for brackets, the position of the other one.
    """

    def __init__(self, text, *, typed=False, elements=True):
        self.text = text
        self.typed, self.elements = typed, elements
        self.what, self.values, self.starts, self.fresh = [], [], [], []
        self.match = {}
        self.special = set()  # brackets of conditions and of objects
        self.broken = False
        self.open = []
        self.counts = {")": 0, "]": 0, "}": 0}
        self.kept = []
        self.retried = False
        self.closed = None  # where elements end last, by their name
        self.lines = [0, *(m.end() for m in LINE_END.finditer(text))]
        self.halves = {}  # for << in types, the > of the second one
        self.scan()
        self.finish()
        self.angles = self.pair_angles() if typed else {}

    def place(self, index):
        """Line and column of a token, both from 1."""
        if index < len(self.starts):
            offset = self.starts[index]
        else:
            offset = len(self.text)
        line = bisect_right(self.lines, offset)
        return line, offset - self.lines[line - 1] + 1

    def add(self, what, start, value=None):
        self.what.append(what)
        self.values.append(value)
        self.starts.append(start)
        self.fresh.append(self.new_line)
        self.new_line = False

    # Brackets

    def push(self, mark, start, state=None):
        """Open a bracket. state says how to go on in a template or an element."""
        self.open.append((len(self.what), mark, state))
        if state is not None or mark in ("`", "<jsx"):
            self.kept.append(self.counts)
            self.counts = {")": 0, "]": 0, "}": 0}
        if CLOSERS[mark] in self.counts:
            self.counts[CLOSERS[mark]] += 1
        self.add(mark, start)

    def pop(self):
        index, mark, state = self.open.pop()
        if state is not None or mark in ("`", "<jsx"):
            self.counts = self.kept.pop()
        else:
            self.counts[CLOSERS[mark]] -= 1
        return index, mark, state

    def close(self, mark, start):
        """Close the nearest bracket of this kind. Return its state, or False."""
        if not self.counts.get(mark):
            self.broken = True
            return False
        while True:
            index, opened, state = self.pop()
            self.match[index] = len(self.what)
            if CLOSERS[opened] == mark:
                break
            self.broken = True
        self.match[len(self.what)] = index
        self.add(mark, start)
        return index, state

    def finish(self):
        """Brackets that are still open end with the file."""
        if self.open:
            self.broken = True
        for index, _, _ in self.open:
            self.match[index] = len(self.what)

    # Code

    def scan(self):
        text, position, size = self.text, 0, len(self.text)
        self.new_line = True
        self.value = False  # whether the last token ends a value
        self.no_pattern = 0  # no regular expression starts before this offset
        if text.startswith("#!"):
            position = LINE_END.search(text + "\n").start()
        while position < size:
            match = TOKEN.match(text, position)
            if match is None:
                # A stray character, or a string without an end on its line.
                self.broken = True
                self.value = True
                if text[position] in "\"'":
                    end = LINE_END.search(text, position)
                    position = end.start() if end else size
                else:
                    position += 1
                continue
            kind, end = match.lastgroup, match.end()
            if kind == "space":
                if not self.new_line and LINE_END.search(text, position, end):
                    self.new_line = True
            elif kind == "name":
                self.name(match[0], position)
            elif kind == "mark":
                end = self.mark(match[0], position, end)
            elif kind == "text":
                self.add(KINDS[TEXT], position, unescape(match[0][1:-1]))
                self.value = True
            elif kind == "number":
                self.add(KINDS[NUMBER], position, self.number(match[0]))
                self.value = True
            elif kind == "slash":
                end = self.slash(position)
            elif kind == "long":
                end = text.find("*/", position + 2)
                if end < 0:
                    self.broken = True
                    end = size
                else:
                    end += 2
                if not self.new_line and LINE_END.search(text, position, end):
                    self.new_line = True
            position = end

    @staticmethod
    def number(text):
        text = text.replace("_", "").removesuffix("n")
        try:
            return int(text, 0) if len(text) < 40 else None
        except ValueError:
            return None

    def name(self, text, start):
        if "\\" in text:
            text = unescape(text)
        after_dot = self.what and self.what[-1] in (".", "?.")
        self.add(text, start)
        self.value = after_dot or text not in BEFORE_VALUE

    def slash(self, start):
        text = self.text
        if not self.value and start >= self.no_pattern:
            match = REGULAR.match(text, start)
            if match:
                self.add(KINDS[PATTERN], start)
                self.value = True
                return match.end()
            self.broken = True
            end = LINE_END.search(text, start)
            self.no_pattern = end.start() if end else len(text)
        divides = text.startswith("/=", start)
        self.add("/=" if divides else "/", start)
        self.value = False
        return start + (2 if divides else 1)

    def mark(self, mark, start, end):
        what = self.what
        if mark in ("(", "["):
            before = what[-1] if what else ""
            dotted = len(what) > 1 and what[-2] in (".", "?.")
            self.push(mark, start)
            if mark == "(" and before in CONDITIONS and not dotted:
                self.special.add(len(what) - 1)
            self.value = False
        elif mark == "{":
            expression = self.starts_object()
            self.push(mark, start)
            if expression:
                self.special.add(len(what) - 1)
            self.value = False
        elif mark in (")", "]"):
            closed = self.close(mark, start)
            if closed:
                self.value = closed[0] not in self.special
        elif mark == "}":
            closed = self.close(mark, start)
            if closed:
                index, state = closed
                self.value = index in self.special
                if state is not None:
                    return self.template(end) if state == "`" else self.jsx(end, *state)
        elif mark == "`":
            self.push(mark, start)
            return self.template(end)
        elif mark == "<" and self.starts_element(start):
            self.push("<jsx", start)
            return self.jsx(start, 0, False, 0, ())
        elif mark in ("++", "--"):
            self.add(mark, start)
        elif mark == "!":
            self.value = self.typed and self.value and not self.new_line
            self.add(mark, start)
        else:
            self.add(mark, start)
            self.value = False
        return end

    def starts_object(self):
        """Whether { begins an object and not a block, as far as / and < need it."""
        if not self.what:
            return False
        before = self.what[-1]
        if before in ("=>", ";", "{", "}", ")", "do", "else", "try", "finally"):
            return False
        if before == ">" and self.typed:
            return False  # class A extends B<C> {
        if before == ":":
            index, mark, _ = self.open[-1] if self.open else (0, "", None)
            return mark != "{" or index in self.special
        return not self.value

    # Templates and JSX

    def again(self, start):
        """An end is missing. Read on behind the opening mark, but only once."""
        self.broken = True
        if self.retried:
            return len(self.text)
        self.retried = True
        for index in range(len(self.open) - 1, -1, -1):
            if self.open[index][1] in ("`", "<jsx"):
                first = index
        token, mark, _ = self.open[first]
        start = self.starts[token]
        while len(self.open) > first:
            self.pop()
        self.match = {
            index: other
            for index, other in self.match.items()
            if index < token and other < token
        }
        self.special = {index for index in self.special if index < token}
        self.new_line = self.fresh[token]
        for column in (self.what, self.values, self.starts, self.fresh):
            del column[token:]
        self.elements = self.elements and mark != "<jsx"
        self.value = False
        return start + 1

    def template(self, position):
        """Read text up to the next ${ or the end of the template."""
        end = TEMPLATE.match(self.text, position).end()
        if end > position:
            self.add(KINDS[TEXT], position, unescape(self.text[position:end]))
        if self.text.startswith("${", end):
            self.push("${", end, "`")
            self.value = False
            return end + 2
        if end >= len(self.text):
            return self.again(position)
        index, _, _ = self.pop()
        self.match[index] = len(self.what)
        self.match[len(self.what)] = index
        self.add("`", end)
        self.value = True
        return end + 1

    def starts_element(self, start):
        if self.value or not self.elements or not ELEMENT.match(self.text, start):
            return False
        if not self.typed:
            return True
        # <T>(a: T) => b is a type if nothing closes an element of that name.
        called = CALLED.match(self.text, start)
        if called and self.closed is None:
            self.closed = {m[1]: m.start() for m in CLOSED.finditer(self.text)}
        if called and self.closed.get(called[1], -1) < start:
            return False
        return not GENERIC.match(self.text, start)

    def jsx(self, position, depth, in_tag, angles, outer):
        """Read tags and their text. Only what stands in braces becomes tokens.

        outer: (depth, angles) of each tag around an element that is the bare value of
        an attribute, as in <A b=<C /> />.
        """
        text, size, last = self.text, len(self.text), ""
        while position < size:
            if in_tag:
                match = IN_TAG.match(text, position)
                position = match.end()
                if match["end"]:
                    depth, in_tag = depth - 1, False
                elif match["mark"] == "{":
                    self.push("{", position - 1, (depth, True, angles, outer))
                    self.value = False
                    return position
                elif match["mark"] == "<" and last == "=":
                    outer = (*outer, (depth, angles))
                    depth, angles = 1, 0
                elif match["mark"] == "<":
                    angles += 1
                elif match["mark"] == ">":
                    if angles:
                        angles -= 1
                    else:
                        in_tag = False
                last = last if match[0].isspace() else match[0]
            else:
                position = CHILDREN.match(text, position).end()
                if position >= size:
                    break
                if text[position] == "{":
                    self.push("{", position, (depth, False, 0, outer))
                    self.value = False
                    return position + 1
                closing = CLOSING_TAG.match(text, position)
                if closing:
                    depth, position = depth - 1, closing.end()
                else:
                    depth, in_tag, angles = depth + 1, True, 0
                    position += 1
            if depth <= 0 and not in_tag and outer:
                (*outer, (depth, angles)), in_tag, last = outer, True, ""
                outer = tuple(outer)
            elif depth <= 0 and not in_tag:
                index, _, _ = self.pop()
                self.match[index] = len(self.what)
                self.match[len(self.what)] = index
                self.add("jsx>", position - 1)
                self.value = True
                return position
        return self.again(position)

    # Type arguments

    def pair_angles(self):
        """The > for each < that can hold type arguments, by position."""
        pairs, waiting, outer, half = {}, [], [], self.halves
        for index, what in enumerate(self.what):
            if what == "<":
                waiting.append(index)
            elif what == "<<" and self.typed:
                waiting += (index, index)  # A<<T>(a: T) => b>
            elif what == ">":
                start = waiting.pop() if waiting else None
                if start is not None and self.what[start] == "<<" and start not in half:
                    if self.heads_function(index + 1):
                        half[start] = index
                    else:
                        waiting.pop()  # a shift
                elif start is not None:
                    pairs[start], self.what[start] = index, "<"
            elif what in CLOSERS and self.match.get(index, -1) > index:
                outer.append(waiting)
                waiting = []
            elif index in self.match:
                waiting = outer.pop() if outer else []
            elif what in NOT_IN_TYPES and waiting:
                if what != "const" or self.what[index - 1] not in ("<", "<<", ","):
                    waiting = []
        return pairs

    def heads_function(self, index):
        """Whether (...) => stands here."""
        after = self.match.get(index, len(self.what)) + 1
        return self.what[index : index + 1] == ["("] and self.what[
            after : after + 1
        ] == ["=>"]


NOT_IN_TYPES = frozenset(
    (
        *("&&", "||", "??", "==", "===", "!=", "!==", "++", "--", "+", "*", "/"),
        *("%", "**", "+=", "-=", "return", "if", "const", "let", "var", "throw"),
        *("<=", ">=", "case", "for", "while", ";"),
    )
)
