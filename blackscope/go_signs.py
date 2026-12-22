"""What a Go function does with the signs of a text, found by trying some of them.

A function that looks at a text sign by sign is worked through once for each sign that
could do harm. Nothing is run: only comparisons and lists of signs are worked out here,
and where the code does something else, nothing is said about the function.
"""

from . import go_syntax as go
from .go_routes import walk
from .go_types import Func, Global, strip

SIGN = (("basic", "byte"), ("basic", "rune"), ("basic", "uint8"), ("basic", "int32"))
TEXT = (("basic", "string"), *(("list", kind) for kind in SIGN))
# Signs that end a text or a command, or begin something new in it.
SPECIAL = "'\"`\\;|&$<>\n"
OTHERS = "/.:@%#?=(){}[]~*! "
LETTERS = "azAZ09_-"
KINDS = {
    "unicode.IsLetter": str.isalpha,
    "unicode.IsDigit": str.isdigit,
    "unicode.IsNumber": str.isnumeric,
    "unicode.IsSpace": str.isspace,
    "unicode.IsUpper": str.isupper,
    "unicode.IsLower": str.islower,
    "unicode.IsControl": lambda sign: not sign.isprintable(),
}
SEARCHES = {"ContainsRune", "IndexRune", "IndexByte", "ContainsAny", "Contains"}
MAX_STEPS = 6000
FALLS, STOPS = "falls", "stops"


class Unknown(Exception):
    pass


def fixed(node):
    """What stands for a constant of the project, otherwise the node itself."""
    for _ in range(3):
        aim = getattr(node, "aim", None)
        if not isinstance(aim, Global) or not aim.node.constant:
            break
        if aim.index >= len(aim.node.values):
            break
        node = aim.node.values[aim.index]
    return node


def number(nodes, name):
    """The number that a name has as a variable in these statements."""
    for node in walk(nodes):
        if isinstance(node, go.Ident) and node.name == name:
            if isinstance(node.aim, int):
                return node.aim
    return None


class Trial:
    """One sign goes through the body of a loop. A value is a number for a sign, True,
    False, or None if it is not known."""

    def __init__(self, sign):
        self.sign, self.steps, self.depth = ord(sign), 0, 0

    # Values

    def value(self, node, known):
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise Unknown
        node = fixed(node)
        if isinstance(node, go.Ident):
            if isinstance(node.aim, int):
                return known.get(node.aim)
            return {"true": True, "false": False}.get(node.name)
        if isinstance(node, go.Number):
            return ord(node.rune) if node.rune else node.value
        if isinstance(node, go.Index):
            return self.sign if strip(node.base.type) in TEXT else None
        if isinstance(node, go.Unary):
            found = self.value(node.value, known)
            if node.operator == "!":
                return None if found is None else not found
            return -found if node.operator == "-" and type(found) is int else None
        if isinstance(node, go.Binary):
            return self.binary(node, known)
        if isinstance(node, go.Call):
            return self.call(node, known)
        return None

    def binary(self, node, known):
        if node.operator in ("&&", "||"):
            ends, sure = node.operator == "||", True
            for item in node.items:
                found = self.value(item, known)
                if found is ends:
                    return ends
                sure = sure and found is not None
            return not ends if sure else None
        if len(node.items) != 2:
            return None
        left, right = (self.value(item, known) for item in node.items)
        if left is None or right is None:
            return None
        return {
            "==": lambda: left == right,
            "!=": lambda: left != right,
            "<": lambda: left < right,
            "<=": lambda: left <= right,
            ">": lambda: left > right,
            ">=": lambda: left >= right,
        }.get(node.operator, lambda: None)()

    def call(self, node, known):
        if node.aim == "convert":
            return self.value(node.args[0], known) if node.args else None
        aim = node.aim[0] if isinstance(node.aim, tuple) and node.aim else None
        if isinstance(aim, Func):
            return self.judged(aim, [self.value(arg, known) for arg in node.args])
        if not isinstance(aim, str):
            return None
        library, _, name = aim.rpartition(".")
        if aim in KINDS and node.args:
            sign = self.value(node.args[0], known)
            return None if sign is None else KINDS[aim](chr(sign))
        if library in ("strings", "bytes") and name in SEARCHES and len(node.args) == 2:
            text, sign = fixed(node.args[0]), self.value(node.args[1], known)
            if isinstance(text, go.Text) and text.value is not None and sign:
                place = text.value.find(chr(sign))
                return place if name.startswith("Index") else place >= 0
        return None

    def judged(self, function, values):
        """What another function of the project says about one sign."""
        names = [name for name, _ in function.node.shape.parameters]
        body = function.node.body or ()
        if len(names) != len(values) or self.depth > 2:
            return None
        self.depth += 1
        known = {number(body, n): v for n, v in zip(names, values, strict=True)}
        ends = self.statements(body, known)
        self.depth -= 1
        found = {end[1] if end[0] == "returns" else None for end in ends}
        return found.pop() if len(found) == 1 else None

    # Statements. Each gives the ways on: (how it ends, value, whether the sign is kept).

    def statements(self, nodes, known, kept=False):
        ways = {(FALLS, None, kept)}
        for node in nodes:
            before, ways = ways, set()
            for how, value, kept in before:
                if how == FALLS:
                    ways |= self.statement(node, known, kept)
                else:
                    ways.add((how, value, kept))
        return ways

    def statement(self, node, known, kept):
        if isinstance(node, go.If):
            for item in node.first:
                self.statement(item, known, kept)
            found = self.value(node.test, known)
            ways = set()
            if found is not False:
                ways |= self.statements(node.body, dict(known), kept)
            if found is not True:
                ways |= self.statements(node.orelse, dict(known), kept)
            return ways
        if isinstance(node, go.Switch):
            return self.switch(node, known, kept)
        if isinstance(node, go.Return):
            return {("returns", self.answer(node.values, known), kept)}
        if isinstance(node, go.Jump):
            if node.label or node.kind not in ("continue", "break"):
                raise Unknown
            return {(STOPS if node.kind == "break" else "continues", None, kept)}
        if isinstance(node, go.Body):
            return self.statements(node.body, known, kept)
        if isinstance(node, go.Assign):
            for target, value in zip(node.targets, node.values, strict=False):
                if isinstance(target, go.Ident) and strip(target.type) in SIGN:
                    if isinstance(target.aim, int):
                        known[target.aim] = self.value(value, known)
                else:
                    kept = kept or self.holds(value, known)
            return {(FALLS, None, kept)}
        if isinstance(node, go.Call):
            return {(FALLS, None, kept or self.holds(node.args, known))}
        if isinstance(node, go.Declare):
            return {(FALLS, None, kept)}
        raise Unknown

    def switch(self, node, known, kept):
        for item in node.first:
            self.statement(item, known, kept)
        subject = self.value(node.subject, known) if node.subject else True
        ways, left = set(), None
        for values, body in node.cases:
            if values is None:
                left = body
                continue
            found = [self.value(value, known) for value in values]
            if subject is None or None in found and subject not in found:
                ways |= self.statements(body, dict(known), kept)
            elif subject in found:
                return self.leave(ways | self.statements(body, dict(known), kept))
        ways |= self.statements(left or (), dict(known), kept)
        return self.leave(ways)

    @staticmethod
    def leave(ways):
        """break leaves the switch, not the loop around it."""
        return {(FALLS if how == STOPS else how, v, kept) for how, v, kept in ways}

    def holds(self, nodes, known):
        """Whether the sign itself is in an expression."""
        for node in walk([nodes]):
            if strip(getattr(node, "type", None)) in SIGN:
                found = self.value(node, known)
                if found is None or type(found) is int and found == self.sign:
                    return True
        return False

    def answer(self, values, known):
        """True or False. An error is True, and no error is False."""
        if not values:
            return None
        last = values[-1]
        if isinstance(last, go.Ident) and last.name == "nil":
            return False
        if last.type == ("basic", "error") or strip(last.type) == ("basic", "error"):
            return True
        return self.value(last, known)


def loop(function):
    """(statements, variables that hold the sign, whether it is a function for
    strings.Map) of the one loop over a text, or None."""
    found = []
    for node in walk(function.node.body or ()):
        if isinstance(node, go.Range) and strip(node.base.type) in TEXT:
            held = [t.aim for t in node.targets[1:] if isinstance(t, go.Ident)]
            found.append((node.body, held, False))
        elif isinstance(node, go.For) and node.test is not None:
            if any(item.aim == ("builtin.len",) for item in walk([node.test])):
                found.append((node.body, [], False))
        elif isinstance(node, go.Call) and node.aim == ("strings.Map",) and node.args:
            maker = node.args[0]
            aim = maker.aim[0] if isinstance(maker.aim, tuple) else None
            made = (
                maker if isinstance(maker, go.Closure) else getattr(aim, "node", None)
            )
            if made is None or not made.body or not made.shape.parameters:
                return None
            name = made.shape.parameters[0][0]
            found.append((made.body, [number(made.body, name)], True))
    return found[0] if len(found) == 1 else None


def trial(function):
    """{sign: ways} for each sign, or None if the function does something else."""
    found = loop(function)
    if found is None:
        return None
    body, held, maps = found
    ways = {}
    try:
        for sign in SPECIAL + OTHERS + LETTERS:
            known = dict.fromkeys(held, ord(sign))
            ways[sign] = Trial(sign).statements(body, known)
            if maps:
                ways[sign] = {
                    ("continues", None, value is None or value == ord(sign))
                    for how, value, _ in ways[sign]
                    if how == "returns"
                }
    except (Unknown, RecursionError):
        return None
    return ways


def refused(function):
    """(signs that a function refuses, what it answers then), or None."""
    ways = trial(function)
    if not ways:
        return None
    ends = {way[1] for some in ways.values() for way in some if way[0] == "returns"}
    if len(ends) != 1 or any(way[0] == STOPS for some in ways.values() for way in some):
        return None
    answer = ends.pop()
    if answer is not True and answer is not False:
        return None
    return {
        s for s, some in ways.items() if all(w[0] == "returns" for w in some)
    }, answer


def removed(function):
    """Signs that are not in the text any more which a function gives back."""
    ways = trial(function)
    if not ways or any(way[0] == STOPS for some in ways.values() for way in some):
        return set()
    if any(way[2] for way in ways["a"]):
        return {s for s, some in ways.items() if not any(way[2] for way in some)}
    found = refused(function)
    kinds = function.signature[2] if function.signature else ()
    if found and len(kinds) > 1 and strip(kinds[-1]) == ("basic", "error"):
        return found[0] if found[1] is True else set()
    return set()
