"""Functions of a Go project that make input harmless, told by what they do.

The engine follows a test through a function by itself. It cannot see that a loop lets
only letters through, or that a dialer refuses addresses of the own network. Where only
the name of a function says that it checks something, the result stays a question.
"""

import re

from . import go_syntax as go
from .go_routes import walk
from .go_types import Func, Global, strip

LANGUAGE = "go"
NOTHING = frozenset()
VAGUE = frozenset(("vague",))
FOR_PATHS = frozenset(("path-traversal",))
FOR_REQUESTS = frozenset(("ssrf",))
TEXTS = frozenset(("sql-injection", "command-injection", "xss", "code-injection"))
GIVES = re.compile(
    r"(?i)sanit|clean|escape|safe|secur|quote|encode|slug|normali[sz]e|strip|valid"
)
JUDGES = re.compile(
    r"(?i)valid|verif|allow|match|safe|permit|trust|check|local|relative|inside|within|"
    r"legal|legit|internal|private|blocked|forbidden"
)
PRIVATE = frozenset(
    "IsPrivate IsLoopback IsLinkLocalUnicast IsGlobalUnicast IsUnspecified".split()
)
RANGES = ("net.IPNet.Contains", "net/netip.Prefix.Contains")
DIALS = frozenset("DialContext Dial Control ControlContext DialTLSContext".split())
LETTERS = frozenset(
    f"unicode.{name}" for name in ("IsLetter", "IsDigit", "IsNumber", "In")
)
LISTS = frozenset(
    f"{library}.{name}"
    for library in ("strings", "bytes")
    for name in ("ContainsRune", "IndexRune", "IndexByte", "ContainsAny", "Contains")
)
# Signs that end a text or a command, or begin something new in it.
SPECIAL = frozenset("'\"`\\;|&$<>\n")
MAX_NODES = 600
MAX_DEPTH = 3


class Checks:
    def __init__(self, world):
        self.world, self.known = world, {}
        self.places, self.lookers = {}, None
        for function in world.functions:
            self.places.setdefault(function.path, []).append(function)

    def function(self, path, line):
        """The function that stands around a line."""
        best = None
        for one in self.places.get(path, ()):
            if one.node.line <= line and (
                best is None or one.node.line > best.node.line
            ):
                best = one
        return best

    def once(self, kind, function, make):
        """Worked out once. A function that calls itself adds nothing."""
        key = kind, function
        if key not in self.known:
            self.known[key] = NOTHING
            self.known[key] = make(function)
        return self.known[key]

    # Functions that let only some signs through

    def rules(self, function, kind):
        """The rules that a function settles. kind: see weakness_rules.Rules.proves."""
        kinds = function.signature[2] if function.signature else ()
        first = strip(kinds[0]) if kinds else None
        found = NOTHING
        if first in TEXT if not kind else kinds and strip(kinds[-1]) in ANSWERS:
            found |= self.once("signs", function, self.signs)
        found |= self.once("addresses", function, self.addresses)
        if found or not self.takes_text(function):
            return found
        if kind and any(map(open_folder, walk(function.node.body or ()))):
            return NOTHING  # what the engine sees of this test is all there is
        name = function.name.rpartition(".")[2]
        return VAGUE if (JUDGES if kind else GIVES).search(name) else NOTHING

    def takes_text(self, function):
        kinds = function.signature[1] if function.signature else ()
        for one in kinds:
            one = strip(one)
            if one in TEXT or one == ("named", "net/url.URL", ()):
                return True
        return False

    def signs(self, function):
        signs, ranged, loops = self.allowed(function.node.body or (), 0)
        if not (ranged and loops) or signs & SPECIAL:
            return NOTHING
        found = TEXTS
        if "/" not in signs:
            found |= {"path-traversal", "open-redirect"}
            if not signs & {".", ":"}:
                found |= {"ssrf"}
        return found

    def allowed(self, body, depth):
        """The signs that are named, whether ranges of letters are, and whether it is a
        loop over a text."""
        signs, ranged, loops = set(), False, False
        for number, node in enumerate(walk(body)):
            if number > MAX_NODES:
                return set(), False, False
            if isinstance(node, (go.For, go.Range)):
                loops = True
            elif isinstance(node, go.Binary):
                runes = {getattr(item, "rune", None) for item in node.items} - {None}
                if node.operator in ("<", "<=", ">", ">="):
                    ranged = ranged or bool(runes & set("azAZ09"))
                elif node.operator in ("==", "!="):
                    signs |= runes
            elif isinstance(node, go.Switch):
                for values, _ in node.cases:
                    signs |= {getattr(v, "rune", None) for v in values or ()} - {None}
            elif isinstance(node, go.Call) and isinstance(node.aim, tuple) and node.aim:
                aim = node.aim[0]
                if aim in LETTERS:
                    ranged = True
                elif aim == "strings.Map":
                    loops = True
                elif aim in LISTS and node.args:
                    text = self.text(node.args[0])
                    if sum(sign.isalnum() for sign in text) > 9:
                        ranged = True
                        signs |= {sign for sign in text if not sign.isalnum()}
            if depth < 2 and isinstance(node, (go.Call, go.Ident, go.Select)):
                aim = node.aim[0] if isinstance(node.aim, tuple) and node.aim else None
                if isinstance(aim, Func) and self.judges_sign(aim):
                    more = self.allowed(aim.node.body or (), depth + 1)
                    signs, ranged = signs | more[0], ranged or more[1]
        return signs, ranged, loops

    @staticmethod
    def judges_sign(function):
        kinds = function.signature[1] if function.signature else ()
        return any(strip(k) in SIGN for k in kinds)

    @staticmethod
    def text(node):
        if isinstance(node, (go.Ident, go.Select)) and isinstance(node.aim, Global):
            values = node.aim.node.values
            node = values[node.aim.index] if node.aim.index < len(values) else None
        return node.value or "" if isinstance(node, go.Text) else ""

    # Functions that refuse addresses of the own network

    def addresses(self, function):
        return FOR_REQUESTS if self.reaches(function) else NOTHING

    def reaches(self, function):
        """Whether a function, or one that it calls, looks at the kind of an address."""
        if self.lookers is None:
            self.lookers, users = set(), {}
            for one in self.world.functions:
                own, inner = self.looks(one.node.body or ())
                if own:
                    self.lookers.add(one)
                for item in inner:
                    users.setdefault(item, set()).add(one)
            found = self.lookers
            for _ in range(MAX_DEPTH):
                found = {user for one in found for user in users.get(one, ())}
                self.lookers |= found
        return function in self.lookers

    @staticmethod
    def looks(nodes):
        """Whether nodes look at the kind of an address, and the functions they name."""
        own, inner, waiting, seen = False, set(), [*nodes], set()
        while waiting:
            for node in walk([waiting.pop()]):
                aim = node.aim
                if isinstance(aim, Global) and aim not in seen:
                    seen.add(aim)
                    if any(
                        isinstance(v, (go.Closure, go.Ident)) for v in aim.node.values
                    ):
                        waiting += aim.node.values
                if isinstance(aim, tuple) and aim:
                    own = own or aim[0] in RANGES
                    inner |= {one for one in aim if isinstance(one, Func)}
                if isinstance(node, go.Call):
                    own = own or getattr(node.func, "name", "") in PRIVATE
        return own, inner

    def dials(self, function):
        """Whether requests of a function go through a dialer that refuses some."""
        return bool(self.once("dials", function, self.has_dialer))

    def has_dialer(self, function):
        makers = [function]
        if function.owner:
            own = f"{function.package}.{function.owner}"
            makers += [
                other
                for other in self.world.functions
                if other.package == function.package
                and other.owner is None
                and other.signature
                and any((strip(k) or ())[1:2] == (own,) for k in other.signature[2])
            ][:5]
        return any(self.dialer(one.node.body or (), 0, set()) for one in makers)

    def dialer(self, nodes, depth, seen):
        for node in walk(nodes):
            pairs = ()
            if isinstance(node, go.Composite):
                pairs = node.rows
            elif isinstance(node, go.Assign):
                pairs = zip(node.targets, node.values, strict=False)
            for name, value in pairs:
                if getattr(name, "name", "") in DIALS:
                    own, inner = self.looks([value])
                    if own or any(map(self.reaches, inner)):
                        return True
            aim = node.aim
            if isinstance(aim, tuple) and aim and isinstance(aim[0], Func):
                aim = aim[0]
                inner = aim.node.body or ()
            elif isinstance(aim, Global):
                inner = aim.node.values
            else:
                continue
            if depth < 2 and aim not in seen:
                seen.add(aim)
                if self.dialer(inner, depth + 1, seen):
                    return True
        return False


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


def open_folder(node):
    """Whether node compares the start of a path with a folder, but without the separator
    at its end. A name beside the folder, such as /srv/files-old, passes this test."""
    if not isinstance(node, go.Call) or node.aim != ("strings.HasPrefix",):
        return False
    last = fixed(node.args[-1]) if node.args else None
    text = last.value or "" if isinstance(last, go.Text) else ""
    return text.startswith("/") and not text.endswith("/")


SIGN = (("basic", "byte"), ("basic", "rune"), ("basic", "uint8"), ("basic", "int32"))
TEXT = (("basic", "string"), *(("list", kind) for kind in SIGN))
ANSWERS = (("basic", "bool"), ("basic", "error"))


def of(flow):
    found = flow.notes.get("go checks")
    if found is None:
        found = flow.notes["go checks"] = Checks(flow.project.linked(LANGUAGE).world)
    return found


def proves(flow, unit, kind, holds=True):
    if not unit.name:
        return NOTHING
    checks = of(flow)
    function = checks.function(unit.id[0], unit.line)
    if function is None or function.name != unit.name:
        return NOTHING
    return checks.rules(function, kind)


def excused(flow, unit, site, sink):
    """A request whose dialer looks at the address before it connects."""
    if sink.rule != "ssrf":
        return False
    checks = of(flow)
    function = checks.function(unit.id[0], site.line)
    return function is not None and checks.dials(function)
