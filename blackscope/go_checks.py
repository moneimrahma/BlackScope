"""Functions of a Go project that make input harmless, told by what they do.

The engine follows a test through a function by itself. It cannot see that a loop lets
only letters through, or that a dialer refuses addresses of the own network. Where only
the name of a function says that it checks something, the result stays a question.
"""

import re

from . import go_signs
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
    r"legal|legit|stays|under|escap|travers|contain|internal|private|blocked|forbidden|risky|"
    r"(?:own|same|current).*(?:site|host|url|address|origin|domain)"
)
# Such a function also looks at a whole record, not only at a text.
VERIFIES = re.compile(r"(?i)verif|valid|signature|sanit")
SIMPLE = re.compile(r"(?:strings|bytes|builtin|unicode|strconv|errors|fmt)\b")
PRIVATE = frozenset(
    "IsPrivate IsLoopback IsLinkLocalUnicast IsGlobalUnicast IsUnspecified".split()
)
RANGES = ("net.IPNet.Contains", "net/netip.Prefix.Contains")
DIALS = frozenset("DialContext Dial Control ControlContext DialTLSContext".split())
# Where the name of a function says that it looks for something bad.
AGAINST = re.compile(
    r"(?i)(?:^|_)(?:is|has|contains?|check|matches)?_?(?:private|internal|local(?!e)|"
    r"loopback|reserved|block|bad|unsafe|invalid|forbid|denied|disallow|illegal|danger|risky)"
)
LOCAL = re.compile(r"(?i)local|internal")  # good for a path, and bad for an address
GETS = tuple(f"net/http.{name}" for name in ("Get", "Head", "Post", "PostForm"))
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

    def rules(self, function, kind, holds=None):
        """The rules that a function settles. kind: see weakness_rules.Rules.proves.
        holds: whether what it gives back is true. An error is true."""
        kinds = function.signature[2] if function.signature else ()
        first, last = (strip(kinds[0]), strip(kinds[-1])) if kinds else (None, None)
        found = NOTHING
        if not kind and first in go_signs.TEXT:
            found |= self.once("removed", function, self.removed)
        elif kind and last in ANSWERS:
            signs, answer = self.once("refused", function, self.refused) or ((), None)
            if holds is not None and holds is not answer:
                found |= settled(signs)
        name = function.name.rpartition(".")[2]
        good = None  # the answer that says that all is well
        if kind and last == ("basic", "error"):
            good = False
        elif kind and last in ANSWERS:
            good = not AGAINST.match(name)
        fits = good is None or holds is None or holds is good
        if fits:
            found |= self.once("addresses", function, self.addresses)
            if kind and holds and last == ("basic", "bool"):
                if self.once("listed", function, self.listed):
                    return frozenset(("*",))
        if found:
            return found
        name_says = JUDGES if kind else GIVES
        if not self.takes_text(function):
            whole = function.signature and function.signature[1]
            return VAGUE if kind and whole and VERIFIES.search(name) else NOTHING
        if kind and go_signs.several(function):
            # Which of the texts it looks at is not known here.
            if self.once("trial", function, self.tried):
                return VAGUE
        if not fits and not LOCAL.search(name):
            return NOTHING
        if kind and any(map(open_folder, walk(function.node.body or ()))):
            return NOTHING  # what the engine sees of this test is all there is
        if (
            kind
            and last == ("basic", "bool")
            and self.once("deep", function, self.deep)
        ):
            return VAGUE
        if kind and len(kinds) == 1 and last == ("basic", "error"):
            if self.once("refuses", function, self.refuses):
                return VAGUE
        return VAGUE if name_says.search(name) else NOTHING

    @staticmethod
    def refuses(function):
        """Whether an error comes from a test of something else than another error."""
        for node in walk(function.node.body or ()):
            if not isinstance(node, go.If) or go_signs.empty(node.test):
                continue
            names = {getattr(item, "name", "") for item in walk([node.test])}
            if "nil" in names or "len" in names:
                continue
            for item in node.body:
                if isinstance(item, go.Return) and item.values:
                    if getattr(item.values[-1], "name", "") != "nil":
                        return True
        return False

    @staticmethod
    def tried(function):
        return go_signs.trial(function, alone=False) is not None

    @staticmethod
    def deep(function):
        """Whether an answer comes from more than the words and signs of a text."""
        if go_signs.trial(function) is not None:
            return False
        return any(
            isinstance(node, go.Call)
            and node.aim != "convert"
            and not (
                isinstance(node.aim, tuple)
                and node.aim
                and isinstance(node.aim[0], str)
                and SIMPLE.match(node.aim[0])
            )
            for node in walk(function.node.body or ())
        )

    @staticmethod
    def listed(function):
        """for _, one := range list { if one == text { return true } } return false"""
        body = [node for node in function.node.body or ()]
        if len(body) != 2 or not isinstance(body[0], go.Range):
            return False
        loop, end = body
        if not isinstance(end, go.Return) or len(loop.body) != 1:
            return False
        test = loop.body[0]
        if not isinstance(test, go.If) or test.orelse or len(loop.targets) != 2:
            return False
        one, two = test.body[-1:], end.values
        if not one or not isinstance(one[0], go.Return) or len(one[0].values) != 1:
            return False
        if [getattr(v, "name", "") for v in (*one[0].values, *two)] != [
            "true",
            "false",
        ]:
            return False
        compare = test.test
        if not isinstance(compare, go.Binary) or compare.operator != "==":
            return False
        aims = {getattr(item, "aim", None) for item in compare.items}
        names = [name for name, _ in function.node.shape.parameters]
        given = {go_signs.number(function.node.body, name) for name in names}
        own = loop.targets[1].aim
        return own in aims and loop.base.aim in given and bool((aims - {own}) & given)

    def takes_text(self, function):
        kinds = function.signature[1] if function.signature else ()
        for one in kinds:
            one = strip(one)
            if one in go_signs.TEXT or one == ("named", "net/url.URL", ()):
                return True
        return False

    @staticmethod
    def removed(function):
        return settled(go_signs.removed(function))

    @staticmethod
    def refused(function):
        return go_signs.refused(function)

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

    @staticmethod
    def several(function):
        """Whether a function has more than one client, so that a dialer may belong to
        another one than that which makes the request."""
        clients = set()
        for node in walk(function.node.body or ()):
            if getattr(node, "name", "") == "DefaultClient":
                return True
            if (strip(node.type) or ())[1:2] != ("net/http.Client",):
                continue
            if isinstance(node, go.Composite):
                clients.add(node)
            elif isinstance(node, (go.Ident, go.Select, go.Call)):
                aim = node.aim
                if isinstance(aim, tuple) and aim and isinstance(aim[0], Func):
                    aim = aim[0]
                if isinstance(aim, (Global, Func)):
                    clients.add(aim)
                elif isinstance(node, go.Select):
                    clients.add(node.name)
        return len(clients) > 1

    def client(self, function, line):
        """What makes the client of a request in this line, or None if that is not seen."""
        made = {}  # {local variable: what it is made from}
        for item in walk(function.node.body or ()):
            if isinstance(item, go.Assign):
                for target, value in zip(item.targets, item.values, strict=False):
                    if isinstance(target, go.Ident) and isinstance(target.aim, int):
                        made.setdefault(target.aim, []).append(value)
        for node in walk(function.node.body or ()):
            base = (
                getattr(node.func, "base", None) if isinstance(node, go.Call) else None
            )
            if base is None or node.line != line:
                continue
            if (strip(base.type) or ())[1:2] != ("net/http.Client",):
                continue
            if isinstance(base.aim, Global):
                return base.aim.node.values or None
            if isinstance(base, go.Ident) and len(made.get(base.aim, ())) == 1:
                found, seen = made[base.aim], {base.aim}
                for value in found:  # and what the variables in it are made from
                    for item in walk([value]):
                        if isinstance(item, go.Ident) and item.aim not in seen:
                            seen.add(item.aim)
                            found += made.get(item.aim, ())
                return found
        return None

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
        return any(
            self.dialer(one.node.body or (), 0, set())
            and (one is function or not self.several(one))
            for one in makers
        )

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


def settled(signs):
    """The rules for which a text without these signs is harmless."""
    found = NOTHING
    if signs and set(go_signs.SPECIAL) <= set(signs):
        found |= TEXTS
        if "/" in signs:
            found |= {"path-traversal", "open-redirect"}
            if ":" in signs and "." in signs:
                found |= {"ssrf"}
    return found


def open_folder(node):
    """Whether node compares the start of a path with a folder, but without the separator
    at its end. A name beside the folder, such as /srv/files-old, passes this test."""
    if not isinstance(node, go.Call) or node.aim != ("strings.HasPrefix",):
        return False
    last = go_signs.fixed(node.args[-1]) if node.args else None
    text = last.value or "" if isinstance(last, go.Text) else ""
    return text.startswith("/") and not text.endswith("/")


ANSWERS = (("basic", "bool"), ("basic", "error"))


def of(flow):
    found = flow.notes.get("go checks")
    if found is None:
        found = flow.notes["go checks"] = Checks(flow.project.linked(LANGUAGE).world)
    return found


def proves(flow, unit, kind, holds=None):
    if not unit.name:
        return NOTHING
    checks = of(flow)
    function = checks.function(unit.id[0], unit.line)
    if function is None or function.name != unit.name:
        return NOTHING
    return checks.rules(function, kind, holds)


def excused(flow, unit, site, sink):
    """A request whose dialer looks at the address before it connects."""
    if sink.rule != "ssrf" or any(aim.name in GETS for aim in site.aims):
        return False  # http.Get uses the client that all share
    checks = of(flow)
    function = checks.function(unit.id[0], site.line)
    if function is None or not checks.dials(function):
        return False
    if (made := checks.client(function, site.line)) is not None:
        return checks.dialer(made, 0, set())
    return not checks.several(function)
