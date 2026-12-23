"""Whether a test on the way of some input was not understood, in Go.

The engine knows many checks by what they do. An app has others: it looks the input up in a
list of its own, or asks a function that nobody can judge from outside. If such a test
stands before a dangerous call and can leave the function, the result is a question.
"""

import re

from . import go_access
from . import go_syntax as go
from .go_routes import children, flat, walk
from .go_types import Func
from .weakness_rules import GIVEN, PASSED

TESTED = (
    "A test before this call looks at the input. Does it only let safe values through?"
)
EARLY = "Something that runs before this looks at the same part of the address. Does it only let safe values through?"
PARTS = frozenset("PathValue Param URLParam URLParamFromCtx Params ByName".split())
CLIENT = "Is this compared with the addresses that the client registered?"
CLIENTS = re.compile(r"(?i)redirect_?ur[il]|callback_?ur[il]")
STATE = "Is this state compared with the one that the visitor was given?"
RAW = "Browsers encode this part of an address. Is it decoded before it gets here?"
EXAMPLE = "This is in a folder with examples. Is it used by the app?"
EXAMPLES = re.compile(r"(?i)(?:^|/)_?(?:examples?|samples?|demos?)/")
TAKEN = "Signs are taken out of the input or doubled before this. Is that enough here?"
UNUSED = "Does anything still use this function?"
APART = "No program in this project uses this folder. Does it still run somewhere?"
ROLE = "A check for a role was seen before this. Whom does it let in?"
# Functions of the standard library that compare input with something of the app.
COMPARE = frozenset(
    (
        *("strings.EqualFold", "slices.Contains", "slices.Index", "slices.IndexFunc"),
        *("slices.ContainsFunc", "crypto/subtle.ConstantTimeCompare"),
        *("crypto/hmac.Equal", "bytes.Equal", "reflect.DeepEqual"),
    )
)
STORES = "database/sql", "gorm.io/", "github.com/jinzhu/gorm", "github.com/jmoiron/"
# What a store answers to these says nothing about the input.
WRITES = frozenset("Create Save Update Updates Delete Exec ExecContext Insert".split())
ENTRY = "Input: name of an entry in an archive"
ENDS = frozenset(
    "panic Exit Fatal Fatalf Fatalln Panic Panicf Abort AbortWithStatus AbortWithError "
    "AbortWithStatusJSON Goexit".split()
)
# Methods that a library calls by their name.
CALLED = frozenset("ServeHTTP ServeDNS Handle Handler Execute Run main init".split())
MAX_ROUNDS = 40
SENT, PAGE = "sent", "page"


class Doubts:
    """Made once for a project."""

    def __init__(self, world):
        self.world, self.by_path, self.known = world, {}, None
        self.ends = {}
        self.reached = self.admins = None
        self.packages = {
            source.path: package
            for package in world.packages.values()
            for source in package.sources
        }
        self.early = None  # {part of the address: functions that read it beforehand}
        for function in world.functions:
            self.by_path.setdefault(function.path, []).append(function)

    def question(self, steps, vague, kind):
        """A question about a result with these steps, or None. kind: SENT, PAGE or None."""
        way = [(step, self.function(step)) for step in steps]
        if any(function is None for _, function in way):
            return None  # a value of a package
        for step, _ in way:
            if idle := self.idle(step):
                return idle
        if self.before(way[0][1], steps[0].line):
            return EARLY
        for node in walk(way[0][1].node.body or ()):
            if node.line == steps[0].line:
                said = getattr(node, "value", None) or getattr(node, "name", None)
                if isinstance(said, str) and CLIENTS.search(said):
                    return CLIENT
                if said == "state" and kind == SENT:
                    return STATE
                if said == "RawQuery" and kind == PAGE:
                    return RAW
        look, position = None, 0
        while position < len(way):
            step, function = way[position]
            last = position
            while last + 1 < len(way) and way[last + 1][1] is function:
                last += 1
                if way[last - 1][0].what == PASSED and way[last][0].what != GIVEN:
                    last -= 1
                    break  # it calls itself
            before, look = look, Look(function, way[last][0].line, vague, self.ends)
            if before is None or step.what == GIVEN:
                look.made(step.line)
            else:
                look.handed(before)
            if look.doubted():
                return TESTED
            if look.changed():
                return TAKEN
            position = last + 1
        return None

    def idle(self, step):
        """A question if the code at this step never runs, only shows how something is
        done, or if a check for a role stands before it."""
        if EXAMPLES.search(step.path):
            return EXAMPLE
        if not self.runs(step.path):
            return APART
        function = self.function(step)
        if function is None:
            return None
        if not self.used(function):
            return UNUSED
        if self.admins is None:
            self.admins = go_access.for_admins(self.world)
        return ROLE if function in self.admins else None

    def runs(self, path):
        """Whether a program of the project imports the folder of a file. A project
        without a program is a library, of which nobody can say that here."""
        if self.reached is None:
            waiting = [
                package
                for package in self.world.packages.values()
                if package.name == "main"
                and any(s.path not in self.world.tests for s in package.sources)
                and not EXAMPLES.search(package.sources[0].path)
            ]
            self.reached = set()
            while waiting:
                package = waiting.pop()
                if package.path in self.reached:
                    continue
                self.reached.add(package.path)
                for source in package.sources:
                    for _, name in source.file.imports:
                        if other := self.world.packages.get(self.world.found(name)):
                            waiting.append(other)
        package = self.packages.get(path)
        return not self.reached or not package or package.path in self.reached

    def function(self, step):
        found = None
        for one in self.by_path.get(step.path, ()):
            if one.node.line <= step.line <= (one.node.end or one.node.line):
                found = one
        return found

    def used(self, function):
        """Whether the name of a function stands anywhere apart from its own place."""
        if self.known is None:
            self.known = set(CALLED)
            for one in self.world.functions:
                own = one.name.rpartition(".")[2]
                for node in walk(one.node.body or ()):
                    if isinstance(node, (go.Ident, go.Select)) and node.name != own:
                        self.known.add(node.name)
            for package in self.world.packages.values():
                for source in package.sources:
                    for node in walk(source.file.values):
                        if isinstance(node, (go.Ident, go.Select)):
                            self.known.add(node.name)
        return function.name.rpartition(".")[2] in self.known

    def before(self, function, line):
        """Whether something that runs before the handlers reads the same part of the
        address, such as a middleware that looks up the shop with this name."""
        if self.early is None:
            self.early = {}
            for one in self.world.functions:
                nodes = [*walk(one.node.body or ())]
                names = {name for node in nodes for name in asked(node)}
                if names and any(map(goes_on, nodes)):
                    for name in names:
                        self.early.setdefault(name, set()).add(one)
        return any(
            self.early.get(name, set()) - {function}
            for node in walk(function.node.body or ())
            if node.line == line
            for name in asked(node)
        )


def asked(node):
    """The name of a part of the address that a call reads."""
    if isinstance(node, go.Call) and getattr(node.func, "name", "") in PARTS:
        return [arg.value for arg in node.args if isinstance(arg, go.Text)]
    if isinstance(node, go.Index) and isinstance(node.base, go.Call):
        if getattr(node.base.func, "name", "") == "Vars":
            return [key.value for key in node.keys if isinstance(key, go.Text)]
    return []


def goes_on(node):
    """Whether a call hands the request on to the next handler."""
    return isinstance(node, go.Call) and (
        getattr(node.func, "name", "") in ("Next", "ServeHTTP", "next")
        or isinstance(node.func, go.Ident)
        and isinstance(node.func.aim, int)
        and any(getattr(arg, "name", "") in ("w", "c", "ctx") for arg in node.args)
    )


class Look:
    """One function between the place where input arrives in it and the line where it goes
    on. fields says which parts of a record matter, None for all of them."""

    def __init__(self, function, goal, vague, ends):
        self.function, self.goal, self.vague = function, goal, vague
        self.ends = ends  # {node: its last line}, for all functions
        self.body = function.node.body or []
        self.fields = {}  # {local variable with input: its fields that matter, or None}
        self.strict = set()  # variables of which nothing but these fields is input
        self.answers = set()  # what was found out about the input
        self.start = 0
        self.inline = False
        self.found = False

    # Where the input is at first

    def parameters(self):
        """The numbers of the parameters by position, as go_types gives them."""
        node, count, found = self.function.node, 0, []
        if node.receiver and node.receiver[0] not in (None, "_"):
            count += 1
        self.receiver = count
        for name, _ in node.shape.parameters:
            count += name not in (None, "_")
            found.append(count if name not in (None, "_") else None)
        return found

    def made(self, line):
        """The input is made or arrives in this line."""
        self.start, found = line, set()
        called = set()
        for node in walk(self.body):
            if isinstance(node, go.Call):
                part = node.func
                while isinstance(part, go.Select):
                    called.add(id(part))
                    part = part.base
            if isinstance(node, (go.Assign, go.Declare, go.Range)) and within(
                node, line, self.ends
            ):
                found.update(targets(node))
            if node.line != line:
                continue
            if isinstance(node, go.Unary) and node.operator == "&":
                found.update(numbers(node.value))
            elif isinstance(node, go.Select) and id(node) not in called:
                base = node.base
                while isinstance(base, go.Select):
                    node, base = base, base.base
                if isinstance(base, go.Ident) and isinstance(base.aim, int):
                    self.fields.setdefault(base.aim, set()).add(node.name)
                    self.strict.add(base.aim)
        self.inline = not found
        self.seed(found)

    def handed(self, before):
        """The function before hands the input over."""
        mine, found = self.parameters(), set()
        name = self.function.name.rpartition(".")[2]
        for call in walk(before.body):
            if not isinstance(call, go.Call) or not within(
                call, before.goal, self.ends
            ):
                continue
            aim = call.aim if isinstance(call.aim, tuple) else ()
            said = getattr(call.func, "name", "")
            if self.function not in aim and said != name:
                continue
            for number, arg in enumerate(call.args):
                inline = before.inline and before.start == before.goal
                fresh = inline and not isinstance(arg, (go.Ident, go.Text, go.Number))
                if before.mentions(arg) or fresh:
                    found.add(mine[min(number, len(mine) - 1)] if mine else None)
            base = getattr(call.func, "base", None)
            if self.receiver and base is not None and before.mentions(base):
                found.add(self.receiver)
        self.seed(found - {None} or {one for one in mine if one})

    def seed(self, found):
        """Of a record, only the parts count from which the value at the end is made."""
        made, parts, seen = {}, {}, set()
        for node in walk(self.body):
            if isinstance(node, (go.Assign, go.Declare, go.Range)):
                values = [node.base] if isinstance(node, go.Range) else node.values
                names = targets(node, True)
                for index, number in enumerate(names):
                    if number is not None and values:
                        value = values[index if len(values) == len(names) else 0]
                        made.setdefault(number, []).append(value)
        waiting = [
            node
            for node in walk(self.body)
            if node.line == self.goal and isinstance(node, (go.Call, go.Composite))
        ]
        waiting = waiting[:1] or [*flat(self.body)]
        while waiting:
            node = waiting.pop()
            number = getattr(node, "aim", None) if isinstance(node, go.Ident) else None
            if isinstance(node, go.Select) and isinstance(node.base, go.Ident):
                number = node.base.aim
                if (
                    isinstance(number, int)
                    and parts.setdefault(number, set()) is not None
                ):
                    parts[number].add(node.name)
            elif isinstance(number, int):
                parts[number] = None
            if isinstance(number, int) and number not in seen:
                seen.add(number)
                waiting += [
                    value for value in made.get(number, ()) if value is not None
                ]
            if not (isinstance(node, go.Select) and isinstance(node.base, go.Ident)):
                waiting += children(node)
        for number in found & seen or found:
            self.fields[number] = parts.get(number)
            self.strict.discard(number)

    # What the code says

    def mentions(self, node, known=None):
        waiting = [node]
        while waiting:
            node = waiting.pop()
            if isinstance(node, go.Select) and isinstance(node.base, go.Ident):
                aim = node.base.aim
                if known is None and isinstance(aim, int) and aim in self.fields:
                    some = self.fields[aim]
                    if some is None or node.name in some:
                        return True
                    if not isinstance(node.type, tuple) or node.type[0] != "func":
                        continue
                    if aim in self.strict:
                        continue
                    return True  # a method of the record
            if isinstance(node, go.Ident) and isinstance(node.aim, int):
                if known is not None:
                    if node.aim in known:
                        return True
                elif node.aim in self.fields and node.aim not in self.strict:
                    return True
                continue
            waiting += children(node)
        return False

    def asks(self, node):
        """Whether something is asked about the input that only the app can answer."""
        written = set()
        for item in walk([node]):
            if isinstance(item, go.Index) and item.keys:
                base = item.base.type
                while base and base[0] == "pointer":
                    base = base[1]
                if (not base or base[0] != "list") and any(
                    map(self.mentions, item.keys)
                ):
                    return True
            if not isinstance(item, go.Call) or item.aim == "convert":
                continue
            if isinstance(item.func, go.Closure):
                continue
            aim = item.aim if isinstance(item.aim, tuple) else ()
            name = aim[0] if aim else "?"
            if isinstance(name, str) and not (
                self.vague(name) or name.startswith(STORES) or name in COMPARE
            ):
                continue
            if isinstance(name, str) and name.rpartition(".")[2] in WRITES:
                written.update(map(id, walk([item])))
            if id(item) in written:
                continue
            base = getattr(item.func, "base", None)
            if any(map(self.mentions, item.args)) or (
                isinstance(name, Func) and base is not None and self.mentions(base)
            ):
                return True
        return False

    def compares(self, node):
        """Whether input is held against something that is not written there."""
        for item in walk([node]):
            if isinstance(item, go.Binary) and item.operator in ("==", "!="):
                for one, other in (item.items, item.items[::-1]):
                    if self.mentions(one) and any(
                        isinstance(part, go.Ident) and isinstance(part.aim, int)
                        for part in walk([other])
                    ):
                        return True
        return False

    def doubtful(self, nodes):
        return any(
            self.mentions(node, self.answers) or self.asks(node) or self.compares(node)
            for node in nodes
            if node is not None
        )

    def doubted(self):
        for _ in range(3):
            before = len(self.fields), len(self.answers)
            self.visit(self.body, False)
            if self.found or before == (len(self.fields), len(self.answers)):
                break
        return self.found

    def changed(self):
        """Whether quotes in the input are replaced on the way, or each of its signs."""
        if any(
            isinstance(node, go.Call)
            and node.aim in (("strings.Map",), ("bytes.Map",))
            and not (
                getattr(node.args[0], "name", "").startswith("To")
                if node.args
                else True
            )
            and (
                within(node, self.start, self.ends)
                or any(map(self.mentions, node.args))
            )
            for node in walk(self.body)
        ):
            return True
        return any(
            isinstance(node, go.Call)
            and "Replace" in getattr(node.func, "name", "")
            and (
                within(node, self.start, self.ends)
                or any(map(self.mentions, node.args))
            )
            and any(
                isinstance(arg, go.Text) and set("'\"<") & set(arg.value or "")
                for arg in node.args
            )
            for node in walk(self.body)
        )

    def visit(self, nodes, judged):
        for node in flat(nodes):
            if node.line > self.goal:
                continue
            if isinstance(node, (go.Assign, go.Declare)):
                self.assign(node, judged)
            elif isinstance(node, go.Range):
                if self.mentions(node.base):
                    self.fields.update(dict.fromkeys(targets(node)))
            if isinstance(node, go.If):
                self.visit(node.first, judged)
                self.test(node, [node.test], [node.body, node.orelse], judged)
            elif isinstance(node, go.Switch):
                self.visit(node.first, judged)
                values = [value for some, _ in node.cases for value in some or ()]
                bodies = [body for _, body in node.cases]
                subject = [] if node.subject is None else [node.subject]
                self.test(node, [*subject, *values], bodies, judged)
            else:
                self.visit([*children(node)], judged)

    def assign(self, node, judged):
        names = targets(node, True)
        for index, number in enumerate(names):
            if number is None or not node.values:
                continue
            value = node.values[index if len(node.values) == len(names) else 0]
            first = within(node, self.start, self.ends)
            if self.mentions(value) and not first and number not in self.fields:
                self.fields[number] = None
            if not first and (
                judged or self.asks(value) or self.mentions(value, self.answers)
            ):
                self.answers.add(number)

    def test(self, node, tests, bodies, judged):
        # What the dangerous call itself answers comes too late to be a check.
        asked = [*node.first, *tests]
        late = any(
            within(item, self.goal, self.ends) for item in asked if item is not None
        )
        doubt = not late and self.doubtful(tests)
        if doubt:
            ends = any(map(leaves, bodies))
            if ends or any(
                within(item, self.goal, self.ends) for body in bodies for item in body
            ):
                self.found = True
        for body in bodies:
            self.visit(body, judged or doubt)


def within(node, line, ends=None):
    """Whether a line belongs to a node. ends remembers where nodes end."""
    if node.line == line:
        return True
    if not line or node.line > line:
        return False
    return last(node, {} if ends is None else ends) >= line


def last(node, ends):
    if id(node) not in ends:
        own = max(node.line, getattr(node, "end", 0) or 0)
        ends[id(node)] = max([own, *(last(item, ends) for item in children(node))])
    return ends[id(node)]


def numbers(node):
    return {
        item.aim
        for item in walk([node])
        if isinstance(item, go.Ident) and isinstance(item.aim, int)
    }


def targets(node, every=False):
    """The numbers of the local variables that a statement sets."""
    if isinstance(node, go.Declare):
        found = node.aim if isinstance(node.aim, list) else [None] * len(node.names)
    else:
        found = []
        for target in node.targets:
            while isinstance(target, (go.Select, go.Index)):
                target = target.base
            aim = getattr(target, "aim", None)
            found.append(aim if isinstance(aim, int) else None)
    return found if every else [number for number in found if number is not None]


def leaves(body):
    """Whether some of these statements leave the function or the turn of a loop."""
    waiting = [*flat(body)]
    while waiting:
        node = waiting.pop()
        if isinstance(node, (go.Return, go.Jump)):
            return True
        if isinstance(node, go.Closure):
            continue
        if isinstance(node, go.Call) and getattr(node.func, "name", "") in ENDS:
            return True
        waiting += children(node)
    return False
