"""Follow names and constant values through one source file, whatever its language.

A reader for each language turns code into the nodes below. This module then finds out
which library function a call reaches and which constants it gets, and asks the rules of
that language what the call means. Nothing is imported, run or evaluated: the only
arithmetic is on small whole numbers and short strings that are written in the file.
"""

from collections import deque
from dataclasses import dataclass, field, replace
from itertools import takewhile

from .crypto_analysis import COMPLEX, IMPORT, UNUSED, Hint, Use
from .crypto_catalog import (
    ALGORITHMS,
    UNKNOWN,
    WEAK_HASHES,
    WEAK_MAC,
    Named,
    digest,
    note,
    spoken,
)

MAX_TEXT = 4096
MAX_OPTIONS = 100
MAX_GIVEN = 1000
MAX_PASSES = 6
MAX_ROUNDS = 3
MAX_SCOPES = 40
MAX_NAME = 200
MAX_NUMBER = 1 << 32
MAX_STEPS = 3_000_000


@dataclass(slots=True, eq=False)
class Node:
    line: int = 0
    column: int = 0


@dataclass(slots=True, eq=False)
class Const(Node):
    value: object = None


@dataclass(slots=True, eq=False)
class Name(Node):
    name: str = ""


@dataclass(slots=True, eq=False)
class Attr(Node):
    base: Node = None
    name: str = ""


@dataclass(slots=True, eq=False)
class Index(Node):
    """One entry of base. Without a key it stands for each entry in turn."""

    base: Node = None
    key: Node = None


@dataclass(slots=True, eq=False)
class Call(Node):
    func: Node = None
    args: list = field(default_factory=list)
    named: dict = field(default_factory=dict)


@dataclass(slots=True, eq=False)
class Group(Node):
    """A list, tuple, set or array."""

    items: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Table(Node):
    """Pairs of a key node and a value node."""

    pairs: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Either(Node):
    """Any one of these, such as the two sides of a conditional expression."""

    items: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Join(Node):
    """Values combined with one operator: +, *, << or - on constants."""

    operator: str = "+"
    items: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Other(Node):
    """Something whose value is not followed. Its parts are still looked at.

    quiet: naming something here is not a use of it, as in a comparison.
    """

    items: list = field(default_factory=list)
    quiet: bool = False


@dataclass(slots=True, eq=False)
class Typed(Node):
    """An object of a type that is written in the code. value counts if it is known."""

    type: Node = None
    value: Node = None


@dataclass(slots=True, eq=False)
class Import(Node):
    """name is None when everything in the module becomes visible."""

    name: str | None = None
    target: str = ""
    full: str = ""


@dataclass(slots=True, eq=False)
class Assign(Node):
    target: Node = None
    value: Node = None
    declares: bool = False
    # Only a type is written here, so what the name already holds stays.
    keeps: bool = False


@dataclass(slots=True, eq=False)
class Block(Node):
    """Statements that may not run.

    always: they do run, such as plain braces. loop: they can run again, and Exit leaves
    them. leaves: Exit leaves them, as in a switch. orelse: runs after a loop that ended
    without such an Exit.
    """

    body: list = field(default_factory=list)
    scoped: bool = False
    always: bool = False
    loop: bool = False
    leaves: bool = False
    orelse: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Branch(Node):
    """first runs, then at most one of the paths. complete: exactly one of them."""

    first: list = field(default_factory=list)
    paths: list = field(default_factory=list)
    complete: bool = False


@dataclass(slots=True, eq=False)
class Try(Node):
    """One of the handlers can take over at any place in body."""

    body: list = field(default_factory=list)
    handlers: list = field(default_factory=list)
    orelse: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Exit(Node):
    """What follows does not run. loop: only the loop or switch around it ends.

    again: it goes on with the next round.
    """

    loop: bool = False
    again: bool = False


@dataclass(slots=True, eq=False)
class Function(Node):
    name: str | None = None
    parameters: list = field(default_factory=list)
    body: list = field(default_factory=list)
    method: bool = False
    returns: Node = None


@dataclass(slots=True, eq=False)
class Class(Node):
    name: str | None = None
    body: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Return(Node):
    value: Node = None


@dataclass(slots=True, frozen=True)
class Lit:
    """place is the call that passed it to a function of this file, if one did."""

    value: object
    place: object = None


@dataclass(slots=True, frozen=True)
class Ref:
    """Something from a library, by its full name."""

    name: str
    owner: object = None
    place: object = None


@dataclass(slots=True, eq=False)
class Thing:
    """An object that a library call returned."""

    kind: str
    algorithm: str | None = None
    uses: tuple = ()
    data: dict = field(default_factory=dict)
    typed: bool = False


@dataclass(slots=True, frozen=True)
class Many:
    """picked: one of them is chosen at run time, from a table.

    cut: there were more than are kept.
    """

    options: tuple
    picked: bool = False
    cut: bool = False


@dataclass(slots=True, eq=False)
class Rows:
    """name: (value, node of the name)."""

    values: dict


@dataclass(slots=True, eq=False)
class Seq:
    values: list


@dataclass(slots=True, eq=False)
class Local:
    """A function written in this file."""

    node: Function
    scope: object
    given: dict = field(default_factory=dict)
    result: object = None
    bound: bool = False


@dataclass(slots=True, eq=False)
class Partial:
    """A function that already has some arguments. It is looked at when it is called,
    or at the end if no call was seen."""

    function: object
    node: Node
    args: list
    named: dict
    places: dict


@dataclass(slots=True, eq=False)
class Type:
    """A class written in this file, which also stands for its instances."""

    names: dict = field(default_factory=dict)


def options(value):
    if isinstance(value, Many):
        return value.options
    return () if value is None else (value,)


def merged(*values, limit=MAX_OPTIONS):
    found = {}
    for value in values:
        found.update(dict.fromkeys(options(value)))
        if len(found) > limit:
            break
    if len(found) <= 1:
        return next(iter(found), None)
    many = [value for value in values if isinstance(value, Many)]
    cut = len(found) > limit or any(value.cut for value in many)
    return Many(tuple(found)[:limit], any(value.picked for value in many), cut)


def typed(value):
    """Whether only the written type is known."""
    things = [o for o in options(value) if isinstance(o, Thing)]
    return bool(things) and all(thing.typed for thing in things)


def steady(value):
    """Whether a value is the same in every pass, unlike an object that a call made."""
    return all(
        isinstance(option, Lit)
        or isinstance(option, Ref)
        and not isinstance(option.owner, (Thing, Rows))
        for option in options(value)
    )


def joined(values):
    """The values that a name can have, or a field of Rows with the node of its name."""
    fields = [value for value in values if isinstance(value, tuple)]
    if fields:
        return joined([value for value, _ in fields]), fields[-1][1]
    # Only an argument with many callers has more options than usual. They all stay.
    many = any(len(options(value)) > MAX_OPTIONS for value in values)
    return merged(*values, limit=MAX_GIVEN if many else MAX_OPTIONS)


@dataclass(slots=True, eq=False)
class Change:
    """A name that a path sets: where it is, what it was, and all that it became."""

    place: dict
    name: str
    known: bool
    old: object
    seen: list = field(default_factory=list)


class Asked:
    """One call or setting, as the rules see it."""

    def __init__(self, flow, node, api, owner, args, named, places):
        self.flow, self.node, self.api, self.owner = flow, node, api, owner
        self.args, self.named, self.places = args, named, places
        self.passed = self.origin = None
        self.picked = False

    def value(self, index=None, name=None):
        """The value of one argument, by position or name."""
        if name in self.named:
            return self.named[name]
        if index is not None and index < len(self.args):
            return self.args[index]
        return None

    def given(self, index=None, name=None):
        return name in self.named or index is not None and index < len(self.args)

    def option(self, name, index=-1):
        """A field of an options object, and its place. Any object if index is None."""
        for value in self.args[index:] if index is not None else self.args:
            for row in options(value):
                if isinstance(row, Rows) and name in row.values:
                    return row.values[name]
        return None, None

    def read(self, value):
        """Remember that the rule looked at this value, and where it came from."""
        found = options(value)
        if isinstance(value, Many):
            self.picked = self.picked or value.picked
            self.flow.cut(value)
        for option in found:
            self.flow.mentioned.pop(id(option), None)
            place = getattr(option, "place", None)
            if place is not None and place is self.passed:
                self.origin = place
        return found

    def texts(self, value):
        """The strings a value can be. Empty if none is known."""
        if isinstance(value, Seq):
            return [text for item in value.values for text in self.texts(item)]
        found = [
            option
            for option in options(value)
            if isinstance(option, Lit) and isinstance(option.value, str)
        ]
        if found:
            self.read(value)
        return [option.value for option in found]

    @staticmethod
    def number(value):
        """The smallest whole number a value can be, or None."""
        numbers = [
            option.value
            for option in options(value)
            if isinstance(option, Lit)
            and type(option.value) is int
            and 0 <= option.value < MAX_NUMBER
        ]
        return min(numbers, default=None)

    def names(self, value):
        """Known names of constants and objects, such as SHA-1 or TLS 1.0."""
        found = []
        values = value.values if isinstance(value, Seq) else [value]
        for option in [o for v in values for o in self.read(v)]:
            if isinstance(option, Ref):
                known = self.flow.rules.names.get(option.name)
            elif isinstance(option, Thing):
                known = option.algorithm
                for use in option.uses:
                    use.absorbed = use.loose
            else:
                known = None
            if known:
                found.append(known)
        self.flow.taken.update((id(o), o) for v in values for o in options(v))
        return found

    def hashes(self, index=None, name=None, value=None):
        """The hash functions an argument can name. Reading them settles their use."""
        if value is None:
            value = self.value(index, name)
        texts = [digest(text) for text in self.texts(value)]
        return [h for h in [*texts, *self.names(value)] if h]

    def report(self, algorithm, purpose=None, *, note=None, place=None, **parameters):
        given = {k: v for k, v in parameters.items() if v is not None}
        return self.found(Named(algorithm, purpose, given, note), place=place)

    def found(self, named, *, place=None, loose=False):
        """Report what a name from the catalog stands for.

        A loose use is dropped if another call takes the object as its argument,
        such as a hash function chosen for a signature.
        """
        place = self.origin or place or self.node
        use = self.flow.report(self.api, named, place, picked=self.picked)
        use.loose = loose
        return use

    def hint(self, name, kind, note=None, *, place=None):
        """Say something that is not a result, such as a default of the library."""
        self.flow.hint(name, kind, (place or self.node).line, note)
        self.flow.reached.add(self.api)

    def mac(self, algorithm, hashed):
        """HMAC and similar. A weak hash in it is no finding, but gets a note."""
        weak = any(name in WEAK_HASHES for name in hashed)
        return self.report(algorithm, note=WEAK_MAC if weak else None)

    def signed(self, algorithm, purpose, hashed):
        """Report a signature, naming the hash function only if it is weak."""
        weak = next((name for name in hashed if name in WEAK_HASHES), None)
        strong = next(iter(hashed), None)
        return self.report(algorithm, purpose, signature_hash=weak or strong)


class Flow:
    """Go through one file to learn its names, and again until nothing new is learned.

    The last pass reports.
    """

    def __init__(self, rules):
        self.rules = rules
        self.steps = 0
        self.uses = {}
        self.module = {}
        self.imported = {}
        self.reached = set()
        self.taken = {}
        self.kept = []
        # Set if part of the file was left out. Give it on as Analysis.problem.
        self.problem = None
        self.types = {}
        self.members = set()
        self.rounds = {}
        self.locals = {}
        self.handlers = {
            Const: lambda node: Lit(node.value),
            Name: self._name,
            Attr: self._attribute,
            Index: self._index,
            Call: self._call,
            Group: self._group,
            Table: self._table,
            Either: self._either,
            Join: self._join,
            Other: self._other,
            Typed: self._typed,
            Function: self._function,
            Class: self._class,
            Assign: self._assign,
            Import: self._import,
            Block: self._block,
            Branch: self._branch,
            Try: self._try,
            Exit: self._exit,
            Return: self._return,
        }

    def run(self, body):
        for number in range(MAX_PASSES):
            if number > 1 and not self.again:
                break
            self.again = False
            self.earlier, self.uses, self.later = self.uses, {}, deque()
            self.told, self.mentioned, self.picking = {}, {}, False
            self.loose, self.partials = {}, {}
            self._start([self.module], None)
            self.statements(body)
            while self.later:
                self._body(*self.later.popleft())
            while self.partials:
                _, function = self.partials.popitem()
                self._apply(function, function.node, [], {}, {})
            for number, (option, node) in self.loose.items():
                if number not in self.taken:
                    self.report(option.name, self.rules.bare[option.name], node)
        return [use for use in self.uses.values() if not use.absorbed]

    def hints(self):
        """What the rules told, and known libraries that nothing was seen of."""
        found = dict(self.told)
        known = any(
            self.rules.library(node.full or node.target)
            for node in self.imported.values()
        )
        for algorithm, line in self.mentioned.values() if known else ():
            self.hint(algorithm, UNUSED, line, found=found)
        for node in self.imported.values():
            name = self.rules.library(node.full or node.target)
            if name and not any(
                api == name or api.startswith((name + ".", name + "/"))
                for api in self.reached
            ):
                found.setdefault(name, Hint(name, IMPORT, node.line))
        return sorted(found.values(), key=lambda h: (h.line, h.kind, h.name))

    def hint(self, name, kind, line, note=None, *, found=None):
        found = self.told if found is None else found
        found.setdefault((name, kind, line), Hint(name, kind, line, note))

    def cut(self, value):
        """Say that a value which matters had more options than are looked at."""
        if isinstance(value, Many) and value.cut:
            self.problem = COMPLEX

    def report(self, api, named, place, *, picked=False):
        if named.algorithm not in ALGORITHMS:
            # A name in the wrong place, such as a curve where a hash belongs.
            named = Named(UNKNOWN, named.purpose)
        picked = picked or self.picking
        key = api, named.algorithm, place.line, place.column
        if picked:
            key = None if self.picking else api, None, place.line, place.column
        use = self.uses.get(key) or self.earlier.get(key)
        if use is None:
            use = Use(api, named.algorithm, None, {}, None, place.line, place.column)
        if key not in self.uses:
            use.purpose, use.parameters = named.purpose, dict(named.parameters)
            use.note = named.note or note(named.algorithm, named.purpose)
            use.api, use.algorithm, use.possible = api, named.algorithm, {}
        if picked:
            self._possible(use, api, named)
        self.uses[key] = use
        self.reached.add(api)
        return use

    @staticmethod
    def _possible(use, api, named):
        """One use that is chosen at run time stands for every possible algorithm."""
        if api != use.api:
            pairs = zip(use.api.split("."), api.split("."), strict=False)
            same = [a for a, b in takewhile(lambda pair: pair[0] == pair[1], pairs)]
            use.api = ".".join(same) or "chosen at run time"
        use.possible[named.algorithm] = None
        if len(use.possible) > 1:
            if named.purpose != use.purpose:
                use.purpose = None
            use.algorithm, use.parameters = UNKNOWN, {}
            use.note = f"Chosen at run time from: {', '.join(use.possible)}."

    # Statements

    def _start(self, scopes, owner):
        """Begin with the module or a function. Scopes from base on are its own."""
        self.scopes, self.base, self.type = scopes, len(scopes) - 1, owner
        self.changes, self.loops, self.outer = [], [], {}
        self.returns, self.ended, self.branch = [], False, 0

    def statements(self, body):
        ended = False
        for node in body:
            self.ended = False
            self.value(node)
            ended = ended or self.ended
        self.ended = ended

    def value(self, node):
        if node is None:
            return None
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise MemoryError
        return self.handlers[type(node)](node)

    def _import(self, node):
        self.imported.setdefault((node.full or node.target, node.line), node)
        if node.name is None:
            known = {**self.rules.calls, **self.rules.names}
            for full in known:
                module, _, name = full.rpartition(".")
                if module == node.target:
                    self._put(self.scopes[-1], name, Ref(full))
            return
        self._put(self.scopes[-1], node.name, Ref(self.rules.proper(node.target)))

    # Paths. Each starts from the same state. What it changes is written down, taken
    # back at its end, and joined with what the other paths leave behind.

    def _put(self, place, name, value):
        if self.changes:
            known = self.changes[-1].get((id(place), name))
            if known is None:
                known = Change(place, name, name in place, place.get(name))
                self.changes[-1][id(place), name] = known
            known.seen.append(value)
        place[name] = value

    def _path(self, body, start=(), then=()):
        """Run one path. Return its changes, its end state or None, and what a handler
        around body can see."""
        self.changes.append({})
        for place, name, value in start:
            self._put(place, name, value)
        self.statements(body)
        changes = self.changes[-1]
        seen = [
            (c.place, c.name, joined([c.old, *c.seen]))
            for c in (changes.values() if then is not None else ())
        ]
        if then and not self.ended:
            self.statements(then)
        return changes, self._leave(), seen

    def _leave(self):
        """End a path: take back what it changed, and return its end state."""
        end = None if self.ended else self._state(self.changes[-1:])
        for change in self.changes.pop().values():
            if change.known:
                change.place[change.name] = change.old
            else:
                change.place.pop(change.name, None)
        return end

    def _state(self, levels):
        """What the names that changed on these levels hold now."""
        self.steps += sum(map(len, levels))
        return {
            key: c.place.get(c.name) for level in levels for key, c in level.items()
        }

    def _merge(self, changes, ends):
        """Go on with every state that a path can leave behind."""
        found = {}
        for level in changes:
            for key, change in level.items():
                first = found.setdefault(key, change)
                if first is not change:
                    first.seen += change.seen
        self.ended = not ends
        left = {}
        for end in ends:
            for key, value in end.items():
                left.setdefault(key, []).append(value)
        for key, change in found.items():
            values = left.get(key, [])
            if not ends or len(values) < len(ends):
                # A path without a change leaves what was there before.
                values = [*values, change.old]
            self.steps += len(values) + sum(len(options(v)) // 8 for v in values)
            value = joined(values)
            self._put(change.place, change.name, value)
            if value is None and not change.known:
                # Only paths that leave have set it, so it is not there afterwards.
                del change.place[change.name]
            if self.changes:
                self.changes[-1][key].seen += change.seen

    def _block(self, node):
        if node.scoped:
            self.scopes.append({})
        if node.always and not (node.loop or node.leaves):
            self.statements(node.body)
        else:
            self._run(node)
        if node.scoped:
            gone = self.scopes.pop()
            for name in gone if self.changes else ():
                self.changes[-1].pop((id(gone), name), None)

    def _run(self, node):
        start = []
        for (depth, name), value in self.rounds.get(id(node), {}).items():
            if depth < len(self.scopes):
                scope = self.scopes[depth]
                start.append((scope, name, joined([scope.get(name), value])))
        rounds = 2 if node.loop and len(self.loops) < MAX_ROUNDS else 1
        for number in range(rounds):
            here = len(self.changes), node.loop, [], []
            if node.loop or node.leaves:
                self.loops.append(here)
            changes, end, _ = self._path(node.body, start, None)
            if node.loop or node.leaves:
                self.loops.pop()
            _, _, left, again = here
            ends = [end] if end is not None else []
            if node.loop:
                states = [(changes, state) for state in ends] + again
                fields = self._remember(node, states)
                if not fields or number + 1 == rounds:
                    break
                # Objects are new in every pass, so their fields need a second round.
                start += fields
        ends += [state for _, state in again]
        if not node.always:
            ends.append({})
        levels = [changes, *(level for level, _ in (*left, *again))]
        if node.orelse:
            self.changes.append({})
            self._merge(levels, ends)
            self.statements(node.orelse)
            levels.append(self.changes[-1])
            end = self._leave()
            ends = [end] if end is not None else []
        self._merge(levels, ends + [state for _, state in left])

    def _remember(self, node, ends):
        """What the end of a loop sets can be there when it starts again.

        Names are kept for the next pass. Return the fields of objects.
        """
        depths = {id(scope): depth for depth, scope in enumerate(self.scopes)}
        kept, fields = self.rounds.setdefault(id(node), {}), {}
        for changes, state in ends:
            for key, value in state.items():
                change = changes[key]
                depth = depths.get(id(change.place))
                if depth is None and value is not None and value != change.old:
                    _, _, old = fields.get(key, (None, None, change.old))
                    fields[key] = change.place, change.name, joined([old, value])
                if depth is None or value is None or not steady(value):
                    continue
                old = kept.get((depth, key[1]))
                kept[depth, key[1]] = joined([old, value])
                self.again |= kept[depth, key[1]] != old
        return list(fields.values())

    def _exit(self, node):
        self.ended = True
        if not node.loop:
            return
        for level, loop, left, again in reversed(self.loops):
            if node.again and not loop:
                continue
            changes = {}
            for inner in self.changes[level:]:
                for key, change in inner.items():
                    changes.setdefault(key, change)
            state = self._state([changes])
            (again if node.again else left).append((changes, state))
            return

    def _branch(self, node):
        self.statements(node.first)
        paths = [self._path(body, (), None) for body in node.paths]
        ends = [end for _, end, _ in paths if end is not None]
        if not node.complete:
            ends.append({})
        self._merge([changes for changes, _, _ in paths], ends)

    def _try(self, node):
        paths = [self._path(node.body, (), node.orelse)]
        start = paths[0][2]
        paths += [self._path(body, start, None) for body in node.handlers]
        ends = [end for _, end, _ in paths if end is not None]
        self._merge([changes for changes, _, _ in paths], ends)

    def _function(self, node):
        local = self.locals.get(id(node))
        if local is None:
            local = self.locals[id(node)] = Local(node, None)
        if len(self.scopes) > MAX_SCOPES:
            raise RecursionError
        # A method does not see the members of its class by their bare names. Where a
        # language allows that, _name finds them.
        hidden = () if self.rules.implicit else self.members
        scopes = [s for s in self.scopes if id(s) not in hidden]
        local.scope = [*scopes, *self._here(scopes)], self.type
        defaults = {name: self.value(value) for name, value in node.parameters}
        self.later.append((local, defaults))
        if node.name is not None:
            if self.type is not None and self.scopes[-1] is self.type.names:
                self.type.names[node.name] = local
                local.bound = node.method
            else:
                self._put(self.scopes[-1], node.name, local)
        return local

    def _here(self, scopes):
        """What this path has set so far, for a function that is written in it."""
        seen, visible = {}, {id(scope) for scope in scopes}
        for level in self.changes:
            for change in level.values():
                if id(change.place) in visible:
                    seen[change.name] = change.place.get(change.name)
        self.steps += len(seen)
        return [seen] if seen else []

    def _body(self, local, defaults):
        scopes, owner = local.scope
        names = {}
        for name, value in defaults.items():
            given = local.given.get(name, ())
            if typed(value):
                # What the callers pass says more than the written type.
                value = None if any(isinstance(g, Thing) for g in given) else value
            names[name] = merged(value, *given, limit=MAX_GIVEN)
        self._start([*scopes, names], owner)
        self.statements(local.node.body)
        result = merged(*self.returns)
        if result is None and local.node.returns is not None:
            result = self.value(local.node.returns)
        self.again |= steady(result) and result != local.result
        local.result = result

    def _return(self, node):
        value = self.value(node.value)
        self._loose_reference(value, node.value)
        self.returns.append(value)
        self.ended = True

    def _class(self, node):
        found = self.types.get(id(node))
        if found is None:
            found = self.types[id(node)] = Type()
            self.members.add(id(found.names))
        if node.name is not None:
            self._put(self.scopes[-1], node.name, found)
        outer, self.type = self.type, found
        self.scopes.append(found.names)
        self.statements(node.body)
        self.scopes.pop()
        self.type = outer
        return found

    def _assign(self, node):
        if node.keeps:
            known = (
                self.scopes[-1].get(node.target.name)
                if isinstance(node.target, Name)
                else self.value(node.target)
            )
            # An object made from the type is made again, for this pass.
            if known is not None and not typed(known):
                return known
        value = self.value(node.value)
        if isinstance(node.value, (Const, Attr)):
            self._mention(value, node.value)
        self._store(node.target, value, node)
        return value

    def _store(self, target, value, node):
        if isinstance(target, Name):
            self._store_name(target.name, value, node.declares)
        elif isinstance(target, Attr):
            general = self.rules.settings.get(target.name)
            if self._own(target.base):
                names = self.type.names
                names[target.name] = merged(value, names.get(target.name))
                base = None
            else:
                base = self.value(target.base)
            known = any(
                isinstance(o, (Thing, Ref)) and self._api(o, target) in self.rules.calls
                for o in options(base)
            )
            if general and not known:
                asked = Asked(self, target, target.name, None, [value], {}, {})
                general(asked)
            for option in options(base):
                if isinstance(option, Rows):
                    self._store_field(option, target.name, value, target, base)
                elif isinstance(option, (Thing, Ref)):
                    self._setting(option, target, value)
                elif isinstance(option, Type):
                    option.names[target.name] = merged(
                        value, option.names.get(target.name)
                    )
        elif isinstance(target, Index):
            base, key = self.value(target.base), self.value(target.key)
            if isinstance(key, Lit) and isinstance(key.value, (str, int)):
                for option in options(base):
                    if isinstance(option, Rows):
                        self._store_field(option, key.value, value, target, base)
        elif isinstance(target, Group):
            rows = [o.values for o in options(value) if isinstance(o, Seq)]
            self.steps += len(rows) * len(target.items)
            for index, item in enumerate(target.items):
                known = merged(*(row[index] for row in rows if index < len(row)))
                self._store(item, known, node)
        elif isinstance(target, Table):
            for name, item in target.pairs:
                known = self._field(value, name.value, name) if value else None
                self._store(item, known, node)
        elif target is not None:
            self.value(target)

    def _store_field(self, rows, name, value, node, base):
        """Replace a field, or add a value if base can be another object as well."""
        found = value, node
        if rows is not base:
            found = joined([rows.values.get(name), found])
        self._put(rows.values, name, found)

    def _store_name(self, name, value, declares):
        """Replace a value. One outside this function is replaced only for the rest of it,
        because nobody knows when the function is called."""
        top = scope = self.scopes[-1]
        if self.rules.assigns_outward and not declares:
            for depth in range(len(self.scopes) - 1, -1, -1):
                if name in self.scopes[depth]:
                    scope = self.scopes[depth]
                    if depth < self.base:
                        self.outer[name] = scope
                        scope = self.scopes[self.base]
                    break
            if name in self.outer and scope is self.scopes[self.base]:
                outer = self.outer[name]
                outer[name] = merged(value, outer.get(name))
        elif top is self.scopes[self.base]:
            self.outer.pop(name, None)
        self._put(scope, name, value)

    def _own(self, node):
        return (
            self.type is not None
            and isinstance(node, Name)
            and node.name in self.rules.own
        )

    @staticmethod
    def _api(owner, target):
        kind = owner.kind if isinstance(owner, Thing) else owner.name
        return f"{kind}.{target.name}"

    def _setting(self, owner, target, value):
        api = self._api(owner, target)
        handler = self.rules.calls.get(api)
        if handler:
            handler(Asked(self, target, api, owner, [value], {}, {}))
        elif isinstance(owner, Thing):
            self._put(owner.data, target.name, value)

    # Expressions

    def _name(self, node):
        for scope in reversed(self.scopes):
            if node.name in scope:
                return scope[node.name]
        if self.type is not None and node.name in self.rules.own:
            return self.type
        if self.rules.implicit and self.type and node.name in self.type.names:
            return self.type.names[node.name]
        known = self.rules.builtins.get(node.name)
        return Ref(known) if known else None

    def _attribute(self, node):
        base = self.type if self._own(node.base) else self.value(node.base)
        value = merged(*(self._field(b, node.name, node) for b in options(base)))
        if isinstance(value, Many) and isinstance(base, Many) and base.picked:
            return replace(value, picked=True)
        return value

    def _field(self, base, name, node):
        if isinstance(base, Ref):
            if len(base.name) > MAX_NAME:
                return None
            full = self.rules.proper(f"{base.name}.{name}")
            return Ref(full, base.owner, base.place)
        if isinstance(base, Thing):
            if name in base.data:
                return base.data[name]
            return Ref(f"{base.kind}.{name}", base)
        if isinstance(base, Rows):
            return base.values.get(name, (None,))[0]
        if isinstance(base, Type):
            return base.names.get(name)
        if isinstance(base, Lit) and isinstance(base.value, str):
            return Ref(f"text.{name}", base)
        return None

    def _index(self, node):
        base, key = self.value(node.base), self.value(node.key)
        found = []
        for option in options(base):
            for wanted in options(key) or (None,):
                literal = wanted.value if isinstance(wanted, Lit) else None
                if node.key is None and isinstance(option, Rows):
                    found += [Lit(name) for name in option.values]
                elif isinstance(option, Seq) and literal is None:
                    found += option.values
                elif isinstance(option, Rows):
                    if literal is None:
                        found += [value for value, _ in option.values.values()]
                    elif isinstance(literal, str):
                        found.append(option.values.get(literal, (None,))[0])
                elif isinstance(option, Seq):
                    if type(literal) is int and -len(option.values) <= literal < len(
                        option.values
                    ):
                        found.append(option.values[literal])
                elif isinstance(literal, str):
                    found.append(self._field(option, literal, node))
                self.steps += 1 + len(found) // 4
                if len(found) > MAX_OPTIONS:
                    found = list(dict.fromkeys(found))[: MAX_OPTIONS + 1]
        value = merged(*found)
        if node.key is not None and key is None and isinstance(value, Many):
            return replace(value, picked=True)
        return value

    def _group(self, node):
        values = []
        for item in node.items:
            values.append(self.value(item))
            self._mention(values[-1], item)
        return Seq(values)

    def _table(self, node):
        rows = {}
        for key, item in node.pairs:
            name, value = self.value(key), self.value(item)
            self._mention(value, item)
            if isinstance(name, Lit) and isinstance(name.value, (str, int)):
                rows[name.value] = value, key
        return Rows(rows)

    def _either(self, node):
        return merged(*[self.value(item) for item in node.items])

    def _join(self, node):
        values = [self.value(item) for item in node.items]
        literals = [v.value if isinstance(v, Lit) else None for v in values]
        if node.operator == "+" and all(isinstance(v, str) for v in literals):
            if sum(map(len, literals)) <= MAX_TEXT:
                return Lit("".join(literals))
            return None
        if len(literals) < 2 or not all(
            type(v) is int and 0 <= v < MAX_NUMBER for v in literals
        ):
            return None
        total = literals[0]
        for number in literals[1:]:
            if node.operator == "<<":
                total = total << number if number < 32 else MAX_NUMBER
            else:
                total = {
                    "+": total + number,
                    "*": total * number,
                    "-": total - number,
                }[node.operator]
            if not 0 <= total < MAX_NUMBER:
                return None
        return Lit(total)

    def _other(self, node):
        for item in node.items:
            value = self.value(item)
            if not node.quiet:
                self._loose_reference(value, item)
                continue
            for part in value.values if isinstance(value, Seq) else (value,):
                for option in options(part):
                    self.mentioned.pop(id(option), None)

    def _typed(self, node):
        value = self.value(node.value)
        if value is not None and value != Lit(None):
            return value
        found = []
        for option in options(self.value(node.type)):
            if isinstance(option, Type):
                found.append(option)
            elif isinstance(option, Ref) and option.name in self.rules.types:
                kind, algorithm = self.rules.types[option.name]
                found.append(Thing(kind, algorithm, typed=True))
        return merged(*found) or value

    def _mention(self, value, node):
        """What a constant, list or table names is a hint until something uses it."""
        if isinstance(value, Many):
            return
        algorithm = None
        if isinstance(value, Ref) and value.name in self.rules.bare:
            algorithm = self.rules.bare[value.name].algorithm
        elif isinstance(value, Lit) and isinstance(value.value, str):
            algorithm = spoken(value.value)
        if algorithm:
            self.mentioned[id(value)] = algorithm, node.line
            self.kept.append(value)

    def _loose_reference(self, value, node):
        """A function handed over by name is used as well, if nothing took it."""
        for option in options(value):
            if isinstance(option, Ref) and option.name in self.rules.bare:
                self.loose[id(option)] = option, node

    def _call(self, node):
        func = self.value(node.func)
        args = [self.value(arg) for arg in node.args]
        named, places = {}, {}
        for name, item in node.named.items():
            places[name] = item
            named[name] = self.value(item)
        results = []
        if any(
            isinstance(o, Ref) and o.name in self.rules.calls for o in options(func)
        ):
            self.cut(func)
        outer = self.picking
        self.picking = outer or isinstance(func, Many) and func.picked
        if func is None and isinstance(node.func, Attr):
            # The object is unknown, but its arguments may show what it is.
            handler = self.rules.methods.get(node.func.name)
            if handler:
                asked = Asked(self, node, node.func.name, None, args, named, places)
                results.append(handler(asked))
        for option in options(func):
            results.append(self._apply(option, node, args, named, places))
        self.picking = outer
        for value, item in [
            *zip(args, node.args, strict=True),
            *((named[name], places[name]) for name in named),
        ]:
            self._loose_reference(value, item)
        return merged(*results)

    def _apply(self, function, node, args, named, places):
        if isinstance(function, Ref):
            return self._library(function, node, args, named, places)
        if isinstance(function, Partial):
            self.partials.pop(id(function), None)
            args, named = [*function.args, *args], {**function.named, **named}
            places = {**function.places, **places}
            return self._apply(function.function, function.node, args, named, places)
        if isinstance(function, Local):
            self._given(function, args, named, node)
            return function.result
        if isinstance(function, Type):
            start = next(
                (function.names.get(name) for name in self.rules.constructors), None
            )
            if isinstance(start, Local):
                self._given(start, args, named, node)
            for name, value in named.items():
                function.names[name] = merged(value, function.names.get(name))
            return function
        return None

    def _library(self, function, node, args, named, places):
        self.mentioned.pop(id(function), None)
        self.taken[id(function)] = function
        node = function.place or node
        handler = self.rules.calls.get(function.name)
        if handler is None:
            # Builders return themselves. Other results are not followed.
            owner = function.owner
            fluent = isinstance(owner, Thing) and owner.kind in self.rules.fluent
            return owner if fluent else None
        results = []
        for passed, chosen, rest in self._passed(args, named):
            asked = Asked(
                self, node, function.name, function.owner, chosen, rest, places
            )
            asked.passed = passed
            results.append(handler(asked))
        return merged(*results)

    def _passed(self, args, named):
        """Split texts that came through a function of this file by their call.

        Each is then reported where the algorithm is written, not in the wrapper.
        """
        calls = {}
        for value in (*args, *named.values()):
            origins = [
                option.place if isinstance(option, Lit) else None
                for option in options(value)
                if not isinstance(option, Lit) or isinstance(option.value, str)
            ]
            if any(origins):
                calls.update(dict.fromkeys(origins))
        if not calls:
            return [(None, args, named)]

        def split(value):
            """The options of each call, and those that came through none."""
            found = {}
            for option in options(value):
                found.setdefault(getattr(option, "place", None), []).append(option)
            return found

        def only(value, parts, call):
            if not any(parts):
                return value
            mine = tuple(parts.get(call) or parts.get(None, ()))
            if len(mine) < 2:
                return merged(*mine)
            return Many(mine, value.picked, value.cut)

        parts = [split(value) for value in args]
        rest = {name: split(value) for name, value in named.items()}
        self.steps += 5 * len(calls)
        return [
            (
                call,
                [only(v, p, call) for v, p in zip(args, parts, strict=True)],
                {name: only(v, rest[name], call) for name, v in named.items()},
            )
            for call in calls
        ]

    def _given(self, local, args, named, node):
        """Remember constants passed to a function of this file."""
        names = [name for name, _ in local.node.parameters]
        if local.bound and self.rules.explicit_self:
            names = names[1:]
        for name, value in [*zip(names, args, strict=False), *named.items()]:
            if name in names and value is not None:
                if not isinstance(value, Many):
                    self.mentioned.pop(id(value), None)
                    self.taken[id(value)] = value
                    if isinstance(value, (Lit, Ref)) and value.place is None:
                        value = replace(value, place=node)
                known = local.given.setdefault(name, {})
                for option in options(value):
                    if option in known:
                        continue
                    if len(known) < MAX_GIVEN:
                        known[option] = None
                        self.again |= steady(option)
                    else:
                        self.problem = COMPLEX


@dataclass(frozen=True)
class Rules:
    """What one language's libraries mean, and how its names work."""

    calls: dict
    names: dict
    bare: dict
    # Import names whose use matters. A longer name matches below them.
    libraries: tuple
    builtins: dict = field(default_factory=dict)
    methods: dict = field(default_factory=dict)
    # Settings that count on an object of unknown type, by their bare name.
    settings: dict = field(default_factory=dict)
    # Full name of a type: (kind of the Thing, algorithm or None).
    types: dict = field(default_factory=dict)
    fluent: tuple = ()
    renamed: tuple = ()
    own: tuple = ("self",)
    constructors: tuple = ("__init__",)
    explicit_self: bool = False
    implicit: bool = False
    assigns_outward: bool = False

    def library(self, name):
        """The known library that an import belongs to, or None."""
        name = self.proper(name)
        return next(
            (
                k
                for k in self.libraries
                if name == k or name.startswith((f"{k}.", f"{k}/"))
            ),
            None,
        )

    def proper(self, name):
        """One name for a function that a library offers under several."""
        for old, new in self.renamed:
            if name == old or name.startswith(old + "."):
                return new + name[len(old) :]
        return name


# Building blocks for the rule tables


def fixed(algorithm, purpose=None, *, thing=None):
    """A function that always uses one algorithm."""

    def rule(asked):
        use = asked.report(algorithm, purpose)
        return Thing(thing, algorithm, (use,)) if thing else None

    return rule


def key(algorithm, thing, *, bits=None, name=None, purpose=None):
    """A function that makes or loads a key of one kind."""

    def rule(asked):
        size = asked.number(asked.value(bits, name))
        use = asked.report(algorithm, purpose, key_bits=size)
        return Thing(thing, algorithm, (use,))

    return rule


def bound(asked):
    """A function with its first arguments fixed, such as Python's partial."""
    args, named, results = asked.args[1:], asked.named, []
    places = {name: asked.places[name] for name in named}
    for option in options(asked.value(0)):
        asked.flow.taken[id(option)] = option
        if not args and not named:
            results.append(option)
            continue
        if isinstance(option, Partial):
            asked.flow.partials.pop(id(option), None)
        found = Partial(option, asked.node, args, named, places)
        asked.flow.partials[id(found)] = found
        results.append(found)
    return merged(*results)


def result(thing, algorithm=None):
    """A function whose result matters, but not the call itself."""
    return lambda asked: Thing(thing, algorithm)
