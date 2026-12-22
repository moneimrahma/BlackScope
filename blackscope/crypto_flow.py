"""Follow names and constant values through one source file, whatever its language.

A reader for each language turns code into the nodes below. This module then finds out
which library function a call reaches and which constants it gets, and asks the rules of
that language what the call means. Nothing is imported, run or evaluated: the only
arithmetic is on small whole numbers and short strings that are written in the file.
"""

import re
from collections import deque
from dataclasses import dataclass, field, replace
from functools import cached_property
from itertools import islice, takewhile

from .crypto_analysis import COMPLEX, IMPORT, UNUSED, Hint, Use
from .crypto_catalog import (
    ALGORITHMS,
    UNKNOWN,
    WEAK_HASHES,
    WEAK_MAC,
    Named,
    digest,
    names_one,
    note,
    spoken,
)

MAX_TEXT = 4096
MAX_OPTIONS = 100
MAX_GIVEN = 1000
MAX_PASSES = 40
MAX_REPEATS = 12
MAX_LASTS = 3
# A list such as DES-CBC3-SHA:AES128-SHA, or DES/ECB. It still names the same if unknown
# text is added, but sha can become sha512.
NAMES_MORE = re.compile(r"[:,;/\s]|-[A-Za-z]")
# What begins like this is a further name.
SEPARATED = re.compile(r"[:,;\s]")
MAX_ROUNDS = 3
MAX_EARLY = 6
MAX_SCOPES = 40
MAX_BASES = 20
MAX_NAME = 200
MAX_NUMBER = 1 << 32
MAX_WANTED = 50
MAX_INNER = 3
MAX_ADDED = 10
MAX_TESTS = 100
# After a third of them the objects of a class share their fields, for the whole file.
MAX_STEPS = 3_000_000
MAX_TOGETHER = 600_000  # for a file with parts of others
# The lines of the second file of a project begin here, those of the third at twice this
# number, and so on. No file has as many lines.
LINES = 1 << 21
# Added to the note of a use.
ANY_OBJECT = (
    "This is a possible value. The file does not show which object is used, so it may "
    "belong to another object of the same class."
)
# Kinds of facts, see Flow.facts.
LOOSE, MADE, DOES, GOT, SEEN = "loose", "made", "does", "got", "seen"
SETS, FILLED, GROWN = "sets", "filled", "grown"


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
    maybe: bool = False  # a.b?.(), which does nothing if there is no b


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
class Export(Node):
    """name: what others import, "default", or "*" for all of target.

    local: the name in this file or in target. target: the module it comes from, if it
    is only passed on. value: the node, if it has no name of its own.
    """

    name: str = ""
    local: str | None = None
    target: str | None = None
    value: Node = None


@dataclass(slots=True, eq=False)
class Assign(Node):
    target: Node = None
    value: Node = None
    declares: bool = False
    # Only a type is written here, so what the name already holds stays.
    keeps: bool = False


@dataclass(slots=True, eq=False)
class Adjust(Node):
    """A value is changed in place, as in bits -= 1024.

    operator is one of Join, or anything else if the result is not worked out. after: the
    expression has the value from before, as in bits++.
    """

    target: Node = None
    operator: str = ""
    value: Node = None
    after: bool = False
    declares: bool = False


@dataclass(slots=True, eq=False)
class Outward(Node):
    """This function sets these names outside itself, as after global in Python."""

    names: list = field(default_factory=list)
    module: bool = False


class Scope(dict):
    """The names of a function. places: for a name that stands for one outside, the
    scope where that was found."""

    def __init__(self):
        super().__init__()
        self.places = {}


class Snapshot(Scope):
    """What a path has set so far, for a function that is written in it."""


@dataclass(slots=True, eq=False)
class Block(Node):
    """Statements that may not run.

    always: they do run, such as plain braces. loop: they can run again, and Exit leaves
    them. leaves: Exit leaves them, as in a switch. orelse: runs after a loop that ended
    without such an Exit. endless: only an Exit ends the loop. label: an Exit with this
    label leaves them from further inside.
    """

    body: list = field(default_factory=list)
    scoped: bool = False
    always: bool = False
    loop: bool = False
    leaves: bool = False
    orelse: list = field(default_factory=list)
    endless: bool = False
    label: str | None = None


@dataclass(slots=True, eq=False)
class Branch(Node):
    """first runs, then at most one of the paths. complete: exactly one of them.

    tests: what has to hold for each path, see Tests. None if that is not known, and
    ELSE for the path that runs if no other one does.
    """

    first: list = field(default_factory=list)
    paths: list = field(default_factory=list)
    complete: bool = False
    tests: tuple = ()


@dataclass(slots=True, eq=False)
class Try(Node):
    """One of the handlers can take over at any place in body.

    last: runs at the end, and also when something above it leaves early.
    """

    body: list = field(default_factory=list)
    handlers: list = field(default_factory=list)
    orelse: list = field(default_factory=list)
    last: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Exit(Node):
    """What follows does not run. loop: only the loop or switch around it ends.

    again: it goes on with the next round. label: the Block with this label ends.
    """

    loop: bool = False
    again: bool = False
    label: str | None = None


@dataclass(slots=True, eq=False)
class Function(Node):
    """receiver: the parameter that gets the object before the dot, as in Go."""

    name: str | None = None
    parameters: list = field(default_factory=list)
    body: list = field(default_factory=list)
    method: bool = False
    returns: Node = None
    receiver: str | None = None


@dataclass(slots=True, eq=False)
class Class(Node):
    name: str | None = None
    body: list = field(default_factory=list)
    bases: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Return(Node):
    value: Node = None


@dataclass(slots=True, frozen=True)
class Lit:
    """place: the call that passed it to a function of this file, if one did.

    through: the call that passed the options object it was read from. default: the
    function and parameter that it is the default of.
    """

    value: object
    place: object = None
    default: object = None
    through: object = None


@dataclass(slots=True, frozen=True)
class Ref:
    """Something from a library, by its full name."""

    name: str
    owner: object = None
    place: object = None
    default: object = None
    through: object = None


@dataclass(slots=True, eq=False)
class Thing:
    """An object that a library call returned."""

    kind: str
    algorithm: str | None = None
    uses: tuple = ()
    data: dict = field(default_factory=dict)
    typed: bool = False
    # The call that made it, so that the same object of the pass before can go.
    made: object = None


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
    """name: (value, node of the name). places: the calls that passed it, by their id.

    default: the function and parameter that it is the default of. node: where it is
    written.
    """

    values: dict
    places: dict = field(default_factory=dict)
    default: object = None
    node: object = None


@dataclass(slots=True, eq=False)
class Seq:
    """places: the calls that passed it to a function of this file, by their id.

    own: how many entries still stand where the list was written, once others were added.
    added: how many these are.
    """

    values: list
    places: dict = field(default_factory=dict)
    own: int = None
    added: int = 0


@dataclass(slots=True, eq=False)
class Local:
    """A function written in this file."""

    node: Function
    scope: object
    given: dict = field(default_factory=dict)
    result: object = None
    # Everything that the result has been in some pass.
    results: set = field(default_factory=set)
    bound: bool = False
    # Whether something other than a constructor calls it on an object.
    outside: bool = False
    # Whether it, or what it calls, reads objects that it neither made nor got.
    looks: bool = False
    # The calls of it, by their id.
    calls: set = field(default_factory=set)
    # The objects for which a value came in, by the id of its place. Empty means any.
    arrivals: dict = field(default_factory=dict)
    # The object that self means around a function inside a method.
    around: object = None
    # The parameters that got a value chosen at run time.
    chosen: set = field(default_factory=set)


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
    """A class written in this file. It also stands for an object nobody knows."""

    names: dict = field(default_factory=dict)
    bases: tuple = ()


@dataclass(slots=True, eq=False)
class Object:
    """An object of such a class, made by one call.

    maker: the function that the call is in. root: what it was made from. names: its
    fields. of: a parameter, or self, is any one of these. Then name is the parameter.
    """

    kind: Type = None
    maker: object = None
    root: object = None
    names: dict = field(default_factory=dict)
    of: tuple = ()
    name: str | None = None


@dataclass(slots=True, eq=False)
class Module:
    """A file or package of this project, as what an import of it gives."""

    path: str | None
    name: str = ""


@dataclass(slots=True, eq=False)
class Unit:
    """The statements of one of several files that are followed together.

    top: the names that its functions see, from the outermost to those of the module.
    """

    path: str
    body: list
    top: list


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
        isinstance(option, (Lit, Type, Object, Module))
        or isinstance(option, Ref)
        and not isinstance(option.owner, (Thing, Rows))
        for option in options(value)
    )


def certain(value):
    """A known object says more than one of which only the class is written."""
    known = {o.kind for o in options(value) if isinstance(o, Object)}
    if not known or not isinstance(value, Many):
        return value
    kept = tuple(o for o in value.options if o not in known)
    return replace(value, options=kept) if len(kept) > 1 else kept[0]


def origins(option):
    """The calls that an option came with."""
    if isinstance(option, (Rows, Seq)):
        return option.places.values()
    if not isinstance(option, (Lit, Ref)):
        return ()
    place = option.place or option.through
    return () if place is None else (place,)


def meant(value):
    """Without an empty text, if there is something else that is taken instead."""
    found = options(value)
    kept = tuple(o for o in found if not isinstance(o, Lit) or o.value != "")
    if len(kept) in (0, len(found)):
        return value
    return replace(value, options=kept) if len(kept) > 1 else kept[0]


def leaves(value):
    """The single objects behind a value, and classes for those nobody knows."""
    found = {}
    for option in options(value):
        if isinstance(option, Object):
            found.update(dict.fromkeys(option.of or (option,)))
        elif isinstance(option, Type):
            found[option] = None
    return found


# In a field of a parameter: what the caller had there can still be there.
KEPT = Lit(object())
# What a call passes if nobody knows it. Only used if several files are followed, so that
# a call with a known value does not speak for one without.
UNSEEN = object()
# A number that was changed, and nobody knows to what.
CHANGED = Lit(object())
# A key of at least this size is not outdated for that.
ENOUGH = 2048


def _same(left, right):
    kinds = {type(left.value), type(right.value)}
    return left.value == right.value if len(kinds) == 1 else None


def _less(left, right):
    kinds = {type(left.value), type(right.value)}
    return left.value < right.value if kinds == {int} else None


def _opposite(compare):
    def opposite(left, right):
        held = compare(left, right)
        return None if held is None else not held

    return opposite


def _more(left, right):
    return _less(right, left)


# The path of a Branch that runs if no other one does.
ELSE = ("else",)
SAME = ("==", "===", "!=", "!==")
COMPARES = {
    **dict.fromkeys(("==", "==="), _same),
    **dict.fromkeys(("!=", "!=="), _opposite(_same)),
    "<": _less,
    ">": _more,
    "<=": _opposite(_more),
    ">=": _opposite(_less),
}


def _places(option):
    """The ids of the calls that passed a value."""
    if isinstance(option, (Rows, Seq)):
        return option.places
    place = getattr(option, "place", None)
    return () if place is None else (id(place),)


def _only(option, calls):
    places = _places(option)
    return bool(places) and all(place in calls for place in places)


def _constant(value):
    """The name of a constant of an enum in Java, see enum in crypto_java_syntax."""
    named = value.values.get("name()0") if isinstance(value, Rows) else None
    if named is None or not isinstance(named[0], Local):
        return None
    body = named[0].node.body
    known = len(body) == 1 and isinstance(body[0], Return)
    return body[0].value.value if known and isinstance(body[0].value, Const) else None


def _named(node, name):
    return isinstance(node, Name) and node.name == name


def _tested(test):
    """The names in a test."""
    found, waiting = {}, [test]
    while waiting and len(found) < MAX_EARLY:
        kind, *rest = waiting.pop() or ("",)
        if kind in ("and", "or"):
            waiting += rest[0]
        elif kind == "not":
            waiting += rest
        else:
            found.update((n.name, None) for n in rest if isinstance(n, Name))
    return found


def stripped(value):
    if value is KEPT:
        return None
    if not isinstance(value, Many) or KEPT not in value.options:
        return value
    kept = tuple(o for o in value.options if o is not KEPT)
    return replace(value, options=kept) if len(kept) > 1 else kept[0]


def unseen(value):
    """Whether some call passes a value that nobody knows, or a change leaves one."""
    return any(
        isinstance(o, Lit) and (o.value is UNSEEN or o.value is CHANGED.value)
        for o in options(value)
    )


def latest(new, old):
    """Options of the pass before, without objects that this pass has made again."""
    made = {o.made for o in new if isinstance(o, Thing) and o.made is not None}
    made.update(call for o in new if isinstance(o, (Rows, Seq)) for call in o.places)
    if not made:
        return [*old]
    return [
        option
        for option in old
        if not (isinstance(option, Thing) and option.made in made)
        and not (isinstance(option, (Rows, Seq)) and not made.isdisjoint(option.places))
    ]


def joined(values):
    """The values that a name can have, or a field of Rows with the node of its name."""
    fields = [value for value in values if isinstance(value, tuple)]
    if fields:
        return joined([value for value, _ in fields]), fields[-1][1]
    values = list({id(value): value for value in values if value is not None}.values())
    if len(values) < 2:
        return values[0] if values else None
    # Only an argument with many callers has more options than usual. They all stay.
    many = any(len(options(value)) > MAX_OPTIONS for value in values)
    return merged(*values, limit=MAX_GIVEN if many else MAX_OPTIONS)


@dataclass(slots=True, eq=False)
class Change:
    """A name that a path sets: where it is, what it was, and all that it became, each
    value once, by its id."""

    place: dict
    name: str
    known: bool
    old: object
    seen: dict = field(default_factory=dict)


class TooMany(MemoryError):
    """There are too many objects to tell each one apart."""


class Mentions(dict):
    """Names that nothing has used yet. A use can be seen before the name."""

    def __init__(self):
        super().__init__()
        self.used = set()

    def pop(self, key, default=None):
        self.used.add(key)
        return super().pop(key, default)


class Asked:
    """One call or setting, as the rules see it."""

    def __init__(self, flow, node, api, owner, args, named, places):
        self.flow, self.node, self.api, self.owner = flow, node, api, owner
        self.args, self.named, self.places = args, named, places
        self.passed = self.origin = self.caller = None
        self.picked = self.unsure = False
        # Options that a field holds in some object of a class, by their id.
        self.shared = ()
        # A name without a dot is a setting or method of an object nobody knows.
        self.known = bool(flow.rules.library(api))
        flow.asked = flow.asked or "." not in api or self.known

    def value(self, index=None, name=None):
        """The value of one argument, by position or name."""
        if name in self.named:
            found = self.named[name]
        elif index is not None and index < len(self.args):
            found = self.args[index]
        else:
            return None
        if self.known:
            self.flow.want(found)
        return found

    def given(self, index=None, name=None):
        return name in self.named or index is not None and index < len(self.args)

    def option(self, name, index=-1):
        """A field of an options object, and its place. Any object if index is None."""
        for value in self.args[index:] if index is not None else self.args:
            for row in options(value):
                if isinstance(row, Rows) and name in row.values:
                    if self.known:
                        self.flow.want(row)
                    return row.values[name]
        return None, None

    def read(self, value):
        """Remember that the rule looked at this value, and where it came from."""
        found = options(value)
        if isinstance(value, Many):
            self.picked = self.picked or value.picked
            self.flow.cut(value)
        self.doubt(value)
        for option in found:
            self.flow.mentioned.pop(id(option), None)
            place = getattr(option, "place", None)
            if place is not None and place is self.passed:
                self.caller = place
                if self.flow.moves(option, self.node):
                    self.origin = place
        return found

    def want(self, value):
        """Other files may decide a value that a rule reads. A missing one is not given."""
        given = (*self.args, *self.named.values())
        if self.known and (value is not None or any(item is None for item in given)):
            self.flow.want(value)

    def doubt(self, value):
        """Remember if what decides the result may belong to another object."""
        if not self.unsure:
            ids = [id(option) for option in options(value)]
            self.unsure = any(i in self.shared for i in ids) or (
                len(ids) > 1 and any(i in m for m in self.flow.mixed for i in ids)
            )

    @staticmethod
    def split(value):
        """The lists that a value can be, and what else it can be."""
        lists = [option for option in options(value) if isinstance(option, Seq)]
        if not lists or not isinstance(value, Many):
            return lists, None if lists else value
        rest = tuple(o for o in value.options if not isinstance(o, Seq))
        return lists, replace(value, options=rest) if rest else None

    def texts(self, value):
        """The strings a value can be. Empty if none is known.

        Each list is read once: one that grows in branches is part of itself many times.
        """
        self.want(value)
        found, seen, waiting = [], set(), [value]
        while waiting:
            value = waiting.pop()
            lists, rest = self.split(value)
            if lists:
                self.doubt(value)
                new = {id(o): o for o in lists if id(o) not in seen}
                seen.update(new)
                items = [item for option in new.values() for item in option.values]
                self.flow.steps += 1 + len(items)
                waiting += [rest, *reversed(items)]
                continue
            texts = [
                option.value
                for option in options(value)
                if isinstance(option, Lit) and isinstance(option.value, str)
            ]
            if texts:
                self.read(value)
            found += texts
        return found

    def number(self, value):
        """The smallest whole number a value can be, or None."""
        self.want(value)
        numbers = [
            option.value
            for option in options(value)
            if isinstance(option, Lit)
            and type(option.value) is int
            # Zero stands for the usual size, which the code or the library then takes.
            and 0 < option.value < MAX_NUMBER
        ]
        if numbers:
            self.doubt(value)
        least = min(numbers, default=None)
        if least is not None and least >= ENOUGH and unseen(value):
            return None
        return least

    def names(self, value):
        """Known names of constants and objects, such as SHA-1 or TLS 1.0."""
        self.want(value)
        found = []
        lists, rest = self.split(value)
        if lists:
            self.doubt(value)
        values = [item for option in lists for item in option.values]
        values += [rest] if rest is not None else []
        for option in [o for v in values for o in self.read(v)]:
            if isinstance(option, Ref):
                known = self.flow.rules.names.get(option.name)
            elif isinstance(option, Thing):
                known = option.algorithm
                for use in option.uses:
                    self.absorb(use)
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
        use = self.flow.report(
            self.api, named, place, picked=self.picked, unsure=self.unsure
        )
        use.loose, use.caller = loose, self.caller
        return use

    def absorb(self, use, sure=False):
        """Leave out a use that this call says more about, if both are in one file."""
        if use.line // LINES == self.flow.site // LINES:
            use.absorbed = sure or use.loose

    def near(self, *things):
        """Whether the call that made one of these is reported in the file of this call.

        If another file made it or brings it back, this call counts as well. A test that
        passes a key must not hide what the program does with keys.
        """
        here, brought = self.flow.site // LINES, self.flow.brought
        return any(
            use.line // LINES == here and (use.line, use.column) not in brought
            for each in things
            for use in each.uses
        )

    def hint(self, name, kind, note=None, *, place=None):
        """Say something that is not a result, such as a default of the library."""
        self.flow.hint(name, kind, (place or self.node).line, note)
        self.flow.reach(self.api)

    def mac(self, algorithm, hashed):
        """HMAC and similar. A weak hash in it is no finding, but gets a note."""
        weak = any(name in WEAK_HASHES for name in hashed)
        return self.report(algorithm, note=WEAK_MAC if weak else None)

    def signed(self, algorithm, purpose, hashed):
        """Report a signature, naming the hash function only if it is weak."""
        weak = next((name for name in hashed if name in WEAK_HASHES), None)
        strong = next(iter(hashed), None)
        return self.report(algorithm, purpose, signature_hash=weak or strong)


class Tests:
    """What the conditions of a file compare, by the node that a reader made of them.

    A test is ("is", node), ("not", test), ("and", tests), ("or", tests) or a sign
    with two nodes, such as ("<", node, node). None is one that nobody can judge.
    """

    def __init__(self):
        self.known = {}

    def add(self, node, test):
        self.known[id(node)] = node, test
        return node

    def of(self, node):
        if id(node) in self.known:
            return self.known[id(node)][1]
        if isinstance(node, (Name, Attr)):
            return "is", node
        if isinstance(node, Other) and node.quiet and len(node.items) == 1:
            return self.of(node.items[0])
        if isinstance(node, Call) and isinstance(node.func, Attr) and node.args:
            equal = (
                node.func.name.partition("()")[0] == "equals" and len(node.args) == 1
            )
            return self.pair("==", node.func.base, node.args[0]) if equal else None
        return None

    def flat(self, signs, items):
        """a < 1 && b, as the parts and the signs between them"""
        if len(items) != len(signs) + 1:
            return None  # such as instanceof, which has a type behind it
        for sign, name in (("||", "or"), ("&&", "and")):
            if sign in signs:
                parts, start = [], 0
                for end in [n for n, s in enumerate(signs) if s == sign] + [len(signs)]:
                    parts.append(self.flat(signs[start:end], items[start : end + 1]))
                    start = end + 1
                return name, parts
        if not signs:
            return self.of(items[0])
        return self.pair(signs[0], *items) if len(signs) == 1 else None

    def inside(self, node):
        while isinstance(node, Other) and node.quiet and len(node.items) == 1:
            if id(node) in self.known:
                break
            node = node.items[0]
        return node

    def pair(self, sign, left, right):
        left, right = self.inside(left), self.inside(right)
        plain = isinstance(left, (Name, Attr, Const))
        known = plain and isinstance(right, (Name, Attr, Const))
        return (sign, left, right) if known and sign in COMPARES else None


class Flow:
    """Go through one file to learn its names, and again until nothing new is learned.

    The last pass reports.
    """

    def __init__(self, rules, linker=None):
        self.rules = rules
        # What imports from other files of the project stand for. See crypto_project.
        self.linker = linker
        self.site = 0  # the line of the call or setting that is looked at
        self.apart = True
        self.limit = MAX_TOGETHER if linker else MAX_STEPS
        self.imported, self.offered = {}, {}
        # The calls that made a key which comes back into their file through another one.
        self.brought = set()
        self.reached = {}  # what each file has used of a library, by its number
        self.taken = {}
        self.kept = []
        self.asked = False
        # The lines of calls that need a value which other files may decide.
        self.wanting = {}
        # Set if part of the file was left out. Give it on as Analysis.problem.
        self.problem = None
        # Constants, and the algorithms that texts name.
        self.literals, self.spoken = {}, {}
        self.fixed = set()
        self._clear()
        self.handlers = {
            Const: self._const,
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
            Adjust: self._adjust,
            Import: self._import,
            Export: self._export,
            Block: self._block,
            Outward: self._outward,
            Branch: self._branch,
            Try: self._try,
            Exit: self._exit,
            Return: self._return,
        }

    def _clear(self):
        """Know nothing yet about the values in the file."""
        self.steps, self.uses, self.earlier = 0, {}, {}
        self.sizes = {}  # of each generator that one call has made, in this pass
        self.module, self.types, self.members, self.objects = {}, {}, {}, {}
        # blind: methods that are called on objects nobody knows, by name.
        self.index, self.blind = {}, set()
        # The functions that write a field, by its name.
        self.writers = {}
        # What is known about fields: by class, object or constructor. Values that others
        # set are under (LOOSE, class or object). known is from the pass before.
        self.facts, self.known, self.loosened = {}, {}, set()
        # Where a function sets a field of a table outside it, by the path to the field.
        self.filled = {}
        self.loosenings = 0
        self.rounds, self.mixed = {}, ({}, {})
        self.locals = {}

    def run(self, body):
        """Return the uses. If the file is too large, those that were found so far."""
        try:
            try:
                self._passes(body)
            except TooMany:
                self.apart = False
                self._clear()
                self.steps = self.limit // 2
                self._passes(body)
        except MemoryError:
            self.problem = COMPLEX
        if self.problem == COMPLEX:
            self.uses = {**self.earlier, **self.uses}
        return [use for use in self.uses.values() if not use.absorbed]

    def _passes(self, body):
        for number in range(MAX_PASSES):
            if number > 1 and not (self.again and self._matters()):
                self.again = False
                break
            self.again = False
            self.earlier, self.uses, self.later = self.uses, {}, deque()
            self.sizes = {}
            self.told, self.mentioned, self.picking = {}, Mentions(), False
            # What fields hold in some object of a class, in this pass and the one before.
            self.mixed = {}, self.mixed[0]
            self.loose, self.partials, self.made = {}, {}, {}
            self.wanting = {}
            units = self.linker.units(self) if self.linker else None
            for unit in units or [Unit("", body, [self.module])]:
                self._start(unit.top, None)
                self.current = None
                self.statements(unit.body)
                self._finish()
                self._settled(unit.top)
            while self.later:
                self._body(*self.later.popleft())
            while self.partials:
                _, function = self.partials.popitem()
                self._apply(function, function.node, [], {}, {})
            for key, (option, node) in self.loose.items():
                if key not in self.taken:
                    self.site = node.line
                    self.report(option.name, self.rules.bare[option.name], node)
            self._compare(number)
            if self.linker:
                self.linker.settle(self)
        if self.again and self.apart and self.objects:
            raise TooMany
        if self.again:
            self.problem = COMPLEX

    def _settled(self, top):
        """Add what functions store in names of the module and in the tables there. Any
        function can run after them, wherever it is written."""
        tops = {id(scope) for scope in top}
        for key, names in list(self.known.items()):
            if not isinstance(key, tuple) or key[0] is not SETS or not key[1].scope:
                continue
            around = self._lasting(key[1].scope[0])
            self.steps += len(names)
            for depth, name in names:
                scope = around[depth] if depth < len(around) else None
                if id(scope) in tops:
                    value = self._fact(key, (depth, name))
                    if isinstance(name, tuple):
                        self._fill(scope, name, value)
                    else:
                        scope[name] = joined([scope.get(name), value])

    def _fill(self, scope, path, value):
        """Add a value to a field of the table that a name stands for: (name, field)."""
        found = options(scope.get(path[0]))
        for step in path[1:-1]:
            rows = [o for o in found if isinstance(o, Rows) and step in o.values]
            found = options(merged(*(o.values[step][0] for o in rows)))
        self.steps += len(path) + len(found)
        for option in found:
            if isinstance(option, Rows):
                old = option.values.get(path[-1])
                new = joined([old, (value, self.filled[path])])
                self._put(option.values, path[-1], new)

    def _matters(self):
        """Whether the file has to do with a known library, or a rule was asked."""
        return self.asked or bool(self._relevant())

    def _relevant(self):
        """The numbers of the files that import a known library."""
        return {
            node.line // LINES
            for node in self.imported.values()
            if self.rules.library(node.full or node.target)
        }

    def carried(self, module=None):
        """{name: members} of what holds something of a library, or gives it back.

        members: the fields and methods of a class that do. None means the name itself.
        """
        found = {}
        names = {**self.module, **self.offered} if module is None else module
        for name, value in names.items():
            classes = [o for o in options(value) if isinstance(o, (Type, Object))]
            members = set()
            for item in classes:
                fields = {**item.names, **self.known.get(item, {})}
                if isinstance(item, Object):
                    kind = item.kind
                    fields = {**kind.names, **self.known.get(kind, {}), **fields}
                held = [n for n, v in fields.items() if self._holds(v, 1)]
                members.update(str(name).partition("()")[0] for name in held)
            if members:
                found[name] = tuple(sorted(members))
            elif not classes and self._holds(value):
                found[name] = None
        return found

    def _holds(self, value, depth=0):
        """Whether a value is something of a library, or a function that returns it."""
        if depth > MAX_INNER:
            return False
        for option in options(value):
            found = ()
            if isinstance(option, Thing):
                # Not a Map, a list or a text that is put together.
                if option.uses or option.algorithm or self.rules.library(option.kind):
                    return True
            elif isinstance(option, Ref):
                if option.name.partition("()")[0] in self.rules.meant:
                    return True
            elif isinstance(option, Local):
                found = (option.result,)
            elif isinstance(option, Rows):
                found = [item for item, _ in option.values.values()]
            elif isinstance(option, Seq):
                found = option.values
            if any(self._holds(item, depth + 1) for item in found[:MAX_WANTED]):
                return True
        return False

    def hints(self):
        """What the rules told, and known libraries that nothing was seen of."""
        found, relevant = dict(self.told), self._relevant()
        for algorithm, line in self.mentioned.values():
            if line // LINES in relevant:
                self.hint(algorithm, UNUSED, line, found=found)
        for node in self.imported.values():
            name = self.rules.library(node.full or node.target)
            if name and not any(
                api == name or api.startswith((name + ".", name + "/"))
                for api in self.reached.get(node.line // LINES, ())
            ):
                key = name, node.line // LINES
                found.setdefault(key, Hint(name, IMPORT, node.line))
        return sorted(found.values(), key=lambda h: (h.line, h.kind, h.name))

    def hint(self, name, kind, line, note=None, *, found=None):
        found = self.told if found is None else found
        found.setdefault((name, kind, line), Hint(name, kind, line, note))

    def siblings(self, call):
        """The calls of the functions that this one calls, by their id."""
        self.steps += len(self.locals)
        found = [o.calls for o in self.locals.values() if id(call) in o.calls]
        return set().union(*found)

    @staticmethod
    def moves(option, node):
        """Whether a use belongs to the call that passed this, not to the function.

        Between files that takes a text which names an algorithm, and not a password.
        """
        if (
            not isinstance(option, Lit)
            or option.place.line // LINES == node.line // LINES
        ):
            return getattr(option, "value", None) is not UNSEEN
        return isinstance(option.value, str) and names_one(option.value)

    def want(self, value, depth=0):
        """Remember a value that a rule asks for, if other files may decide it."""
        if self.linker and self.site // LINES != self.linker.core.number:
            return
        for option in options(value) or (None,):
            line = None
            if option is None:
                line = self.site
            elif isinstance(option, (Lit, Ref)):
                if option.place or option.through or option.default:
                    line = self.site
                elif isinstance(option, Ref) and option.owner is None:
                    if not self.rules.library(option.name):
                        line = self.site
                if isinstance(option, Lit) and option.value is UNSEEN:
                    self.wanting[option.place.line] = None
            elif isinstance(option, (Rows, Seq)):
                if option.places or getattr(option, "default", None):
                    line = self.site
                inner = [*islice(option.values, MAX_WANTED)] if depth < 2 else ()
                self.steps += len(inner)
                for item in inner:
                    if isinstance(option, Rows):
                        item = option.values[item][0]
                    self.want(item, depth + 1)
            if line is not None:
                self.wanting[line] = None

    def cut(self, value):
        """Say that a value which matters had more options than are looked at."""
        if isinstance(value, Many) and value.cut:
            self.problem = COMPLEX

    def report(self, api, named, place, *, picked=False, unsure=False):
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
            if unsure:
                use.note = f"{use.note} {ANY_OBJECT}" if use.note else ANY_OBJECT
            use.api, use.algorithm, use.possible = api, named.algorithm, {}
            use.sites = set()
        elif use.algorithm == named.algorithm:
            size, known = (
                p.get("key_bits") for p in (named.parameters, use.parameters)
            )
            if size is not None and (known is None or size < known):
                # The same call on another path, with a smaller size.
                use.parameters["key_bits"] = size
        if picked:
            self._possible(use, api, named)
        use.sites.add(self.site // LINES)
        self.uses[key] = use
        self.reach(api)
        return use

    def reach(self, *apis):
        """Remember what the file that is looked at uses. Return all of it."""
        found = self.reached.setdefault(self.site // LINES, set())
        found.update(apis)
        return found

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
        self.changes, self.loops = [], []
        self.outer = scopes[-1].places if isinstance(scopes[-1], Scope) else {}
        # Names that this function sets outside itself although assigning is local, and
        # whether they are names of the module.
        self.outward = {}
        self.returns, self.ended, self.branch = [], False, 0
        # through: what was written to a field of one of several objects, by the value
        # that stands for them. names: these values, by the name of the field.
        self.through, self.names = {}, {}
        # Tables that this function has passed on, by their id, and those that it got as
        # each parameter.
        self.passed, self.tables = {}, {}
        # What is returned after the last statements of a try, by its id.
        self.waiting = {}
        # What this function has set on objects so far, and where a name was set.
        self.fields, self.open = {}, {}
        # Fields that changed since the last call of a function in this file.
        self.unseen, self.looked = {}, self.loosenings
        # Fields that changed since the last call of a function that looks at others.
        self.fresh = {}
        self.own = self.receiver = None
        self.building, self.left, self.lasts = False, [], 0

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
        if self.steps > self.limit // 3 and self.apart and self.objects:
            raise TooMany
        if self.steps > self.limit:
            raise MemoryError
        return self.handlers[type(node)](node)

    def _export(self, node):
        value = self.value(node.value)
        if node.value is not None:
            self.offered[node.name] = value
        if self.linker:
            self.linker.exported(self, node, value)
        return value

    def _import(self, node):
        if self.linker and self.linker.imported(self, node):
            return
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

    def _put(self, place, name, value, old=None):
        """Set a name. old counts for paths that do not set it, if it is not there."""
        if self.changes:
            known = self.changes[-1].get((id(place), name))
            if known is None:
                known = Change(place, name, name in place, place.get(name, old))
                self.changes[-1][id(place), name] = known
            known.seen[id(value)] = value
        place[name] = value
        if place is self.fields:
            self.unseen[name] = self.fresh[name] = None

    def _path(self, body, start=(), then=()):
        """Run one path. Return its changes, its end state or None, and what a handler
        around body can see."""
        self.changes.append({})
        for item in start:
            self._put(*item)
        self.statements(body)
        changes = self.changes[-1]
        seen = [
            (c.place, c.name, joined([c.old, *c.seen.values()]), c.old)
            for c in (changes.values() if then is not None else ())
        ]
        if then and not self.ended:
            self.statements(then)
        return changes, self._leave(), seen

    def _leave(self):
        """End a path: take back what it changed, and return its end state."""
        end = None if self.ended else self._state(self.changes[-1:])
        for change in self.changes.pop().values():
            if change.place is self.fields:
                self.unseen[change.name] = self.fresh[change.name] = None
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
                    self.steps += len(change.seen) // 8
                    first.seen.update(change.seen)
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
            self._put(change.place, change.name, value, change.old)
            if value is None and not change.known:
                # Only paths that leave have set it, so it is not there afterwards.
                del change.place[change.name]
            if self.changes:
                self.steps += len(change.seen) // 8
                self.changes[-1][key].seen.update(change.seen)

    def _outward(self, node):
        if self.current is not None:
            self.outward.update(dict.fromkeys(node.names, node.module))

    def _block(self, node):
        if node.scoped:
            self.scopes.append({})
        if node.always and not (node.loop or node.leaves or node.label):
            self.statements(node.body)
        else:
            self._run(node)
        if node.scoped:
            gone = self.scopes.pop()
            for name in gone if self.changes else ():
                self.changes[-1].pop((id(gone), name), None)

    def _run(self, node):
        start, carried = [], {}
        for (depth, name), value in self.rounds.get(id(node), {}).items():
            if depth < len(self.scopes):
                scope, old = self.scopes[depth], None
                if depth == self.base and name not in scope:
                    old = self._from_outside(name)
                known = scope.get(name, old)
                start.append((scope, name, joined([known, value]), old))
        rounds = 2 if node.loop and len(self.loops) < MAX_ROUNDS else 1
        if node.loop and not self.loops:
            rounds = MAX_REPEATS
        for number in range(rounds):
            here = len(self.changes), node, [], []
            if node.loop or node.leaves or node.label:
                self.loops.append(here)
            begin = [*start, *carried.values()]
            changes, end, _ = self._path(node.body, begin, None)
            if node.loop or node.leaves or node.label:
                self.loops.pop()
            _, _, left, again = here
            ends = [end] if end is not None else []
            if node.loop:
                states = [(changes, state) for state in ends] + again
                # Objects are new in every pass, so their fields need rounds of their own.
                if not self._carry(carried, self._remember(node, states), number):
                    break
        ends += [state for _, state in again]
        if node.endless:
            ends = []
        elif not node.always:
            ends.append({})
        levels = [changes, *(level for level, _ in (*left, *again))]
        if node.orelse and ends:
            self.changes.append({})
            self._merge(levels, ends)
            self.statements(node.orelse)
            levels.append(self.changes[-1])
            end = self._leave()
            ends = [end] if end is not None else []
        self._merge(levels, ends + [state for _, state in left])

    def _from_outside(self, name):
        """What a name outside holds that this function has set in an earlier pass."""
        if not self.rules.assigns_outward and name not in self.outward:
            return None
        if self.outward.get(name):
            self.outer[name] = self.scopes[0]
        elif name not in self.outer:
            around = reversed(self.scopes[: self.base])
            scope = next((scope for scope in around if name in scope), None)
            if scope is None:
                return None
            self.outer[name] = scope
        return self.outer[name].get(name)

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
                lasting = depth is not None and steady(value)
                if not lasting and value is not None and value != change.old:
                    _, _, known, _ = fields.get(key, (None, None, change.old, None))
                    value = joined([known, value])
                    fields[key] = change.place, change.name, value, change.old
                if not lasting or value is None:
                    continue
                old = kept.get((depth, key[1]))
                kept[depth, key[1]] = joined([old, value])
                self.again |= kept[depth, key[1]] != old
        return fields

    @staticmethod
    def _carry(carried, fields, number):
        """Add what one round leaves for the next. Return if that needs another round."""
        more = bool(fields) and number == 0
        for key, (place, name, value, old) in fields.items():
            if key in carried:
                before = carried[key][2]
                value = joined([before, value])
                # An entry of a table comes with the place that sets it.
                now, then = value, before
                if isinstance(value, tuple):
                    now, then = value[0], before[0] if before else None
                now, then = ([o for o in options(v) if steady(o)] for v in (now, then))
                more = more or len(now) > len(then)
            else:
                more = True
            carried[key] = place, name, value, old
        return more

    def _exit(self, node):
        self.ended = True
        if not node.loop:
            return
        for level, block, left, again in reversed(self.loops):
            if isinstance(block, Try):
                left = left.setdefault((node.label, node.again), (node, []))[1]
                again = left
            elif node.label:
                if block.label != node.label:
                    continue
            elif not block.loop and (node.again or not block.leaves):
                continue
            (again if node.again else left).append(self._capture(level))
            return

    def _capture(self, level):
        """What has changed since this level, and the state at this place."""
        changes = {}
        for inner in self.changes[level:]:
            for key, change in inner.items():
                changes.setdefault(key, change)
        return changes, self._state([changes])

    def _branch(self, node):
        self.statements(node.first)
        begin = [self._holding(test) for test in self._conditions(node)]
        begin += [()] * (len(node.paths) - len(begin))
        bodies = [*node.paths]
        if len(begin) > len(bodies) and begin[-1]:
            bodies.append([])  # what is left if no path runs
        begins = zip(bodies, begin, strict=False)
        paths = [self._path(body, start, None) for body, start in begins]
        ends = [end for _, end, _ in paths if end is not None]
        if not node.complete and len(bodies) == len(node.paths):
            ends.append({})
        self._merge([changes for changes, _, _ in paths], ends)

    @staticmethod
    def _conditions(node):
        """What holds in each path, and at the end what does if none of them runs."""
        if not any(node.tests) or len(node.tests) != len(node.paths):
            return []
        known = [test for test in node.tests if test is not ELSE]
        others = "not", ("or", known[:MAX_TESTS])
        found, before = [], []
        for test in node.tests:
            if test is ELSE:
                found.append(others)
            else:
                found.append(("and", [test, ("not", ("or", before[-MAX_EARLY:]))]))
                before.append(test)
        return found if node.complete else [*found, others]

    def _holding(self, test):
        """The names that can only have some of their values if this test holds.

        If a call of this function gave one of the others, what it gave as the other
        parameters does not get here either.
        """
        found, gone = {}, set()
        for name in _tested(test):
            scope = next((s for s in self.scopes[self.base :] if name in s), None)
            old = options(scope[name]) if scope is not None else ()
            if name in self.outer or not old:
                continue
            self.steps += len(old)
            kept = [o for o in old if self._holds_for(test, name, o) is not False]
            if len(kept) == len(old):
                continue
            found[name] = scope, kept
            here = {place for o in kept for place in _places(o)}
            gone.update(p for o in old for p in _places(o) if p not in here)
        calls = self.current.calls if self.current is not None else ()
        gone = gone.intersection(calls)
        if gone:
            scope = self.scopes[self.base]
            for name, _ in self.current.node.parameters:
                known = found.get(name, (scope, options(scope.get(name))))[1]
                kept = [o for o in known if not _only(o, gone)]
                if len(kept) < len(known) and name not in self.outer:
                    found[name] = scope, kept
        return [(s, name, self._some(s[name], k)) for name, (s, k) in found.items()]

    @staticmethod
    def _some(value, kept):
        if len(kept) < 2:
            return kept[0] if kept else None
        return replace(value, options=tuple(kept))

    def _holds_for(self, test, name, option):
        """Whether a test holds if a name has this value. None if that is not known."""
        self.steps += 1
        if test is None:
            return None
        kind, *rest = test
        if kind == "not":
            held = self._holds_for(rest[0], name, option)
            return None if held is None else not held
        if kind in ("and", "or"):
            stops, known = kind == "or", True
            for part in rest[0]:
                held = self._holds_for(part, name, option)
                if held is stops:
                    return stops
                known = known and held is not None
            return not stops if known else None
        if kind == "case":
            constant = _constant(self._tested_value(rest[0], name, option))
            if constant:
                return constant == rest[1].name
            kind = "=="
        values = [self._tested_value(node, name, option) for node in rest]
        if None in values:
            return None
        if any(isinstance(value, Rows) for value in values):
            known = [_constant(value) for value in values]
            if kind not in SAME or None in known:
                return None
            if known[0] == known[1] and values[0] is not values[1]:
                return None
            return (known[0] == known[1]) is not kind.startswith("!")
        return bool(values[0].value) if kind == "is" else COMPARES[kind](*values)

    def _tested_value(self, node, name, option):
        """A plain value or a constant of an enum. None if there are several, or if a
        caller can have given one that nobody knows."""
        if _named(node, name):
            value = option
        elif isinstance(node, Name) and any(
            node.name in scope for scope in self.scopes[max(self.base, 1) :]
        ):
            return None
        else:
            value = self.value(node)
        plain = isinstance(value, Lit) and type(value.value) in (bool, int, str)
        return value if plain or _constant(value) else None

    def _try(self, node):
        if not node.last:
            self._guarded(node.body, node.handlers, node.orelse)
            return
        # A plain assignment at the start cannot fail, so it always counts.
        first = [*takewhile(self._plain, node.body)]
        self.statements(first)
        body = node.body[len(first) :]
        if self.lasts >= MAX_LASTS:
            self._last_once(node, body)
            return
        inner, exits = Try(body=body, handlers=node.handlers, orelse=node.orelse), {}
        self.loops.append((len(self.changes), node, exits, None))
        changes, end, seen = self._path([inner])
        self.loops.pop()
        values = self.waiting.pop(id(node), [])
        self.lasts += 1
        early, _, _ = self._path(node.last, seen, None)
        levels = [changes, early]
        for exit_, found in exits.values():
            # break and continue go on with what the last statements leave.
            self.changes.append({})
            self._merge([level for level, _ in found], [state for _, state in found])
            self.statements(node.last)
            if not self.ended and isinstance(exit_, Return):
                self._returned(exit_, values)
            elif not self.ended:
                self._exit(exit_)
            levels.append(self.changes[-1])
            self._leave()
        self._merge(levels, [end] if end is not None else [])
        ended = self.ended
        self.statements(node.last)
        self.lasts -= 1
        self.ended = self.ended or ended

    def _last_once(self, node, body):
        """Deep inside others, the last statements run once, for every way out."""
        inner, exits = Try(body=body, handlers=node.handlers, orelse=node.orelse), {}
        self.loops.append((len(self.changes), node, exits, None))
        changes, end, seen = self._path([inner])
        self.loops.pop()
        values = self.waiting.pop(id(node), [])
        self.changes.append({})
        for item in seen:
            self._put(*item)
        self.statements(node.last)
        ended = self.ended
        for exit_, _ in exits.values():
            self.ended = ended
            if not ended and isinstance(exit_, Return):
                self._returned(exit_, values)
            elif not ended:
                self._exit(exit_)
        self.ended = ended or end is None
        late = self.changes[-1]
        left = self._leave()
        self._merge([changes, late], [left] if left is not None else [])

    @staticmethod
    def _plain(node):
        simple = isinstance(node, Assign) and isinstance(node.value, Const)
        return simple and isinstance(node.target, Name)

    def _guarded(self, body, handlers, orelse):
        paths = [self._path(body, (), orelse)]
        start = paths[0][2]
        paths += [self._path(body, start, None) for body in handlers]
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
        local.around = self.own if self.own and self.own.kind is self.type else None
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
        seen, visible = Snapshot(), {id(scope) for scope in scopes}
        for level in self.changes:
            for change in level.values():
                if id(change.place) in visible:
                    seen[change.name] = change.place.get(change.name)
                    seen.places[change.name] = change.place
        self.steps += len(seen)
        return [seen] if seen else []

    def _body(self, local, defaults):
        scopes, owner = local.scope
        names = Scope()
        for name, value in defaults.items():
            known = local.given.get(name, {})
            given = [item for item, old in known.items() if not old]
            given += latest(given, [item for item, old in known.items() if old])
            if typed(value):
                # What the callers pass says more than the written type.
                value = None if any(isinstance(g, Thing) for g in given) else value
            value = self._default(value, (local.node, name))
            value = certain(merged(value, *given, limit=MAX_GIVEN))
            value = self._one(local, name, value)
            if name in local.chosen and isinstance(value, Many):
                value = replace(value, picked=True)
            names[name] = value
        self._start([*scopes, names], owner)
        self.current = local
        for name, value in names.items():
            tables = (o for o in options(value) if isinstance(o, (Rows, Seq)))
            self.tables[name] = [*tables]
        builds = self.apart and owner is not None and self._builds(local)
        if owner is not None and self.apart:
            given = local.given.get(None, ())
            of = tuple(g for g in given if isinstance(g, (Type, Object)))
            if not of and local.around and not builds:
                of = local.around.of
            self.own = self._any(local, None, of or (owner,))
            self.own.kind = owner
        self.building = builds
        self.statements(local.node.body)
        if not self.ended:
            self._leaving()
        if builds:
            self._built(local, owner)
        self._effects(local)
        self._finish()
        result = certain(merged(*self.returns))
        if result is None and local.node.returns is not None:
            result = self.value(local.node.returns)
        new = {o for o in options(result) if steady(o)}
        self.again |= not new <= local.results
        local.results |= new
        local.result = result

    def _default(self, value, place):
        """Mark a default, which does not count for a call that sets the parameter."""
        found = []
        for option in options(value):
            plain = isinstance(option, Lit) and type(option.value) in (str, int)
            if plain or isinstance(option, Ref) and option.owner is None:
                self.mentioned.pop(id(option), None)
                option = replace(option, default=place)
            elif isinstance(option, Rows):
                option.default = place
            found.append(option)
        if isinstance(value, Many):
            return replace(value, options=tuple(found))
        return next(iter(found), None)

    def _return(self, node):
        value = self.value(node.value)
        self._loose_reference(value, node.value)
        self.returns.append(value)
        self._returned(node, [value])

    def _returned(self, node, values):
        """Leave the function, after the last statements of each try around it."""
        self.ended = True
        for level, block, exits, _ in reversed(self.loops):
            if isinstance(block, Try):
                found = exits.setdefault(Return, (node, []))[1]
                found.append(self._capture(level))
                self.waiting.setdefault(id(block), []).extend(values)
                self.steps += len(values)
                return
        for value in values:
            self._publish(value)
        self._show()
        self._leaving()

    def _class(self, node):
        found = self.types.get(id(node))
        if found is None:
            found = self.types[id(node)] = Type()
            self.members[id(found.names)] = found
        bases = [o for base in node.bases for o in options(self.value(base))]
        found.bases = tuple(o for o in bases if isinstance(o, Type))
        if node.name is not None:
            self._put(self.scopes[-1], node.name, found)
        outer, self.type = self.type, found
        self.scopes.append(found.names)
        self.statements(node.body)
        self.scopes.pop()
        self.type = outer
        return found

    # Objects of the classes in this file. A function knows what it has set itself, in
    # fields. For everything else it asks what others could have set.

    def _learn(self, key, name, value):
        now = self.facts.setdefault(key, {})
        if isinstance(key, tuple) and key[0] is LOOSE:
            self.loosened.add(name)
            self.loosenings += name not in now or not set(options(value)) <= set(
                options(now[name])
            )
        self.steps += 3 + len(options(value)) // 2 + len(options(now.get(name))) // 8
        now[name] = joined([now[name], value]) if name in now else value

    def _fact(self, key, name):
        now, before = self.facts.get(key, {}), self.known.get(key, {})
        values = [now[name]] if name in now else []
        if name in before:
            known = before[name]
            kept = latest(options(values[0]), options(known)) if values else ()
            if values and len(kept) < len(options(known)):
                known = merged(*kept, limit=MAX_GIVEN)
            values.append(known)
        if len(values) < 2:
            self.steps += 1
            return values[0] if values else None
        self.steps += 2 + sum(len(options(value)) // 2 for value in values)
        return joined(values)

    def _compare(self, number):
        """Another pass is needed if this one learned something.

        The first passes do not know every call yet, so what they alone saw goes. Later
        everything is kept, so that this comes to an end.
        """
        early = number < MAX_EARLY
        for key, before in self.known.items():
            now = self.facts.setdefault(key, {})
            for name, known in before.items():
                if name in now and now[name] == known:
                    continue
                kept = [o for o in options(known) if steady(o)]
                new = [o for o in options(now.get(name)) if steady(o)]
                if early:
                    self.again |= set(new) != set(kept)
                    continue
                self.steps += len(kept) + len(new)
                self.again |= not set(new) <= set(kept)
                now[name] = joined([now.get(name), *kept])
        for key, now in self.facts.items():
            self.again |= not now.keys() <= self.known.get(key, {}).keys()
        self.known, self.facts = self.facts, {}
        for local in self.locals.values():
            # Objects that a pass makes are new in the next one.
            for name, known in local.given.items():
                self.steps += len(known)
                if early:
                    # The function has seen values that no call passes any more.
                    self.again |= any(old and steady(i) for i, old in known.items())
                local.given[name] = {
                    item: True if early or not steady(item) else None
                    for item, old in known.items()
                    if not old or steady(item) and not early
                }

    def _line(self, kind):
        """A class and those it inherits from, nearest first."""
        found, waiting = {}, deque([kind])
        while waiting and len(found) < MAX_BASES:
            kind = waiting.popleft()
            if kind not in found:
                found[kind] = None
                waiting += kind.bases
        self.steps += len(found)
        return found

    def _self(self):
        """What self means here: in a class body only the class is known."""
        own = self.own
        return own if own is not None and own.kind is self.type else self.type

    def _any(self, local, name, of):
        """A parameter or self. It is one object, though nobody knows which of these."""
        key = id(local), name
        found = self.objects.get(key)
        if found is None:
            found = self.objects[key] = Object(maker=local, name=name)
        found.of = of
        return found

    def _one(self, local, name, value):
        known = leaves(value) if self.apart else None
        if not known:
            return value
        rest = [o for o in options(value) if not isinstance(o, (Type, Object))]
        return merged(self._any(local, name, tuple(known)), *rest, limit=MAX_GIVEN)

    def _read(self, item, name):
        """A field as this path knows it."""
        if (item, name) in self.fields:
            found = self.fields[item, name]
            if KEPT not in options(found):
                return found
            before = [self._seen(item, leaf, name) for leaf in item.of or (item,)]
            return joined([stripped(found), *before])
        return joined([self._seen(item, leaf, name) for leaf in item.of or (item,)])

    def _seen(self, item, leaf, name):
        """What an object holds for this function: what it was when a call passed it,
        or what it was at any call that can come here."""
        local, facts = item.maker, (self.known, self.facts)
        got = item.of and local is self.current
        if not isinstance(leaf, Object) or leaf.maker is self.current and not got:
            return self._held(leaf, name)
        if got:
            key = GOT, leaf, local
            if any(name in found.get(key, ()) for found in facts):
                return joined([self._fact(key, name), self._others(leaf, name)])
            return self._held(leaf, name)
        self._look()
        if any(name in found.get((SEEN, leaf), ()) for found in facts):
            known = any(name in found.get(leaf, ()) for found in facts)
            last = self._held(leaf, name) if known else self._others(leaf, name)
            return joined([last, self._fact((SEEN, leaf), name)])
        return self._held(leaf, name)

    def _look(self):
        if self.current is not None and not self.current.looks:
            self.current.looks = self.again = True

    def _seen_by(self, local):
        """A function that looks at objects of others can see those made here."""
        if local.looks:
            self._look()
            self._show()

    def _show(self):
        """Remember what the objects made here hold at this place."""
        self.steps += len(self.fresh)
        for item, name in self.fresh:
            if not item.of and item.maker is self.current:
                if (item, name) in self.fields:
                    self._learn((SEEN, item), name, self.fields[item, name])
        self.fresh = {}

    def _shared(self, value):
        """Remember what a field holds in an object that nobody knows."""
        if isinstance(value, Many):
            self.mixed[0].update((id(option), option) for option in value.options)
        return value

    def _held(self, item, name):
        """What a field can hold if only others have set it."""
        if isinstance(item, Object):
            if any(name in facts.get(item, ()) for facts in (self.known, self.facts)):
                return joined([self._fact(item, name), self._others(item, name)])
            return self._unset(item, name)
        line = self._line(item)
        body = next((k.names[name] for k in line if name in k.names), None)
        return joined([body, *(self._fact(k, name) for k in line)])

    def _unset(self, item, name):
        """A field that the call which made the object says nothing about."""
        line = self._line(item.kind)
        body = next((k.names[name] for k in line if name in k.names), None)
        found = joined([body, self._others(item, name)])
        return self._held(item.kind, name) if found is None else found

    def _others(self, item, name):
        """What functions that did not make this object can have set."""
        keys = [(LOOSE, item), *((LOOSE, kind) for kind in self._line(item.kind))]
        return joined([self._fact(key, name) for key in keys])

    def _member(self, item, name, value, alone=True, own=True):
        """Set a field. alone: the object can be no other one. own: this function does
        it, and not one that it calls."""
        self._overwritten(name, value, own)
        if isinstance(item, Type):
            self._learn(item, name, value)
            self._learn((LOOSE, item), name, value)
            return
        built = self.building and item is self.own
        old = KEPT if item.of and not built else self._read(item, name)
        if not alone:
            value = joined([self.fields.get((item, name), old), value])
            self._shared(stripped(value))
        self._set(item, name, value, old)
        value = stripped(value)
        single = item.of or (item,)
        self.steps += len(single)
        kinds = [leaf if isinstance(leaf, Type) else leaf.kind for leaf in single]
        for kind in dict.fromkeys(kinds):
            self._learn(kind, name, value)
        receiver = self.current and self.current.node.receiver
        if item is self.own or receiver and item.of and item.name == receiver:
            others = not built and self._outside()
        else:
            others = item.of or item.maker is not self.current
        if own and others:
            for leaf, found in self._for(item, value):
                self._learn((LOOSE, leaf), name, found)

    def _outside(self):
        """Whether this method can be called on an object that is already made."""
        local = self.current
        return local.outside or local.node.name in self.blind

    def _for(self, item, value):
        """What each object behind this one gets, without values that this function has
        only got in calls for other objects."""
        single = item.of or (item,)
        arrivals = self.current.arrivals if self.current and item.of else None
        if not arrivals:
            return [(leaf, value) for leaf in single]
        everyone, some, wanted = [], {}, set(single)
        for option in options(value):
            known = [arrivals.get(id(place)) for place in origins(option)]
            if not known or not all(known):
                everyone.append(option)
                continue
            for leaf in wanted.intersection(set().union(*known)):
                some.setdefault(leaf, []).append(option)
            self.steps += 1 + sum(map(len, known))
        if not some and len(everyone) == len(options(value)):
            return [(leaf, value) for leaf in single]
        self.steps += len(single) * len(everyone) // 2
        return [
            (leaf, merged(*everyone, *some.get(leaf, ()), limit=MAX_GIVEN))
            for leaf in single
        ]

    def _arrive(self, local, passed, node):
        """Remember for which objects a call passes its values."""
        known = {leaf: None for value in passed.values() for leaf in leaves(value)}
        if not known:
            return
        places = {id(node)}
        for value in passed.values():
            for option in options(value):
                places.update(id(place) for place in origins(option))
        anyone = any(isinstance(leaf, Type) for leaf in known)
        self.steps += len(places) * len(known)
        for place in places:
            before = local.arrivals.get(place)
            if before is None:
                local.arrivals[place] = set() if anyone else set(known)
            elif before and anyone:
                before.clear()
            elif before and not before.issuperset(known):
                before.update(known)
            else:
                continue
            self.again = True

    def _set(self, item, name, value, old=None):
        item.names[name] = None
        self.open.setdefault(name, {})[item] = None
        self._put(self.fields, (item, name), value, old)

    def _publish(self, value, depth=0):
        """Others can see these objects now, as they are at this place."""
        for option in options(value):
            if isinstance(option, Object):
                if option.of or option.maker is not self.current:
                    continue
                self.steps += len(option.names)
                for name in option.names:
                    if (option, name) in self.fields:
                        self._learn(option, name, self.fields[option, name])
            elif isinstance(option, (Seq, Rows)) and depth < 2:
                self.steps += len(option.values)
                for item in option.values:
                    if isinstance(option, Rows):
                        item = option.values[item][0]
                    self._publish(item, depth + 1)

    def _hand(self, value, local):
        """The function that gets these objects sees them as they are at this call."""
        for option in options(value):
            if not isinstance(option, Object):
                continue
            for leaf in option.of or (option,):
                if not isinstance(leaf, Object):
                    continue
                self.steps += len(leaf.names)
                for name in leaf.names:
                    known = self._marked(value, name)
                    if known is KEPT:
                        known = self.fields.get((option, name), KEPT)
                    if KEPT in options(known):
                        known = stripped(known), self._seen(option, leaf, name)
                        known = joined(known)
                    self._learn((GOT, leaf, local), name, known)

    def _finish(self):
        """At the end of a function, others see what it leaves."""
        self.steps += len(self.fields)
        for (item, name), value in self.fields.items():
            if not item.of and item.maker is self.current:
                self._learn(item, name, value)

    def _leaving(self):
        """Remember what is set on self and the parameters when the function ends."""
        self.steps += len(self.fields)
        found = {key: v for key, v in self.fields.items() if key[0].of}
        self.left.append(found)

    def _built(self, local, kind):
        """The fields of a new object, as the constructor leaves them."""
        for name in dict.fromkeys(n for left in self.left for i, n in left):
            if any((self.own, name) in left for left in self.left):
                for left in self.left:
                    value = left.get((self.own, name), kind.names.get(name))
                    self._learn((MADE, local), name, value)

    def _effects(self, local):
        """What a call does to the objects that it gets."""
        for item, name in dict.fromkeys(key for left in self.left for key in left):
            if not (self.building and item is self.own):
                for left in self.left:
                    value = left.get((item, name), KEPT)
                    self._learn((DOES, local), (item.name, name), value)

    def _affect(self, local, node, passed):
        """Set the fields that a call of this function sets."""
        keys = dict.fromkeys(self.known.get((DOES, local), ()))
        keys.update(dict.fromkeys(self.facts.get((DOES, local), ())))
        for parameter, name in keys:
            item = passed.get(parameter)
            several = self._several(item)
            if not isinstance(item, (Object, Rows, Seq)) and not several:
                continue
            value = self._fact((DOES, local), (parameter, name))
            sure = KEPT not in options(value)
            value = self._here_only(stripped(value), local, node, passed)
            value = self._results(value, local, node, passed)
            for option in options(item):
                if isinstance(option, Rows) and value is not None:
                    found = joined([option.values.get(name), (value, node)])
                    self._shared(found[0])
                    self._put(option.values, name, found)
                elif isinstance(option, Seq) and value is not None:
                    if isinstance(name, tuple):
                        self.grow(option, [value], name[1])
                    else:
                        self._store_entry(option, name, value)
            if isinstance(item, Object):
                self._member(item, name, value, sure, own=False)
            elif several and sure:
                self.names.setdefault(name, {})[id(item)] = item
                self._put(self.through, (id(item), name), value, KEPT)

    def _constructor(self, kind, count):
        """The function that a call of the class runs, if it is in this file."""
        for item in self._line(kind):
            for name in self.rules.constructors:
                found = item.names.get(name.replace("{count}", str(count)))
                if isinstance(found, Local):
                    return found
        return None

    def _builds(self, local):
        count = str(len(local.node.parameters))
        names = [n.replace("{count}", count) for n in self.rules.constructors]
        return local.node.name in names

    def _object(self, node, kind, root):
        """The object that this call makes. In a loop, the one of the round before is
        another object."""
        count = self.made[id(node), root] = self.made.get((id(node), root), 0) + 1
        key = id(node), root, count % 2 if self.loops else 1
        found = self.objects.get(key)
        if found is None:
            found = self.objects[key] = Object(kind, self.current, root)
        return found

    def _new(self, kind, node, args, named):
        if not self.apart:
            for name, value in self._starting(kind, node, args, named).items():
                self._member(kind, name, value)
            return kind
        found = self._object(node, kind, kind)
        fields = self._starting(kind, node, args, named)
        for name, value in fields.items():
            self._learn(kind, name, value)
        self._begin(found, fields)
        return found

    def _begin(self, item, fields):
        """Set every field of a new object, so that no path sees one without them."""
        names = dict.fromkeys(fields)
        for kind in self._line(item.kind):
            names.update(
                (name, None)
                for name, value in kind.names.items()
                if not isinstance(value, Local)
            )
            for facts in (self.known, self.facts):
                names.update(dict.fromkeys(facts.get(kind, ())))
        self.steps += 5 * len(names)
        for name in names:
            known = name in fields
            self._set(item, name, fields[name] if known else self._unset(item, name))

    def _parent(self, func):
        """super(...) or super().__init__(...) in a constructor."""
        if isinstance(func, Attr) and func.name in self.rules.constructors:
            func = func.base.func if isinstance(func.base, Call) else None
        named = isinstance(func, Name) and func.name == "super"
        inside = self.building or not self.apart and self.type is not None
        return named and inside and bool(self.type.bases)

    def _inherited(self, node):
        """Fields that the constructor of the class above sets belong to this object."""
        args = [self.value(arg) for arg in node.args]
        named = {name: self.value(item) for name, item in node.named.items()}
        for kind in self.type.bases:
            for name, value in self._starting(kind, node, args, named).items():
                self._member(self.own, name, value)

    def _starting(self, kind, node, args, named):
        """The fields of a new object, as this call decides them."""
        local = self._constructor(kind, len(args))
        if local is None:
            return named
        self._seen_by(local)
        passed = self._given(local, args, named, node)
        self._replace(local, node, passed)
        if not self.apart:
            return {}
        names = {
            name: None
            for facts in (self.known, self.facts)
            for name in facts.get((MADE, local), ())
        }
        fields = {}
        for name in names:
            value = self._fact((MADE, local), name)
            value = self._here_only(value, local, node, passed)
            fields[name] = self._results(value, local, node, passed)
        return fields

    def _here_only(self, value, local, node, passed):
        """Drop what other calls of a function have passed, and unused defaults."""
        found = options(value)
        if len(found) < 2 and not any(map(origins, found)) and not passed:
            return value
        kept = {}
        for option in self._candidates(value, local, node):
            function, name = getattr(option, "default", None) or (None, None)
            if function is not local.node or name not in passed:
                kept[option] = None
        self.steps += len(kept)
        for option in (o for v in passed.values() for o in options(v)):
            if option in kept or not origins(option):
                continue
            self.steps += 1
            if option in self.index[id(value), id(local)][2]:
                kept[option] = None
        if len(kept) == len(found):
            return value
        return merged(*kept, limit=MAX_GIVEN)

    def _candidates(self, value, local, node):
        """What this call can have passed, or no call. Each value is sorted once."""
        known = self.index.get((id(value), id(local)))
        if known is None or known[0] is not value or known[1] != len(local.calls):
            found, general, by_call = options(value), [], {}
            self.steps += 2 * len(found)
            for option in found:
                calls = [id(p) for p in origins(option) if id(p) in local.calls]
                for call in calls:
                    by_call.setdefault(call, []).append(option)
                if not calls:
                    general.append(option)
            known = value, len(local.calls), set(found), general, by_call
            self.index[id(value), id(local)] = known
        return [*known[3], *known[4].get(id(node), ())]

    def _called(self, local, node, args, named, receiver):
        """Call a function of this file. An object that it made belongs to this call."""
        self.steps += 5
        self._seen_by(local)
        passed = self._given(local, args, named, node)
        if receiver is not None:
            name = local.node.receiver
            passed[name] = receiver
            inner = receiver is self.own and (self.building or not self._outside())
            if not inner:
                self.again |= not local.outside
                local.outside = True
                self._pass(local, name, receiver, node)
                self._arrive(local, passed, node)
        elif passed:
            self._arrive(local, passed, node)
        done, value = self._short(local, passed)
        if done:
            return value
        self._changed()
        self._affect(local, node, passed)
        self._replace(local, node, passed)
        return self._results(local.result, local, node, passed)

    @staticmethod
    def _lasting(scopes):
        """The scopes around a function. Their order is the same each time it is read."""
        return [scope for scope in scopes if not isinstance(scope, Snapshot)]

    @staticmethod
    def _real(scope, name):
        """The scope that a name found in this one belongs to."""
        while isinstance(scope, Scope) and name in scope.places:
            scope = scope.places[name]
        return scope

    def _sets(self, name, scope, value):
        """This function stores a value in a name of one of the scopes around it."""
        around = self._lasting(self.scopes[: self.base])
        self.steps += len(around)
        for depth, one in enumerate(around):
            if one is scope:
                self._learn((SETS, self.current), (depth, name), value)

    def _replace(self, local, node, passed):
        """Add what a call of this function stores in names outside it."""
        key = SETS, local
        names = {**self.known.get(key, {}), **self.facts.get(key, {})}
        if not names:
            return
        inside = {id(scope): depth for depth, scope in enumerate(self.scopes)}
        around = self._lasting(local.scope[0])
        self.steps += len(inside) + len(around)
        for depth, name in names:
            scope = around[depth] if depth < len(around) else None
            value = self._here_only(self._fact(key, (depth, name)), local, node, passed)
            value = self._results(value, local, node, passed)
            if id(scope) not in inside or value is None:
                continue
            if inside[id(scope)] >= self.base and isinstance(name, tuple):
                self._fill(scope, name, value)
                continue
            if inside[id(scope)] >= self.base:
                self._put(scope, name, joined([scope.get(name), value]))
                continue
            self._sets(name, scope, value)
            if isinstance(name, tuple):
                self._fill(scope, name, value)
                continue
            scope[name] = joined([scope.get(name), value])
            for one in self.scopes[: self.base]:
                if one is not scope and name in one and self._real(one, name) is scope:
                    one[name] = joined([one[name], value])
            own = self.scopes[self.base]
            if name in own and self._real(own, name) is scope:
                self._put(own, name, joined([own[name], value]))

    def _short(self, local, passed):
        """Follow a function that only gets a field with the object it is for."""
        first = next((n for n in local.node.body[:3] if not isinstance(n, Const)), None)
        target = first.value if isinstance(first, Return) else None
        names = [name for name, _ in local.node.parameters]
        if isinstance(target, Attr) and isinstance(target.base, Name):
            holder = target.base.name
            if holder in self.rules.own and local.scope[1] is not None:
                holder = None
            elif holder not in names:
                return False, None
        elif self.rules.implicit and isinstance(target, Name) and local.scope[1]:
            holder = None
            if target.name in names:
                return False, None
        else:
            return False, None
        found = options(passed.get(holder))
        if not found or not all(isinstance(o, Object) for o in found):
            return False, None
        return True, joined([self._field(o, target.name, target) for o in found])

    def duplicate(self, value, node, named):
        """Copies of objects, with some fields changed."""
        found = []
        for option in options(value):
            for item in leaves(option) or (option,):
                if isinstance(item, Object):
                    new = self._object(node, item.kind, item)
                    names = {**dict.fromkeys(item.names), **option.names}
                    fields = {
                        name: self._read(option, name)
                        if (option, name) in self.fields
                        else self._seen(option, item, name)
                        for name in names
                    }
                    self._begin(new, {**fields, **named})
                    item = new
                elif isinstance(item, Type):
                    for name, changed in named.items():
                        self._member(item, name, changed)
                elif isinstance(item, Rows):
                    item = Rows(dict(item.values), dict(item.places), item.default)
                found.append(item)
        return merged(*found)

    def _changed(self):
        """A function of this file ran. It can have set fields of objects seen here."""
        for name, found in self.names.items():
            if self.writers.get(name, {}).keys() - {self.current}:
                self._unmark(name, found)
        if self.looked != self.loosenings:
            waiting = [(item, name) for name in self.open for item in self.open[name]]
        else:
            waiting = list(self.unseen)
        for item, name in waiting:
            if name in self.loosened:
                if (item, name) not in self.fields:
                    continue
                self.steps += 5 + len(options(self.fields[item, name])) // 2
                values = [
                    self._fact((LOOSE, leaf), name)
                    if isinstance(leaf, Type)
                    else self._others(leaf, name)
                    for leaf in item.of or (item,)
                ]
                old = self.fields[item, name]
                value = joined([old, *values])
                if value != old:
                    self._put(self.fields, (item, name), value)
        self.unseen, self.looked = {}, self.loosenings

    def _results(self, value, local, node, passed, depth=0):
        """The result of one call. Objects made in the function are new for each."""
        found = options(value)
        if not any(isinstance(o, (Object, Seq)) for o in found):
            return value
        results, made = [], {}
        for option in found:
            if isinstance(option, Seq) and depth < 2:
                self.steps += len(option.values)
                items = [
                    self._results(v, local, node, passed, depth + 1)
                    for v in option.values
                ]
                same = all(a is b for a, b in zip(items, option.values, strict=True))
                results.append(option if same else Seq(items))
            elif not isinstance(option, Object) or option.maker is not local:
                results.append(option)
            elif option.of:
                results.append(passed.get(option.name) or merged(*option.of))
            else:
                made.setdefault((option.kind, option.root), []).append(option)
        for (kind, root), sources in made.items():
            new = self._object(node, kind, root if root is not kind else sources[0])
            fields = {}
            for name in dict.fromkeys(name for o in sources for name in o.names):
                values = joined([self._held(o, name) for o in sources])
                fields[name] = self._here_only(values, local, node, passed)
            self._begin(new, fields)
            results.append(new)
        return merged(*results)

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

    def _adjust(self, node):
        """Work out a change of a value that is written in the same function.

        Any other number or text becomes unknown. What is in a list or a table stays, and
        so does an object of a library, such as a set of flags.
        """
        old, part = self.value(node.target), self.value(node.value)
        plain = [option for option in options(old) if isinstance(option, Lit)]
        if any(type(option.value) is int for option in plain):
            if self.loops and isinstance(node.target, Name):
                # A counter. Its first value stays, but names[i++] can be any entry.
                value = merged(old, CHANGED)
                self._store(node.target, value, node)
                return old if node.after else value
        if not plain:
            if node.operator == "+":
                self.grow(old, self.listed(part), False)
            return old
        kept = [option for option in options(old) if not isinstance(option, Lit)]
        if self._written(node.target, old) and id(part) in self.fixed:
            kept.append(self._combined(node.operator, [old.value, part.value]))
        elif node.operator == "+":
            texts = [option for option in plain if isinstance(option.value, str)]
            for option in texts:
                more = part.value if isinstance(part, Lit) else None
                apart = isinstance(more, str) and SEPARATED.match(more)
                if apart and not self.loops:
                    kept.append(self._combined("+", [option.value, more]))
                elif apart or NAMES_MORE.search(option.value):
                    kept.append(option)
                if apart and self.loops:
                    kept.append(part)
        for option in plain:
            if option.place and option not in kept:
                self._mention(option, option.place)
            if type(option.value) is int and not any(kept):
                kept.append(CHANGED)
        value = merged(*kept)
        self._store(node.target, value, node)
        return old if node.after else value

    def _written(self, target, value):
        """Whether a name of this function has a value that is written in it."""
        if self.loops or id(value) not in self.fixed or not isinstance(target, Name):
            return False
        here = any(target.name in scope for scope in self.scopes[self.base :])
        return here and target.name not in self.outer

    def _store(self, target, value, node):
        if isinstance(target, Name):
            self._store_name(target.name, value, node.declares)
        elif isinstance(target, Attr):
            general = self.rules.settings.get(target.name)
            own = self._own(target.base)
            base = self._self() if own else self.value(target.base)
            known = any(
                isinstance(o, (Thing, Ref)) and self._api(o, target) in self.rules.calls
                for o in options(base)
            )
            self.site = target.line
            if general and not known:
                asked = Asked(self, target, target.name, None, [value], {}, {})
                general(asked)
            outer = isinstance(base, Rows) and self._beyond(target, target.name, value)
            for option in options(base):
                if isinstance(option, Rows):
                    self._store_field(option, target.name, value, target, base, outer)
                elif isinstance(option, (Thing, Ref)):
                    self._setting(option, target, value)
                elif isinstance(option, (Type, Object)):
                    self._member(option, target.name, value, option is base)
            self._remark(target, base, target.name, value, outer)
            if self.linker and isinstance(base, Module):
                self.linker.store(self, base, target.name, value)
        elif isinstance(target, Index):
            base, key = self.value(target.base), self.value(target.key)
            if isinstance(key, Lit) and isinstance(key.value, (str, int)):
                outer = isinstance(base, Rows)
                outer = outer and self._beyond(target, key.value, value)
                for option in options(base):
                    if isinstance(option, Rows):
                        self._store_field(option, key.value, value, target, base, outer)
                    elif isinstance(option, Seq):
                        self._store_entry(option, key.value, value)
                        self._tell(option, key.value, value)
                    elif isinstance(option, (Type, Object)):
                        self._member(option, key.value, value, option is base)
                self._remark(target, base, key.value, value, outer)
        elif isinstance(target, Group):
            rows = [o.values for o in options(value) if isinstance(o, Seq)]
            self.steps += len(rows) * len(target.items)
            for index, item in enumerate(target.items):
                known = merged(*(row[index] for row in rows if index < len(row)))
                self._store(item, certain(known), node)
        elif isinstance(target, Table):
            for name, item in target.pairs:
                self._unpack(value, name, item, node)
        elif target is not None:
            self.value(target)

    def _unpack(self, value, name, item, node):
        """const {name: item = default} = value. The default counts where value is an
        object without this field."""
        found, other = [], None
        if isinstance(item, Assign):
            item, other = item.target, self.value(item.value)
        for option in options(value) or (None,):
            known = option and self._field(option, name.value, name)
            if known is not None:
                found.append(known)
            there = isinstance(option, Rows) and name.value in option.values
            sure = there or known is not None and isinstance(option, (Object, Type))
            if other is not None and not sure:
                found.append(self._from(option, other))
        self._store(item, certain(merged(*found)), node)

    def _from(self, row, value):
        """What is read from an options object came with the call that passed it."""
        if self.current is None or not isinstance(row, Rows):
            return value
        calls = [n for number, n in row.places.items() if number in self.current.calls]
        own = row.default is not None and row.default[0] is self.current.node
        through = calls[0] if len(calls) == 1 else None
        default = row.default if own else None
        if through is None and default is None:
            return value
        found = []
        for option in options(value):
            if isinstance(option, Rows):
                option.places.update((id(call), call) for call in calls)
                option.default = option.default or default
            elif isinstance(option, (Lit, Ref)) and not origins(option):
                self.mentioned.pop(id(option), None)
                mark = option.default or default
                option = replace(option, through=through, default=mark)
            found.append(option)
        if isinstance(value, Many):
            return replace(value, options=tuple(dict.fromkeys(found)))
        return next(iter(found), None)

    @staticmethod
    def listed(value):
        return [v for o in options(value) if isinstance(o, Seq) for v in o.values]

    def _added(self, node, holder, args, named):
        """names.append(value), or fields.update(name=value)"""
        name = node.func.name
        if name in self.rules.grows:
            start, moves, lists = self.rules.grows[name]
            more = args[start:]
            more = [v for value in more for v in self.listed(value)] if lists else more
            self.grow(holder, more, moves)
        elif name == "update" and self.rules.explicit_self:
            rows = [
                o.values
                for o in options(args[0] if args else None)
                if isinstance(o, Rows)
            ]
            found = [item for table in rows for item in table.items()]
            found += [(key, (value, node.named[key])) for key, value in named.items()]
            for option in options(holder):
                self.steps += len(found)
                for key, (value, place) in found if isinstance(option, Rows) else ():
                    self._store_field(option, key, value, place, holder)

    @staticmethod
    def _apart(value, seq):
        """Whether a value is small and does not hold this list, or it would never end."""
        waiting, seen = [(value, 0)], 0
        while waiting:
            value, depth = waiting.pop()
            for option in options(value):
                if not isinstance(option, (Rows, Seq)):
                    continue
                held = option.values
                inner = [v for v, _ in held.values()] if type(held) is dict else held
                seen += 1 + len(inner)
                if option is seq or depth == MAX_INNER or seen > MAX_WANTED:
                    return False
                waiting += [(item, depth + 1) for item in inner]
        return True

    def grow(self, lists, more, moves):
        """Add entries to a list. If that depends on a condition, a new one can stand at
        any place after those that were written, and the last one of these can be last."""
        for seq in options(lists) if more else ():
            if not isinstance(seq, Seq):
                continue
            more = [value if self._apart(value, seq) else None for value in more]
            own = len(seq.values) if seq.own is None else seq.own
            seq.own = own = 0 if moves else own
            seq.added += len(more)
            count = min(len(seq.values) - own + len(more), MAX_ADDED)
            found = [*seq.values[max(own - 1, 0) :], *more]
            unknown = [None] if None in found else []
            every = merged(*{id(value): value for value in found}.values())
            self.steps += len(found)
            seq.values[own:] = [every] * count + unknown
            self._tell(seq, (GROWN, moves), merged(*more))

    @staticmethod
    def _store_entry(seq, index, value):
        """An entry of a list is replaced. What was there still counts."""
        if type(index) is int and -len(seq.values) <= index < len(seq.values):
            seq.values[index] = merged(seq.values[index], value)

    def _beyond(self, target, name, value):
        """Whether a function sets a field of a table that a name outside it stands for.

        That counts for every function, as nobody knows when this one runs.
        """
        path, node = [name], target.base
        while isinstance(node, (Attr, Index)) and len(path) < MAX_INNER:
            key = node.key if isinstance(node, Index) else Const(value=node.name)
            if not isinstance(key, Const) or not isinstance(key.value, (str, int)):
                return False
            path.append(key.value)
            node = node.base
        if self.current is None or not isinstance(node, Name) or self._own(node):
            return False
        scope = next((s for s in reversed(self.scopes) if node.name in s), None)
        scope = self._real(scope, node.name)
        if not any(scope is one for one in self.scopes[: self.base]):
            return False
        path = (node.name, *reversed(path))
        self.filled[path] = target
        if value is not None:
            self._sets(path, scope, value)
        for option in options(self.value(target.base)) if self.linker else ():
            # Another file can read the table before the one with this function comes.
            other = isinstance(option, Rows) and option.node
            if other and other.line // LINES != target.line // LINES and value:
                self._learn((FILLED, other), name, value)
        return True

    def _tell(self, table, name, value):
        """Remember what this function does to a list or a table that it gets."""
        for parameter, got in self.tables.items():
            if any(table is one for one in got):
                known = joined([value, KEPT])
                self._learn((DOES, self.current), (parameter, name), known)

    def _store_field(self, rows, name, value, node, base, outer=False):
        """Replace a field, or add a value if base can be another object as well."""
        self._overwritten(name, value)
        self._tell(rows, name, value)
        found = value, node
        if rows is not base or outer or id(rows) in self.passed:
            # A function that has got it before can have seen what was there.
            found = joined([rows.values.get(name), found])
            self._shared(found[0])
        self._put(rows.values, name, found)

    @staticmethod
    def _several(value):
        return isinstance(value, Many) and any(
            isinstance(option, (Object, Rows)) for option in value.options
        )

    def _remark(self, target, base, name, value, outer=False):
        """A field written through a name has that value when it is read through the same
        name, whichever object that is."""
        passed = isinstance(base, Rows) and id(base) in self.passed
        known = isinstance(target.base, Name) and (passed or self._several(base))
        if known or outer:
            self.names.setdefault(name, {})[id(base)] = base
            self._put(self.through, (id(base), name), value, KEPT)

    def _marked(self, base, name):
        """What this path has written through this value, or KEPT."""
        found = self.through.get((id(base), name), KEPT) if self.through else KEPT
        return KEPT if found is None or KEPT in options(found) else found

    def _overwritten(self, name, value, own=True):
        """A field is written, and it can be one that another name stands for."""
        writers = self.writers.setdefault(name, {})
        if own and self.current not in writers:
            writers[self.current] = None
            self.again = True
        self._unmark(name, self.names.get(name, ()), value)

    def _unmark(self, name, found, value=None):
        """What was written there can have changed: to this value, if it is known."""
        self.steps += len(found)
        for key in found:
            known = self.through.get((key, name), KEPT)
            if known is not KEPT:
                now = KEPT if None in (known, value) else joined([known, value])
                self._put(self.through, (key, name), now, KEPT)

    def _store_name(self, name, value, declares):
        """Replace a value. One outside this function is replaced only for the rest of it,
        because nobody knows when the function is called."""
        if self._several(value):
            # Another name, or a later value, can stand for another one of these.
            value = replace(value)
        top = scope = self.scopes[-1]
        old = None
        if self.rules.implicit and not declares and id(top) not in self.members:
            found = next((s for s in reversed(self.scopes) if name in s), top)
            kind = self.members.get(id(found))
            if kind is not None:
                self._member(self._self() if kind is self.type else kind, name, value)
                return
        # The body of a class has names of its own, whatever the function says.
        outward = name in self.outward and top is self.scopes[self.base]
        if (self.rules.assigns_outward or outward) and not declares:
            if self.outward.get(name):
                self.outer[name] = self.scopes[0]
                scope = self.scopes[self.base]
            else:
                for depth in range(len(self.scopes) - 1, -1, -1):
                    if name in self.scopes[depth]:
                        scope = self.scopes[depth]
                        if depth < self.base:
                            self.outer[name] = scope
                            scope = self.scopes[self.base]
                        break
            if name in self.outer and scope is self.scopes[self.base]:
                outer = self.outer[name]
                old = outer.get(name)
                outer[name] = merged(value, old)
                while isinstance(outer, Scope) and name in outer.places:
                    outer = outer.places[name]
                    outer[name] = merged(value, outer.get(name))
                if self.current is not None and value is not None:
                    self._sets(name, outer, value)
        elif top is self.scopes[self.base]:
            self.outer.pop(name, None)
        self._put(scope, name, value, old)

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

    def _const(self, node):
        """The same object in every pass, so that its use is seen in all of them."""
        found = self.literals.get(id(node))
        if found is None:
            found = self.literals[id(node)] = Lit(node.value)
            self.fixed.add(id(found))
        return found

    def _name(self, node):
        if self._own(node):
            return self._self()
        for scope in reversed(self.scopes):
            if node.name in scope:
                kind = self.members.get(id(scope))
                if kind is None or not self.rules.implicit:
                    return scope[node.name]
                self.receiver = self._self() if kind is self.type else kind
                return self._field(self.receiver, node.name, node)
        if self.rules.implicit and self.type:
            found = self._field(self._self(), node.name, node)
            if found is not None:
                self.receiver = self._self()
                return found
        known = self.rules.builtins.get(node.name)
        if known and not self.asked:
            self.asked = any(
                k == known or k.startswith((f"{known}.", f"{known}/"))
                for k in self.rules.libraries
            )
        return Ref(known) if known else None

    def _attribute(self, node):
        base = self.receiver = self.value(node.base)
        marked = self._marked(base, node.name)
        if marked is not KEPT:
            return marked
        value = merged(*(self._field(b, node.name, node) for b in options(base)))
        if isinstance(value, Many) and isinstance(base, Many) and base.picked:
            return replace(value, picked=True)
        return value

    def _field(self, base, name, node):
        if isinstance(base, Ref):
            if len(base.name) > MAX_NAME or base.name.split(".").count(name) > 1:
                # Such as node.next.next in a loop.
                return None
            full = self.rules.proper(f"{base.name}.{name}")
            return Ref(full, base.owner, base.place)
        if isinstance(base, Thing):
            if name in base.data:
                return base.data[name]
            return Ref(f"{base.kind}.{name}", base)
        if isinstance(base, Rows):
            return self._from(base, base.values.get(name, (None,))[0])
        if isinstance(base, Type):
            return self._shared(self._held(base, name))
        if isinstance(base, Object):
            value = self._read(base, name)
            known = len(base.of) == 1 and isinstance(base.of[0], Object)
            here = KEPT not in options(self.fields.get((base, name), KEPT))
            if base.maker is self.current and not base.of or known or here:
                return value
            return self._shared(value)
        if isinstance(base, Lit) and isinstance(base.value, str):
            return Ref(f"text.{name}", base)
        if isinstance(base, Module):
            return self.linker.member(self, base, name)
        return None

    def _index(self, node):
        base, key = self.value(node.base), self.value(node.key)
        if isinstance(key, Lit) and isinstance(key.value, (str, int)):
            marked = self._marked(base, key.value)
            if marked is not KEPT:
                return marked
        found = []
        for option in options(base):
            for wanted in options(key) or (None,):
                literal = wanted.value if isinstance(wanted, Lit) else None
                literal = None if unseen(wanted) else literal
                if node.key is None and isinstance(option, Rows):
                    found += [Lit(name) for name in option.values]
                elif isinstance(option, Seq) and literal is None:
                    found += option.values
                elif isinstance(option, Rows):
                    if literal is None:
                        found += [value for value, _ in option.values.values()]
                    elif isinstance(literal, str):
                        found.append(self._field(option, literal, node))
                elif isinstance(option, Seq):
                    if type(literal) is int and -len(option.values) <= literal < len(
                        option.values
                    ):
                        found.append(option.values[literal])
                    elif type(literal) is int and option.own is not None:
                        found += option.values[-1:]
                elif isinstance(literal, str):
                    found.append(self._field(option, literal, node))
                self.steps += 1 + len(found) // 4
                if len(found) > MAX_OPTIONS:
                    found = list(dict.fromkeys(found))[: MAX_OPTIONS + 1]
        value = merged(*found)
        if node.key is not None and isinstance(value, Many):
            if key is not None and not unseen(key):
                return value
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
        return self._rows(rows, node)

    def _rows(self, rows, node):
        """A table, with what functions of other files set in it."""
        for name in self.known.get((FILLED, node), ()) if self.linker else ():
            value = self._fact((FILLED, node), name)
            rows[name] = joined([rows.get(name), (value, node)])
        return Rows(rows, node=node)

    def _either(self, node):
        return merged(*[self.value(item) for item in node.items])

    def _join(self, node):
        values = [self.value(item) for item in node.items]
        literals = [v.value if isinstance(v, Lit) else None for v in values]
        return self._combined(node.operator, literals)

    @staticmethod
    def _combined(operator, literals):
        if operator == "+" and all(isinstance(v, str) for v in literals):
            if sum(map(len, literals)) <= MAX_TEXT:
                return Lit("".join(literals))
            return None
        if len(literals) < 2 or not all(
            type(v) is int and 0 <= v < MAX_NUMBER for v in literals
        ):
            return None
        if operator not in ("+", "*", "-", "<<", "/", "//"):
            return None
        total = literals[0]
        for number in literals[1:]:
            if operator == "<<":
                total = total << number if number < 32 else MAX_NUMBER
            elif operator in ("/", "//"):
                if not number or total % number:
                    return None
                total //= number
            else:
                total = {
                    "+": total + number,
                    "*": total * number,
                    "-": total - number,
                }[operator]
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
        if value is not None and not (isinstance(value, Lit) and value.value is None):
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
            if value.value not in self.spoken:
                self.spoken[value.value] = spoken(value.value)
            algorithm = self.spoken[value.value]
        early = isinstance(node, Const) and id(value) in self.mentioned.used
        if algorithm and not early:
            self.mentioned[id(value)] = algorithm, node.line
            self.kept.append(value)

    def _loose_reference(self, value, node):
        """A function handed over by name is used as well, if nothing took it."""
        for option in options(value):
            if isinstance(option, Ref) and option.name in self.rules.bare:
                self.loose[id(option)] = option, node

    def _call(self, node):
        if self._parent(node.func):
            return self._inherited(node)
        func, receiver = self.value(node.func), None
        holder = self.receiver if isinstance(node.func, Attr) else None
        if isinstance(node.func, Attr) or self.rules.implicit:
            receiver = self.receiver if leaves(self.receiver) else None
        args = [self.value(arg) for arg in node.args]
        named, places = {}, {}
        for name, item in node.named.items():
            places[name] = item
            named[name] = self.value(item)
        results = []
        self.site = node.line
        if any(
            isinstance(o, Ref) and o.name in self.rules.calls for o in options(func)
        ):
            self.cut(func)
        outer = self.picking
        self.picking = outer or isinstance(func, Many) and func.picked
        if func is None and isinstance(node.func, Attr):
            if node.func.name not in self.blind:
                self.blind.add(node.func.name)
                self.again = True
            # The object is unknown, but its arguments may show what it is.
            handler = self.rules.methods.get(node.func.name)
            if handler:
                asked = Asked(self, node, node.func.name, None, args, named, places)
                results.append(handler(asked))
        if func is None and holder is not None:
            self._added(node, holder, args, named)
        for option in options(func):
            if isinstance(option, Local):
                results.append(self._called(option, node, args, named, receiver))
            else:
                results.append(self._apply(option, node, args, named, places))
        self.picking = outer
        if self.through and not isinstance(func, Local):
            # Several functions, or one that nobody knows, can change what they get.
            gone = {id(value) for value in (holder, *args, *named.values())}
            for name, found in self.names.items():
                self._unmark(name, gone.intersection(found))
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
            return self._called(function, node, args, named, None)
        if isinstance(function, Type):
            return self._new(function, node, args, named)
        if isinstance(function, Object):
            kinds = [o for o in function.of if isinstance(o, Type)]
            return merged(*(self._new(kind, node, args, named) for kind in kinds))
        return None

    def _library(self, function, node, args, named, places):
        self.mentioned.pop(id(function), None)
        self.taken[id(function)] = function
        self.site = node.line
        node = function.place or node
        handler = self.rules.calls.get(function.name)
        if handler is None:
            # Builders return themselves. Other results are not followed.
            owner = function.owner
            fluent = isinstance(owner, Thing) and owner.kind in self.rules.fluent
            return owner if fluent else None
        results = []
        shared = {
            id(option)
            for value in (*args, *named.values())
            if isinstance(value, Many)
            for option in value.options
            if any(id(option) in found for found in self.mixed)
        }
        for passed, chosen, rest in self._passed(args, named):
            asked = Asked(
                self, node, function.name, function.owner, chosen, rest, places
            )
            asked.passed, asked.shared = passed, shared
            results.append(handler(asked))
            for option in options(results[-1]):
                if isinstance(option, Thing) and option.made is None:
                    option.made = id(node), option.kind, option.algorithm
        return merged(*results)

    def _passed(self, args, named):
        """Split texts that came through a function of this file by their call.

        Each is then reported where the algorithm is written, not in the wrapper.
        """
        calls = {}
        args = [meant(value) for value in args]
        named = {name: meant(value) for name, value in named.items()}
        for value in (*args, *named.values()):
            origins = [
                option.place if isinstance(option, Lit) else None
                for option in options(value)
                if not isinstance(option, Lit) or isinstance(option.value, str)
            ]
            if any(origins):
                calls.update(dict.fromkeys(origins))
                if self.linker and unseen(value):
                    places = [o.place for o in options(value) if unseen(o)]
                    calls.update(dict.fromkeys(places))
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
        """Remember what is passed to a function of this file, and return it by name."""
        names = [name for name, _ in local.node.parameters]
        if local.bound and self.rules.explicit_self:
            names = names[1:]
        passed = {}
        for name, value in [*zip(names, args, strict=False), *named.items()]:
            if name in names:
                passed[name] = self._pass(local, name, value, node)
        local.calls.add(id(node))
        return passed

    def _bring(self, value, number, depth=0):
        """Remember a key that another file passes to a function of its own file."""
        for option in options(value):
            inner = ()
            if isinstance(option, Thing):
                made = (use for use in option.uses if use.line // LINES == number)
                self.brought.update((use.line, use.column) for use in made)
            elif isinstance(option, Seq):
                inner = option.values
            elif isinstance(option, Rows):
                inner = [row[0] for row in option.values.values()]
            self.steps += len(inner) // 4
            for item in inner if depth < 1 else ():
                self._bring(item, number, depth + 1)

    def _pass(self, local, name, value, node):
        if value is None:
            if self.linker is None:
                return None
            value = Lit(UNSEEN)
        if not isinstance(value, Many):
            self.mentioned.pop(id(value), None)
            self.taken[id(value)] = value
            if isinstance(value, (Lit, Ref)) and value.place is None:
                value = replace(value, place=node, default=None, through=None)
        for option in options(value):
            if isinstance(option, (Rows, Seq)):
                option.places[id(node)] = node
                self.passed[id(option)] = option
        if isinstance(value, Many) and value.picked and name not in local.chosen:
            local.chosen.add(name)
            self.again = True
        self._hand(value, local)
        self.steps += 2 + 2 * len(options(value))
        if self.linker and node.line // LINES != local.node.line // LINES:
            self._bring(value, local.node.line // LINES)
        known = local.given.setdefault(name, {})
        for option in options(value):
            for item in leaves(option) or (option,):
                if item in known:
                    known[item] = None
                    continue
                if len(known) < MAX_GIVEN:
                    known[item] = None
                    self.again |= steady(item)
                else:
                    self.problem = COMPLEX
        return value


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
    # Methods that add to a list: (first argument, moves the others, takes a list).
    grows: dict = field(default_factory=dict)

    @cached_property
    def meant(self):
        """The names that a rule knows, and those that they begin with."""
        found = set(self.libraries)
        for full in (*self.calls, *self.names, *self.bare, *self.types):
            while full and full not in found:
                found.add(full)
                full = full.rpartition(".")[0]
        return found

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
