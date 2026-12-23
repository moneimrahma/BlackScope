"""What other files of a project need to know about one file, without its statements.

An outline says for each statement of the file, and for each method of a class, which
names it sets and uses, and which modules it loads. crypto_project chooses with it what
is followed together.
"""

from dataclasses import dataclass, field, replace
from sys import intern

from .crypto_flow import (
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
    Outward,
    Return,
    Table,
    Try,
    Typed,
)

# Methods that every object of a class runs.
MAKERS = ("__init__", "__new__", "__post_init__", "constructor")
MAX_WORD = 200

# Whether crypto_project follows cryptography from file to file. That takes many times as
# long in some projects, also in small ones, so each file is followed alone for now.
ACROSS_FILES = False


@dataclass(slots=True)
class Part:
    """One statement, or one method of a class.

    names: what it sets, and for a method its name. words: every name that it uses.
    size: how many nodes it has. first, last: its lines. loads: (name or None, module,
    name in the module or None) for each import. None for the name means every name if
    it is a statement of Python, and that the module has no name in anything else.
    members: the methods that can be left out, if it is a class. They count for
    themselves only. stores: it is a method that sets a field. offers: names of
    functions in an object literal. writes: names of fields that it sets, such as BITS
    for config.BITS = 1024. outward: names that it sets and does not declare. fields:
    what the body of a class or an object sets. gives: names that it exports without a
    name in the file. renames: whether it only gives something another name.
    """

    names: tuple = ()
    words: tuple = ()
    size: int = 0
    first: int = 0
    last: int = 0
    loads: tuple = ()
    members: list = field(default_factory=list)
    stores: bool = False
    offers: tuple = ()
    writes: tuple = ()
    outward: tuple = ()
    fields: tuple = ()
    gives: tuple = ()
    renames: bool = False


@dataclass(slots=True)
class Outline:
    """exports: (name, name in the file or in target, target or None).

    package: of a Java file."""

    parts: list = field(default_factory=list)
    exports: list = field(default_factory=list)
    package: str | None = None
    # What a reader needs to know about the other files. Only crypto_java uses it.
    given: object = None


def told(flow, make):
    """What an Analysis says to other files: make() gives the outline of this one. flow
    is None if nothing in the file can be a use."""
    if not ACROSS_FILES:
        return ()
    more = (tuple(flow.wanting), flow.carried()) if flow else ()
    return make(), *more


def outline(body, package=None, words=(), outward=True):
    """words: names that a reader has seen and left out, for every statement. outward:
    whether a function can set a name outside itself without saying so."""
    found = Outline(package=package)
    for statement in body:
        whole = holder(statement)
        methods = {}
        for item in whole.body if whole else ():
            name = method(item)
            if name and not _always(name):
                methods[id(item)] = name
        known = len(found.exports)
        part = _part(found, statement, methods, words, outward)
        part.gives = tuple(n for n, *rest in found.exports[known:] if not any(rest))
        part.renames = _renames(statement)
        part.names = tuple(set_by(statement))
        inner = (n for i in whole.body for n in set_by(i)) if whole else keys(statement)
        part.fields = tuple(dict.fromkeys(inner))
        for item in whole.body if whole else ():
            if id(item) in methods:
                inner = _part(found, item, {}, (), outward)
                inner.names = (plain(methods[id(item)]),)
                part.members.append(inner)
        found.parts.append(part)
    return found


def _renames(statement):
    waiting = [statement]
    while waiting:
        node = waiting.pop()
        if isinstance(node, (Export, Assign)):
            inner = isinstance(node.value, (Group, Table))
            given = children(node.value) if inner else [node.value]
            if any(isinstance(value, (Attr, Name)) for value in given):
                return True
        if isinstance(node, (Block, Other)):
            waiting += children(node)
    return False


def plain(name):
    """Without the number of parameters that crypto_java_syntax adds."""
    return intern(name.partition("()")[0])


def _part(found, node, left_out, words, outward):
    """What stands below a node, without the methods in left_out."""
    part, words, loads, offers = Part(), dict.fromkeys(words), {}, []
    writes, outside, own = {}, {}, set()
    waiting, first, last, size = [node], 0, 0, 0
    while waiting:
        node = waiting.pop()
        if node is None or id(node) in left_out:
            continue
        size += 1
        line = node.line
        if line:
            last = max(last, line)
            first = min(first or line, line)
        kind = type(node)
        if kind is Name:
            words[plain(node.name)] = None
        elif kind is Attr:
            words[plain(node.name)] = None
            waiting.append(node.base)
        elif kind is Import or kind.__name__ == "TypeImport":
            loads[_import(node)] = None
        elif kind is Export:
            found.exports.append((node.name, node.local, node.target))
            if node.local and not node.target:
                words[intern(node.local)] = None
            waiting.append(node.value)
        elif kind is not Const:
            if isinstance(node, Function):
                own.update(name for name, _ in node.parameters)
            if kind is Outward:
                outside.update(dict.fromkeys(node.names))
            elif kind in (Assign, Adjust) and isinstance(node.target, (Attr, Name)):
                name = plain(node.target.name)
                if isinstance(node.target, Attr):
                    writes[name] = None
                elif getattr(node, "declares", False):
                    own.add(name)
                elif outward:
                    outside[name] = None
            if kind is Assign:
                part.stores = part.stores or isinstance(node.target, Attr)
                loads.update(dict.fromkeys(_required(node)))
            elif kind is Call and (module := required(node)):
                loads[None, module, None] = None
            elif kind is Table:
                offers += [
                    intern(key.value)
                    for key, item in node.pairs
                    if isinstance(item, Function)
                    and isinstance(key, Const)
                    and isinstance(key.value, str)
                ]
            waiting += children(node)
    part.words, part.size, part.loads = tuple(words), size, tuple(loads)
    part.offers, part.writes = tuple(offers), tuple(writes)
    part.outward = tuple(name for name in outside if name not in own)
    part.first, part.last = first, last
    return part


def member(node, number):
    """The method with this number of the class that a statement declares."""
    found = [i for i in holder(node).body if (n := method(i)) and not _always(n)]
    return found[number]


def _always(name):
    """Whether this is a method that every object of a class runs."""
    return name.startswith("<init>") or name in MAKERS


def around(node, names):
    """The words that decide what is passed to, or set as, one of these names.

    It starts with the calls that have such a name, and with what is assigned to it. Then
    it adds what gives the arguments of these calls their value.
    """
    steps, words, waiting = [], set(), [node]
    while waiting:
        node = waiting.pop()
        kind = type(node)
        if kind is Call:
            used, func = _words(node), node.func
            # Java: a method of this class, or one that is imported.
            func = func.items[0] if isinstance(func, Either) and func.items else func
            called = plain(func.name) if isinstance(func, (Name, Attr)) else None
            first = {_root(func.base)} if isinstance(func, (Attr, Index)) else set()
            passed = {_root(arg) for arg in (*node.args, *node.named.values())}
            steps.append((first - OWN, passed - OWN, called, used))
            direct = first | passed | {called}
            words.update(() if names.isdisjoint(direct) else used)
        elif kind in (Assign, Adjust):
            used, target = _words(node), node.target
            named = isinstance(target, (Name, Attr)) and plain(target.name) in names
            steps.append(({*set_by(node), _root(target)} - OWN, set(), None, used))
            words.update(used if named else ())
            calls = names & used
            if calls and not named:
                words |= steps[-1][0]
        waiting += children(node)
    known = None
    while known != len(words):
        known = len(words)
        for first, passed, called, used in steps:
            if not first.isdisjoint(words):
                words |= used
            elif called and not passed.isdisjoint(words):
                words.add(called)
    return words - {None}


OWN = {"self", "this", "cls", "super", None}


def _root(node):
    """a for a.b[c].d(), or None."""
    while node is not None:
        if isinstance(node, Name):
            return plain(node.name)
        if isinstance(node, (Attr, Index)):
            node = node.base
        elif isinstance(node, Call):
            node = node.func
        elif isinstance(node, Typed):
            node = node.value
        else:
            return None
    return None


def _words(node):
    """Every name below a node."""
    found, waiting = set(), [node]
    while waiting:
        node = waiting.pop()
        if isinstance(node, (Name, Attr)):
            found.add(plain(node.name))
        waiting += children(node)
    return found


def keys(node):
    """The names of fields that an object at the top of a file is made with."""
    waiting = [node]
    while waiting:
        node = waiting.pop()
        if isinstance(node, Table):
            for key, _ in node.pairs:
                if isinstance(key, Const) and isinstance(key.value, str):
                    yield intern(key.value)
        elif isinstance(node, Call):
            yield from node.named
        if not isinstance(node, (Function, Class)):
            waiting += children(node)


def _import(node):
    """(name, module, name in it). Python has only one text for the last two."""
    module, inner = node.full, node.target[len(node.full) :].removeprefix(".")
    name = None if " " in (node.name or "") else node.name
    return name, module, inner if name or not node.name else None


def required(node):
    """The module of require("x") or import("x"), or None."""
    while isinstance(node, Typed) or isinstance(node, Attr):
        node = node.value if isinstance(node, Typed) else node.base
    if isinstance(node, Call) and isinstance(node.func, Name) and len(node.args) == 1:
        if node.func.name in ("require", "import") and isinstance(node.args[0], Const):
            value = node.args[0].value
            return value if isinstance(value, str) else None
    return None


def _required(node):
    """const x = require("y"), const {a: b} = require("y"), const x = require("y").a"""
    module = required(node.value)
    if module is None:
        return
    inner = node.value.name if isinstance(node.value, Attr) else ""
    if isinstance(node.target, Name):
        yield intern(node.target.name), module, inner
    elif isinstance(node.target, Table) and not inner:
        for key, item in node.target.pairs:
            item = item.target if isinstance(item, Assign) else item
            if isinstance(key, Const) and isinstance(item, Name):
                yield intern(item.name), module, str(key.value)


FIELDS = {
    Adjust: ("target", "value"),
    Assign: ("target", "value"),
    Block: ("body", "orelse"),
    Branch: ("first", "paths"),
    Call: ("func", "args", "named"),
    Class: ("bases", "body"),
    Const: (),
    Either: ("items",),
    Exit: (),
    Function: ("parameters", "body", "returns"),
    Group: ("items",),
    Index: ("base", "key"),
    Join: ("items",),
    Other: ("items",),
    Outward: (),
    Return: ("value",),
    Table: ("pairs",),
    Try: ("body", "handlers", "orelse", "last"),
    Typed: ("type", "value"),
}


def children(node):
    """The nodes right below a node."""
    names = FIELDS.get(Function if isinstance(node, Function) else type(node))
    if names is None:
        kinds = type(node).__mro__
        names = [name for kind in kinds for name in getattr(kind, "__slots__", ())]
    found = []
    for name in names:
        value = getattr(node, name)
        if isinstance(value, Node):
            found.append(value)
        elif isinstance(value, dict):
            found += value.values()
        elif isinstance(value, list):
            _flat(value, found)
    return found


def _flat(values, found):
    for value in values:
        if isinstance(value, Node):
            found.append(value)
        elif isinstance(value, (list, tuple)):
            _flat(value, found)


def method(node):
    """The name of a function, with decorators or not. None for anything else."""
    if isinstance(node, Other) and node.items:
        node = node.items[-1]
    if isinstance(node, Block) and node.body:
        node = node.body[0]  # export function f() {}
    return node.name if isinstance(node, Function) else None


def holder(node):
    """The class that a statement declares, or None."""
    while node is not None and not isinstance(node, Class):
        if isinstance(node, Other) and node.items:
            node = node.items[-1]
        elif isinstance(node, Block) and node.always and node.body:
            node = node.body[0]
        elif isinstance(node, (Export, Assign, Typed)):
            node = node.value
        else:
            return None
    return node


def without(node, left_out):
    """The same statement, whose class lacks the methods with these numbers."""
    if isinstance(node, Class):
        body, number = [], -1
        for item in node.body:
            name = method(item)
            if name and not _always(name):
                number += 1
                if number in left_out:
                    continue
            body.append(item)
        return replace(node, body=body)
    if isinstance(node, Other):
        return replace(
            node, items=[*node.items[:-1], without(node.items[-1], left_out)]
        )
    if isinstance(node, Block):
        return replace(node, body=[without(node.body[0], left_out), *node.body[1:]])
    return replace(node, value=without(node.value, left_out))


def set_by(node):
    """The names that a statement gives to the module, also in its inner blocks."""
    found, waiting = {}, [node]
    while waiting:
        node = waiting.pop()
        if isinstance(node, (Function, Class)):
            if node.name:
                found[node.name] = None
        elif isinstance(node, Assign):
            waiting.append(node.value if isinstance(node.value, Assign) else None)
            targets = [node.target]
            while targets:
                target = targets.pop()
                if isinstance(target, Name):
                    found[target.name] = None
                elif isinstance(target, Attr) and isinstance(target.base, Name):
                    # A function that is added to a class.
                    found[f"{target.base.name}.{target.name}"] = None
                elif isinstance(target, Assign):
                    targets.append(target.target)
                elif isinstance(target, Group):
                    targets += target.items
                elif isinstance(target, Table):
                    targets += [item for _, item in target.pairs]
        elif isinstance(node, (Other, Group)):
            waiting += node.items
        elif isinstance(node, Export):
            waiting.append(node.value)
        elif isinstance(node, (Block, Branch, Try)):
            waiting += children(node)
    return [intern(name) for name in found]
