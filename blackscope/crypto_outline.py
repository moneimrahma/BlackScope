"""What other files of a project need to know about one file, without its statements.

An outline says for each statement of the file, and for each method of a class, which
names it sets and which it uses. crypto_project chooses with it what is followed together.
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


@dataclass(slots=True)
class Part:
    """One statement. names: what it sets. words: every name that it uses.

    size: how many nodes it has. members: (name, words, size) of each method that can
    be left out, if it is a class. The other values do not count them. plain: it is
    neither a function nor a class.
    """

    names: tuple = ()
    words: tuple = ()
    size: int = 0
    members: list = field(default_factory=list)
    plain: bool = True


@dataclass(slots=True)
class Outline:
    """imports: (name or None, target, full) as in the Import nodes. exports: (name,
    name in the file or in target, target or None). package: of a Java or Go file."""

    parts: list = field(default_factory=list)
    imports: list = field(default_factory=list)
    exports: list = field(default_factory=list)
    package: str | None = None


def outline(body, package=None, words=None):
    """words: names that a reader has seen and left out, for every statement."""
    found = Outline(package=package)
    for statement in body:
        part = Part()
        whole = holder(statement)
        methods = {}
        for item in whole.body if whole else ():
            name = method(item)
            if name and not name.startswith("<init>") and name not in MAKERS:
                methods[id(item)] = name
        used, part.size = _words(found, statement, methods)
        if words:
            used.update(words)
        for item in whole.body if whole else ():
            if id(item) in methods:
                inner, size = _words(found, item, {})
                name = intern(methods[id(item)])
                part.members.append((name, tuple(inner), size))
        part.words, part.names = tuple(used), tuple(set_by(statement))
        part.plain = whole is None and method(statement) is None
        found.parts.append(part)
    return found


def _words(found, node, left_out):
    """The names below a node, and how many nodes there are."""
    words, size, waiting = {}, 0, [node]
    while waiting:
        node = waiting.pop()
        if node is None or id(node) in left_out:
            continue
        size += 1
        kind = type(node)
        if kind is Name:
            words[intern(node.name)] = None
        elif kind is Attr:
            words[intern(node.name)] = None
            waiting.append(node.base)
        elif kind is Import:
            found.imports.append((node.name, node.target, node.full))
        elif kind is Export:
            found.exports.append((node.name, node.local, node.target))
            waiting.append(node.value)
        elif kind is not Const:
            waiting += children(node)
    return words, size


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
    names = FIELDS.get(type(node))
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
            if name and not name.startswith("<init>") and name not in MAKERS:
                number += 1
                if number in left_out:
                    continue
            body.append(item)
        return replace(node, body=body)
    if isinstance(node, Other):
        return replace(node, items=[*node.items[:-1], without(node.items[-1], left_out)])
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
                    # A method of Go, or a function added to a class.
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
