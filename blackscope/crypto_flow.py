"""Follow names and constant values through one source file, whatever its language.

A reader for each language turns code into the nodes below. This module then finds out
which library function a call reaches and which constants it gets, and asks the rules of
that language what the call means. Nothing is imported, run or evaluated: the only
arithmetic is on small whole numbers and short strings that are written in the file.
"""

from dataclasses import dataclass, field

from .crypto_analysis import Hint, Use
from .crypto_catalog import (
    ALGORITHMS,
    POST_QUANTUM,
    VULNERABLE,
    WEAK_HASHES,
    Named,
    digest,
    note,
)

MAX_TEXT = 4096
MAX_OPTIONS = 8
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
    """Something whose value is not followed. Its parts are still looked at."""

    items: list = field(default_factory=list)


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


@dataclass(slots=True, eq=False)
class Block(Node):
    """Statements that may not run, or not only once."""

    body: list = field(default_factory=list)
    scoped: bool = False


@dataclass(slots=True, eq=False)
class Function(Node):
    name: str | None = None
    parameters: list = field(default_factory=list)
    body: list = field(default_factory=list)
    method: bool = False


@dataclass(slots=True, eq=False)
class Class(Node):
    name: str | None = None
    body: list = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Return(Node):
    value: Node = None


@dataclass(slots=True, frozen=True)
class Lit:
    value: object


@dataclass(slots=True, frozen=True)
class Ref:
    """Something from a library, by its full name."""

    name: str
    owner: object = field(default=None, compare=False)


@dataclass(slots=True, eq=False)
class Thing:
    """An object that a library call returned."""

    kind: str
    algorithm: str | None = None
    uses: tuple = ()
    data: dict = field(default_factory=dict)


@dataclass(slots=True, frozen=True)
class Many:
    options: tuple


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
class Type:
    """A class written in this file, which also stands for its instances."""

    names: dict = field(default_factory=dict)


def options(value):
    if isinstance(value, Many):
        return value.options
    return () if value is None else (value,)


def merged(*values):
    found = []
    for value in values:
        for option in options(value):
            if option not in found:
                found.append(option)
    if len(found) <= 1:
        return found[0] if found else None
    return Many(tuple(found[:MAX_OPTIONS]))


class Asked:
    """One call or setting, as the rules see it."""

    def __init__(self, flow, node, api, owner, args, named, places):
        self.flow, self.node, self.api, self.owner = flow, node, api, owner
        self.args, self.named, self.places = args, named, places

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

    @staticmethod
    def texts(value):
        """The strings a value can be. Empty if none is known."""
        if isinstance(value, Seq):
            return [text for item in value.values for text in Asked.texts(item)]
        return [
            option.value
            for option in options(value)
            if isinstance(option, Lit) and isinstance(option.value, str)
        ]

    @staticmethod
    def number(value):
        """The smallest whole number a value can be, or None."""
        numbers = [
            option.value
            for option in options(value)
            if isinstance(option, Lit) and type(option.value) is int
        ]
        return min(numbers, default=None)

    def names(self, value):
        """Known names of constants and objects, such as SHA-1 or TLS 1.0."""
        found = []
        values = value.values if isinstance(value, Seq) else [value]
        for option in [o for v in values for o in options(v)]:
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
        return self.flow.report(
            self.api,
            Named(
                algorithm,
                purpose,
                {k: v for k, v in parameters.items() if v is not None},
                note,
            ),
            place or self.node,
        )

    def found(self, named, *, place=None, loose=False):
        """Report what a name from the catalog stands for.

        A loose use is dropped if another call takes the object as its argument,
        such as a hash function chosen for a signature.
        """
        use = self.flow.report(self.api, named, place or self.node)
        use.loose = loose
        return use

    def signed(self, algorithm, purpose, hashed):
        """Report a signature, naming the hash function only if it is weak."""
        weak = next((name for name in hashed if name in WEAK_HASHES), None)
        strong = next(iter(hashed), None)
        return self.report(algorithm, purpose, signature_hash=weak or strong)


class Flow:
    """Go through one file twice: once to learn its names, once to report."""

    def __init__(self, rules):
        self.rules = rules
        self.steps = 0
        self.uses = {}
        self.module = {}
        self.imported = {}
        self.reached = set()
        self.taken = {}
        self.types = {}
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
            Function: self._function,
            Class: self._class,
            Assign: self._assign,
            Import: self._import,
            Block: self._block,
            Return: self._return,
        }

    def run(self, body):
        for _ in range(2):
            self.earlier, self.uses, self.later = self.uses, {}, []
            self.scopes, self.type = [self.module], None
            self.branch, self.returns = 0, []
            self.statements(body)
            while self.later:
                self._body(*self.later.pop(0))
        return [use for use in self.uses.values() if not use.absorbed]

    def hints(self):
        """Imports of known cryptography libraries that no reported use came from."""
        found = {}
        for node in self.imported.values():
            name = self.rules.library(node.full or node.target)
            if name and not any(
                api == name or api.startswith((name + ".", name + "/"))
                for api in self.reached
            ):
                found.setdefault(name, Hint(name, "import", node.line))
        return list(found.values())

    def report(self, api, named, place):
        key = api, named.algorithm, place.line, place.column
        use = self.uses.get(key) or self.earlier.get(key)
        if use is None:
            use = Use(api, named.algorithm, None, {}, None, place.line, place.column)
        if key not in self.uses:
            use.purpose, use.parameters = named.purpose, dict(named.parameters)
            use.note = named.note or note(named.algorithm)
        self.uses[key] = use
        self.reached.add(api)
        return use

    # Statements

    def statements(self, body):
        for node in body:
            self.value(node)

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
                    self.scopes[-1][name] = Ref(full)
            return
        self.scopes[-1][node.name] = Ref(self.rules.proper(node.target))

    def _block(self, node):
        self.branch += 1
        if node.scoped:
            self.scopes.append({})
        self.statements(node.body)
        if node.scoped:
            self.scopes.pop()
        self.branch -= 1

    def _function(self, node):
        local = self.locals.get(id(node))
        if local is None:
            local = self.locals[id(node)] = Local(node, None)
        local.scope = [*self.scopes], self.type
        defaults = {name: self.value(value) for name, value in node.parameters}
        self.later.append((local, defaults))
        if node.name is not None:
            if self.type is not None and self.scopes[-1] is self.type.names:
                self.type.names[node.name] = local
                local.bound = node.method
            else:
                self.scopes[-1][node.name] = local
        return local

    def _body(self, local, defaults):
        scopes, self.type = local.scope
        names = {
            name: merged(value, local.given.get(name))
            for name, value in defaults.items()
        }
        self.scopes = [*scopes, names]
        self.branch, self.returns = 0, []
        self.statements(local.node.body)
        local.result = merged(*self.returns)

    def _return(self, node):
        value = self.value(node.value)
        self._loose_reference(value, node.value)
        self.returns.append(value)

    def _class(self, node):
        found = self.types.get(id(node))
        if found is None:
            found = self.types[id(node)] = Type()
        if node.name is not None:
            self.scopes[-1][node.name] = found
        outer, self.type = self.type, found
        branch, self.branch = self.branch, 0
        self.scopes.append(found.names)
        self.statements(node.body)
        self.scopes.pop()
        self.type, self.branch = outer, branch
        return found

    def _assign(self, node):
        value = self.value(node.value)
        self._store(node.target, value, node)
        return value

    def _store(self, target, value, node):
        if isinstance(target, Name):
            scope = self.scopes[-1]
            if self.rules.assigns_outward and not node.declares:
                scope = next(
                    (s for s in reversed(self.scopes) if target.name in s), scope
                )
            old = scope.get(target.name) if self._may_keep(scope) else None
            scope[target.name] = merged(old, value) if old is not None else value
        elif isinstance(target, Attr):
            if self._own(target.base):
                names = self.type.names
                names[target.name] = merged(names.get(target.name), value)
                return
            base = self.value(target.base)
            for option in options(base):
                if isinstance(option, Rows):
                    option.values[target.name] = value, target
                elif isinstance(option, (Thing, Ref)):
                    self._setting(option, target, value)
        elif isinstance(target, Group):
            values = value.values if isinstance(value, Seq) else []
            for index, item in enumerate(target.items):
                self._store(item, values[index] if index < len(values) else None, node)
        elif isinstance(target, Table):
            for name, item in target.pairs:
                known = self._field(value, name.value, name) if value else None
                self._store(item, known, node)
        elif target is not None:
            self.value(target)

    def _may_keep(self, scope):
        """In a branch the earlier value can still be there afterwards."""
        return self.branch > 0 or scope is not self.scopes[-1]

    def _own(self, node):
        return (
            self.type is not None
            and isinstance(node, Name)
            and node.name in self.rules.own
        )

    def _setting(self, owner, target, value):
        kind = owner.kind if isinstance(owner, Thing) else owner.name
        api = f"{kind}.{target.name}"
        handler = self.rules.calls.get(api)
        if handler:
            handler(Asked(self, target, api, owner, [value], {}, {}))
        elif isinstance(owner, Thing):
            owner.data[target.name] = value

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
        return merged(*(self._field(b, node.name, node) for b in options(base)))

    def _field(self, base, name, node):
        if isinstance(base, Ref):
            return Ref(self.rules.proper(f"{base.name}.{name}"), base.owner)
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
        return merged(*found)

    def _group(self, node):
        values = []
        for item in node.items:
            values.append(self.value(item))
            self._loose_reference(values[-1], item)
        return Seq(values)

    def _table(self, node):
        rows = {}
        for key, item in node.pairs:
            name, value = self.value(key), self.value(item)
            self._loose_reference(value, item)
            if isinstance(name, Lit) and isinstance(name.value, (str, int)):
                rows[name.value] = value, key
        return Rows(rows)

    def _either(self, node):
        return merged(*[self.value(item) for item in node.items])

    def _join(self, node):
        values = [self.value(item) for item in node.items]
        if any(isinstance(o, Thing) for v in values for o in options(v)):
            return self.combined(Seq(values)) if node.operator == "+" else None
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

    def combined(self, value):
        """Secrets that are put together. ML-KEM makes the classical ones a hybrid."""
        parts = value.values if isinstance(value, Seq) else [value]
        secrets = [
            option
            for part in parts
            for option in options(part)
            if isinstance(option, Thing) and option.kind == "secret"
        ]
        if not secrets:
            return None
        uses = tuple(dict.fromkeys(use for secret in secrets for use in secret.uses))
        classes = [ALGORITHMS[use.algorithm][0] for use in uses]
        if (POST_QUANTUM,) in classes:
            for use in uses:
                use.hybrid = ALGORITHMS[use.algorithm][0] == (VULNERABLE,)
        return Thing("secret", secrets[0].algorithm, uses)

    def _other(self, node):
        for item in node.items:
            self._loose_reference(self.value(item), item)

    def _loose_reference(self, value, node):
        """A function handed over by name is used as well, if nothing took it."""
        for option in options(value):
            if isinstance(option, Ref) and option.name in self.rules.bare:
                if id(option) not in self.taken:
                    self.report(option.name, self.rules.bare[option.name], node)

    def _call(self, node):
        func = self.value(node.func)
        args = [self.value(arg) for arg in node.args]
        named, places = {}, {}
        for name, item in node.named.items():
            places[name] = item
            named[name] = self.value(item)
        results = []
        if func is None and isinstance(node.func, Attr):
            # The object is unknown, but its arguments may show what it is.
            handler = self.rules.methods.get(node.func.name)
            if handler:
                asked = Asked(self, node, node.func.name, None, args, named, places)
                results.append(handler(asked))
        for option in options(func):
            if isinstance(option, Ref):
                results.append(self._library(option, node, args, named, places))
            elif isinstance(option, Local):
                self._given(option, args, named)
                results.append(option.result)
            elif isinstance(option, Type):
                start = next(
                    (option.names.get(name) for name in self.rules.constructors), None
                )
                if isinstance(start, Local):
                    self._given(start, args, named)
                results.append(option)
        for value, item in [
            *zip(args, node.args, strict=True),
            *((named[name], places[name]) for name in named),
        ]:
            self._loose_reference(value, item)
        return merged(*results)

    def _library(self, function, node, args, named, places):
        handler = self.rules.calls.get(function.name)
        if handler is None:
            # Builders return themselves. Other results are not followed.
            owner = function.owner
            fluent = isinstance(owner, Thing) and owner.kind in self.rules.fluent
            return owner if fluent else None
        asked = Asked(self, node, function.name, function.owner, args, named, places)
        return handler(asked)

    def _given(self, local, args, named):
        """Remember constants passed to a function of this file."""
        names = [name for name, _ in local.node.parameters]
        if local.bound and self.rules.explicit_self:
            names = names[1:]
        for name, value in [*zip(names, args, strict=False), *named.items()]:
            if name in names and value is not None:
                local.given[name] = merged(local.given.get(name), value)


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


def result(thing, algorithm=None):
    """A function whose result matters, but not the call itself."""
    return lambda asked: Thing(thing, algorithm)
