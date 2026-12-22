"""Know the cryptography libraries of Go. crypto_go_reader reads the language."""

import re
from dataclasses import replace

from . import crypto_catalog as catalog
from .crypto_analysis import (
    BROKEN,
    DEFAULT,
    LOADED_KEY,
    NESTED,
    PROGRAM,
    Analysis,
    Use,
)
from .crypto_catalog import CERTIFICATE, EXCHANGE, SIGNATURE, UNKNOWN, Named
from .crypto_flow import (
    DOES,
    MAX_GIVEN,
    Asked,
    Assign,
    Either,
    Flow,
    Group,
    Lit,
    Local,
    Many,
    Name,
    Object,
    Ref,
    Rows,
    Rules,
    Seq,
    Thing,
    Type,
    certain,
    fixed,
    joined,
    leaves,
    merged,
    options,
)
from .crypto_go_reader import (
    ASSERTED,
    BYTES,
    COMPARED,
    EACH,
    TYPED,
    ZERO,
    Address,
    Followed,
    Method,
    Reader,
)
from .crypto_outline import outline

LANGUAGE = "go"
SUFFIXES = (".go",)
MAX_ITEMS = 500
MAX_PLACES = 10
MAX_INSIDE = 3
KEY = "go.key"
CURVE = "go.curve"
DEFAULT_GROUPS = (
    "The code names no key exchange groups, so the installed Go version chooses. "
    "Go 1.24 and later offer X25519MLKEM768 by default, and Go 1.26 and later also "
    "SecP256r1MLKEM768 and SecP384r1MLKEM1024. Go 1.23 and earlier offer no ML-KEM."
)
OLD_ONLY = (
    "The highest version the code allows is below TLS 1.3. ML-KEM groups need TLS 1.3."
)
DEFAULT_SSH = (
    "The code names no SSH key exchange, so the golang.org/x/crypto version chooses. "
    "Version 0.38.0 and later offer mlkem768x25519-sha256 when built with Go 1.24 or "
    "later."
)
DEFAULT_ACME = (
    "The library chooses the key. Version 0.62.0 of golang.org/x/crypto makes ECDSA "
    "keys on P-256, and RSA keys with 2048 bits for clients without ECDSA."
)
DEFAULT_OPENPGP = (
    "The code does not name the kind of key, so the installed library chooses. "
    "Version 1.5.2 of ProtonMail/go-crypto makes RSA keys with 2048 bits."
)
NAMED_BY_DATA = (
    "The token itself names the algorithm. List the accepted ones, for example with "
    "WithValidMethods."
)
LOADED = "The kind of key comes from the data, not from the code."
NO_HYBRID = (
    "This setting turns off the default ML-KEM groups, so only classical ones remain."
)
REMOVED = "Go {} removed this setting, so it only matters for older versions."
OLD_SUITES = "Go uses this list for TLS 1.2 and older only."


# Whether an object is a struct at its own place, or known through pointers.
VALUE, POINTER, OPEN = "value", "pointer", "open"
STRUCT = "struct"  # see crypto_go_reader.Method


class Following(Flow):
    """groups remembers the settings objects that get their groups later on.

    checking holds the functions that look at the algorithm of a token themselves.

    A struct is copied where a pointer is not. pointers has the objects that are only
    known through pointers, and addressed those that have a pointer as well. Nobody
    knows whether b := a copies one of these, so then it is in shared, and its fields
    keep all values. escaping has the pointer parameters that a function gives on.
    """

    def __init__(self, linker=None):
        super().__init__(RULES, linker)
        self.handlers |= {
            Address: self._address,
            Followed: self._followed,
            Method: self._function,
        }
        self.groups = set()
        self.checking, self.inside = set(), None
        self.made_at, self.originals, self.escaping = {}, {}, set()
        self.pointers, self.addressed, self.shared = set(), set(), set()

    def _body(self, local, defaults):
        self.inside = id(local.node)
        super()._body(local, defaults)
        self.inside = None

    def _name(self, node):
        return visible(super()._name(node))

    def _attribute(self, node):
        value = visible(super()._attribute(node))
        if node.name not in self.blind:
            # A call, or something like once.Do(p.setup), which can call it at any time.
            if any(called(o) for o in functions(value)):
                self.blind.add(node.name)
                self.again = True
        return value

    def _address(self, node):
        value = self.value(node.value)
        for option in options(value):
            if isinstance(option, Object):
                places = node.value.items if isinstance(node.value, Either) else ()
                if self.made_at.get(option, self) in (node.value, *places):
                    self.pointers.add(option)
                else:
                    self.has_pointer(option)
        return value

    def _followed(self, node):
        return self.copied(self.value(node.value), node, always=True)

    def _store(self, target, value, node):
        if isinstance(target, Followed):
            known = self.value(target.value)
            objects = [o for o in options(known) if isinstance(o, Object)]
            sources = [o for o in options(value) if isinstance(o, Object)]
            if objects and sources:
                for name, found in self.contents(sources, node, 1).items():
                    for item in objects:
                        self._member(item, name, found, item is known)
                return
            super()._store(target.value, value, node)
            return
        if isinstance(node, Assign) and target is node.target:
            value = self.copied(value, node.value)
        if self.addressed and not isinstance(target, Group):
            value = self.replaced(target, value, node)
        super()._store(target, value, node)

    def replaced(self, target, value, node):
        """a = b with structs changes what the pointers to a see."""
        sources = [o for o in options(value) if isinstance(o, Object)]
        states = {self.state(o) for o in sources}
        if not states or states == {POINTER}:
            return value
        if isinstance(target, Name) and node.declares:
            known = self.scopes[-1].get(target.name)
        else:
            known = self.value(target)
        objects = [o for o in options(known) if o in self.addressed]
        if not objects or known is value:
            return value
        sure = states == {VALUE} and len(objects) == len(options(known))
        for name, found in self.contents(sources, node, 1).items():
            for item in objects:
                self._member(item, name, found, sure and item is known)
        return known if sure else merged(value, *objects)

    def _group(self, node):
        found = super()._group(node)
        pairs = zip(found.values, node.items, strict=True)
        found.values = [self.copied(value, item) for value, item in pairs]
        return found

    def _table(self, node):
        found = super()._table(node)
        items = {id(key): item for key, item in node.pairs}
        for name, (value, key) in found.values.items():
            found.values[name] = self.copied(value, items[id(key)]), key
        return found

    def _new(self, kind, node, args, named):
        named = {
            name: self.copied(value, node.named.get(name, node))
            for name, value in named.items()
        }
        return super()._new(kind, node, args, named)

    def _object(self, node, kind, root):
        found = super()._object(node, kind, root)
        self.made_at[found] = node
        self.shared.discard(found)
        for known in (self.pointers, self.addressed):
            known.discard(found)
            if root in known:
                known.add(found)
        return found

    def _return(self, node):
        super()._return(node)
        for option in options(self.returns[-1]):
            if isinstance(option, Object) and self.state(option) == POINTER:
                self.escape(option)

    def _affect(self, local, node, passed):
        """What a function does to a copy is not seen outside, unless it returns it."""
        forms = getattr(local.node, "forms", {})
        effects = self.known.get((DOES, local), ()), self.facts.get((DOES, local), ())
        changed = {name for known in effects for name, _ in known}
        for name, value in list(passed.items()):
            if forms.get(name) == STRUCT:
                if name in changed:
                    passed[name] = self.copied(value, node, always=True, name=name)
            elif (id(local.node), name) in self.escaping:
                for option in options(value):
                    if isinstance(option, Object):
                        self.has_pointer(option)
        super()._affect(local, node, passed)

    def _member(self, item, name, value, alone=True, own=True):
        alone = alone and self.shared.isdisjoint(leaves(item))
        if isinstance(item, Object) and item.of and item not in self.addressed:
            own = own and self.form(item) != STRUCT
            if item.name == item.maker.node.receiver:
                own = own and self.is_called(item.maker)
        super()._member(item, name, value, alone, own)

    def _outside(self):
        return self.is_called(self.current) or super()._outside()

    def is_called(self, local):
        """Whether something in the file can call this method."""
        return local.outside or called(local) in self.blind

    def _publish(self, value, depth=0):
        self.steps += len(options(value)) // 8
        super()._publish(value, depth)

    def form(self, item):
        """How the function got this parameter."""
        return getattr(item.maker.node, "forms", {}).get(item.name, "")

    def state(self, item):
        if item in self.addressed:
            return OPEN
        if item in self.pointers:
            return POINTER
        if not item.of:
            return VALUE
        form = self.form(item)
        if form == "*":
            return POINTER
        if form == STRUCT:
            return VALUE
        self.steps += len(item.of)
        return POINTER if self.pointers.issuperset(item.of) else OPEN

    def has_pointer(self, item):
        """Something else can have a pointer to this object from now on."""
        state = self.state(item)
        if state == VALUE:
            self.addressed.add(item)
            if item.root is not None and item.root is not item.kind:
                self.addressed.add(item.root)
        elif state == POINTER:
            self.escape(item)

    def escape(self, item):
        if item.of:
            key = id(item.maker.node), item.name
            self.again |= key not in self.escaping
            self.escaping.add(key)

    def copied(self, value, node, *, always=False, name=None, depth=0):
        """The value as another place gets it: a struct as a new object."""
        places = node.items if isinstance(node, Either) else [node]
        if not depth and all(isinstance(place, Address) for place in places):
            return value
        found = []
        for option in options(value):
            if not isinstance(option, Object):
                continue
            if not depth and any(self.made_at.get(option) is p for p in places):
                continue
            state = VALUE if always else self.state(option)
            if state == VALUE:
                found.append(option)
            elif state == OPEN:
                self.share(option)
            else:
                self.escape(option)
        if not found:
            return value
        kinds = {o if isinstance(o, Type) else o.kind for f in found for o in leaves(f)}
        if len(kinds) > 1 or depth > MAX_INSIDE:
            for option in found:
                self.share(option)
            return value
        fields = self.contents(found, node, depth + 1)
        if isinstance(value, Many) and (value.picked or value.cut):
            for field, known in fields.items():
                if isinstance(known, Many):
                    fields[field] = replace(known, picked=value.picked, cut=value.cut)
        # A copy of a copy counts as one of the first object, so there is an end to them.
        first = frozenset().union(*(self.originals.get(o, (o,)) for o in found))
        new = self._object(node, *kinds, (first, id(node), name, depth))
        self.originals[new] = first
        self._begin(new, fields)
        rest = [o for o in options(value) if o not in found]
        return merged(new, *rest, limit=MAX_GIVEN)

    def contents(self, items, node, depth):
        """The fields of objects, as a copy of one of them gets them."""
        names = {}
        for item in items:
            names |= item.names
            for leaf in leaves(item):
                kind = leaf if isinstance(leaf, Type) else leaf.kind
                names |= leaf.names if leaf is not kind else {}
                names |= {
                    n: 0 for n, v in kind.names.items() if not isinstance(v, Local)
                }
                for facts in (self.known, self.facts):
                    names |= dict.fromkeys(facts.get(kind, ()))
        self.steps += len(names) * len(items)
        return {
            name: self.copied(
                joined([self._field(item, name, node) for item in items]),
                node,
                name=name,
                depth=depth,
            )
            for name in names
        }

    def share(self, item):
        """There can be a copy of this object, and of those inside it."""
        waiting = leaves(item)
        while waiting:
            item, _ = waiting.popitem()
            if item in self.shared or not isinstance(item, Object):
                continue
            self.shared.add(item)
            self.steps += len(item.names)
            for name in item.names:
                waiting |= leaves(self._read(item, name))

    def _call(self, node):
        return visible(super()._call(node))

    def _field(self, base, name, node):
        """crypto.MD5.New() uses the constant, so it is not an unused name.

        A field keeps its written type when its value is not known.
        """
        self.mentioned.pop(id(base), None)
        found = super()._field(base, name, node)
        if found is not None or not isinstance(base, (Object, Type)):
            return found
        kinds = [o if isinstance(o, Type) else o.kind for o in leaves(base)]
        return next((k.names[name] for k in kinds if name in k.names), None)

    def _store_name(self, name, value, declares):
        """A variable keeps its written type as well, also in a, err := load()."""
        if value is None and (not declares or name in self.scopes[-1]):
            old = next((s[name] for s in reversed(self.scopes) if name in s), None)
            value = merged(*(o for o in options(old) if written(o)))
        super()._store_name(name, value, declares)

    def _library(self, function, node, args, named, places):
        """web.Options{MinVersion: tls.VersionTLS10}. The name of the field is clear."""
        if function.name not in self.rules.calls:
            for name in named.keys() & SETTINGS.keys():
                asked = Asked(self, places[name], "", None, [named[name]], {}, {})
                SETTINGS[name](asked)
        found = super()._library(function, node, args, named, places)
        if function.name in TYPES and function.name not in self.rules.calls:
            return made_by_hand(function.name, args, named)
        return found


def _nodes(content, names=None, *more):
    """The statements of a file, its Reader, and why part of it was left out."""
    reader = Reader(content, {**(names or {}), **PACKAGES}, RULES.library, *more)
    nodes = reader.file()
    return nodes, reader, NESTED if reader.nested else BROKEN if reader.broken else None


def read(path, content, start=0, outside=None, names=None):
    """Return the statements of a file, and why part of it was left out, or None.

    outside: what the other files of its package say. names: of packages, by their path.
    """
    nodes, _, problem = _nodes(content, names, outside, start)
    return nodes, problem


def follow(linker):
    """A Flow through several files, see crypto_project."""
    return Following(linker)


def analyze(path, content):
    nodes, reader, problem = _nodes(content)
    flow = Following()
    uses = flow.run(nodes) + directives(reader)
    # The files of a package see each other. A test can have a package of its own.
    found = outline(nodes, f"{path.rpartition('/')[0]} {reader.package}")
    for index in reader.missing:
        found.parts[index].names = ()
    found.given = reader.given
    problem = problem or flow.problem
    more = found, tuple(flow.wanting), flow.carried()
    return Analysis(LANGUAGE, uses, flow.hints(), problem, *more)


def wants(path, head):
    return path.lower().endswith(SUFFIXES)


# What a value stands for


FAMILIES = {"EC": "ECDSA", "X25519": "ECDH"}


def called(local):
    """The name of a method, or None."""
    return getattr(local.node, "called", None)


def functions(value):
    return [option for option in options(value) if isinstance(option, Local)]


def visible(value):
    """A visible object counts more than one of which only the type is written.

    A type with another algorithm is another possibility and stays.
    """
    value = certain(value)
    if not isinstance(value, Many):
        return value
    things = [o for o in value.options if isinstance(o, Thing)]
    known = set()
    for item in things:
        if not written(item):
            family = FAMILIES.get(item.algorithm, item.algorithm)
            known |= {(item.kind, None), (item.kind, family)}
    double = [o for o in things if written(o) and (o.kind, o.algorithm) in known]
    if not double:
        return value
    kept = tuple(o for o in value.options if o not in double)
    if len(kept) == 1 and not value.picked and not value.cut:
        return kept[0]
    return replace(value, options=kept)


def written(value):
    """Whether only the type of an object is written in the code."""
    return isinstance(value, Thing) and TYPED in value.data


def thing(value):
    """The object itself, or the one whose field or method this is."""
    while isinstance(value, Ref):
        value = value.owner
    return value if isinstance(value, Thing) else None


def things(value, kind=KEY):
    found = [thing(option) for option in options(value)]
    return [item for item in found if item is not None and item.kind == kind]


def spelled(asked, value):
    """Texts and named constants, both as texts that the catalog can read."""
    return [*asked.texts(value), *asked.names(value)]


def by_call(asked, value):
    """The options of a value, together with those of the same call.

    A constant that a function of this file got is reported where it was passed.
    """
    asked.read(value)
    found = {}
    for option in options(value):
        place = option.place if isinstance(option, Ref) else None
        found.setdefault(place, []).append(option)
    return [(place, merged(*group)) for place, group in found.items()] or [(None, None)]


def hashes(asked, value):
    """The hash functions a value stands for, also as a function that returns one."""
    found = [o.result if isinstance(o, Local) else o for o in options(value)]
    asked.flow.reach(*(o.name for o in found if isinstance(o, Ref)))
    value = merged(*found)
    return asked.hashes(value=value) if value is not None else []


def numbers(value):
    parts = value.values if isinstance(value, Seq) else [value]
    return [
        option.value
        for part in parts
        for option in options(part)
        if isinstance(option, Lit) and type(option.value) is int
    ]


def empty(value):
    """nil, 0 and an empty list leave a setting to the library."""
    if isinstance(value, Seq):
        return not value.values
    return isinstance(value, Lit) and not value.value


def curve_of(asked, value):
    """The name of a curve, and the uses that named it."""
    curves = things(value, CURVE)
    for item in curves:
        for use in item.uses:
            asked.absorb(use)
    names = {item.data.get("curve") for item in curves}
    return names.pop() if len(names) == 1 else None


# Keys


def pair(value):
    """A result followed by an error."""
    return Seq([value, None])


def made(algorithm, *, bits=None, curve=None, several=1, parameters=None):
    """A function that makes or reads a key of one kind."""

    def rule(asked):
        known = dict(parameters or {})
        if bits is not None:
            known["key_bits"] = asked.number(asked.value(bits))
        if curve is not None:
            known["curve"] = curve_of(asked, asked.value(curve))
        use = asked.report(algorithm, **known)
        key = Thing(KEY, algorithm, (use,), known)
        return Seq([key] * several + [None])

    return rule


def single(rule):
    """The same for a function without an error result."""
    return lambda asked: rule(asked).values[0]


def loaded(purpose=None):
    def rule(asked):
        asked.hint(asked.api.rpartition(".")[0], LOADED_KEY, LOADED)
        return pair(Thing(KEY, None, data={"loaded": True}))

    return rule


def operate(asked, keys, algorithm, purpose, hashed=()):
    """A key signs, encrypts or agrees on a secret.

    If this file shows where the key was made, that place learns the purpose.
    Otherwise the operation itself is the first place that names the algorithm.
    """
    here = asked.node.line, asked.node.column
    # An RSA key can do both. What it does is known after all calls.
    open_purpose = None if algorithm in ("RSA", UNKNOWN) else purpose
    known = [
        use
        for key in keys
        for use in key.uses
        if use.purpose in (None, purpose, CERTIFICATE)
        and (use.api, use.line, use.column) != (asked.api, *here)
    ]
    for use in known:
        use.purposes.add(purpose)
    if asked.near(*keys) and known:
        weak = next((name for name in hashed if name in catalog.WEAK_HASHES), None)
        if weak:
            asked.report(weak, purpose)
        return known
    curve = next((key.data["curve"] for key in keys if key.data.get("curve")), None)
    if purpose == EXCHANGE:
        use = asked.report(algorithm, open_purpose, curve=curve)
    else:
        use = asked.signed(algorithm, open_purpose, hashed)
        if curve:
            use.parameters["curve"] = curve
    use.purposes.add(purpose)
    for key in keys:
        key.uses = (*key.uses, use) if known else (use,)
    return [use]


def with_key(algorithm, purpose, key, *hashed, result=None):
    """A library function that takes the key as one of its arguments."""

    def rule(asked):
        chosen = [
            name for place in hashed for name in hashes(asked, asked.value(place))
        ]
        operate(asked, things(asked.value(key)), algorithm, purpose, chosen)
        return result

    return rule


def sealed(key):
    """RSA-OAEP. The hash function inside is not used as a signature hash."""

    def rule(asked):
        hashes(asked, asked.value(0))
        operate(asked, things(asked.value(key)), "RSA", EXCHANGE)

    return rule


OWN_TYPE = {
    "RSA": "crypto/rsa.PrivateKey",
    "DSA": "crypto/dsa.PrivateKey",
    "EC": "crypto/ecdsa.PrivateKey",
    "ECDSA": "crypto/ecdsa.PrivateKey",
    "Ed25519": "crypto/ed25519.PrivateKey",
    "ECDH": "crypto/ecdh.PrivateKey",
    "X25519": "crypto/ecdh.PrivateKey",
    "ML-DSA": "crypto/mldsa.PrivateKey",
    "ML-KEM": "crypto/mlkem.DecapsulationKey",
}


def by_method(purpose, verb, *hashed):
    """key.Sign, key.Decrypt and key.ECDH."""

    def rule(asked):
        key = thing(asked.owner)
        algorithm = key.algorithm
        if purpose == EXCHANGE and algorithm in ("EC", "ECDSA") and not asked.args:
            # crypto/ecdsa makes the key, but the code turns it into one for ECDH.
            for use in key.uses:
                use.algorithm, use.purpose = "EC", None
                use.purposes.add(EXCHANGE)
            return pair(Thing(KEY, "ECDH", key.uses, key.data))
        chosen = [
            name for place in hashed for name in hashes(asked, asked.value(place))
        ]
        for scheme in things(asked.value(2), "go.scheme"):
            algorithm = algorithm or scheme.algorithm
            chosen += scheme.data["hashes"]
        asked.api = f"{OWN_TYPE.get(algorithm, 'crypto.Signer')}.{verb}"
        operate(asked, [key], algorithm or UNKNOWN, purpose, chosen)
        return None

    return rule


def same(asked):
    return thing(asked.owner)


def scheme(field):
    """rsa.PSSOptions and rsa.OAEPOptions say what a crypto.Signer does."""

    def rule(asked):
        chosen = hashes(asked, asked.value(name=field))
        return Thing("go.scheme", "RSA", data={"hashes": chosen})

    return rule


def typed(asked):
    """A variable, field or parameter about which only the type is known."""
    found = []
    for option in options(asked.value(0)):
        if isinstance(option, Type):
            found.append(option)
        elif isinstance(option, Ref) and option.name in TYPES:
            kind, algorithm, data = TYPES[option.name]
            found.append(Thing(kind, algorithm, data={**data, TYPED: True}))
    return merged(*found)


def made_by_hand(name, args, named):
    """ecdsa.PublicKey{Curve: elliptic.P256()} or ed25519.PrivateKey(data)"""
    if args and things(args[0]):
        return args[0]
    kind, algorithm, data = TYPES[name]
    uses = [use for item in things(named.get("Curve"), CURVE) for use in item.uses]
    return Thing(kind, algorithm, tuple(uses), dict(data))


def asserted(asked):
    """key.(*rsa.PrivateKey) shows the kind of a key that was loaded."""
    found = []
    for option in options(asked.value(1)):
        if not isinstance(option, Ref):
            continue
        if named := METHOD_TYPES.get(option.name):
            asked.api = option.name
            asked.found(named)
            asked.flow.checking.add(asked.flow.inside)
        elif option.name in TYPES:
            kind, algorithm, data = TYPES[option.name]
            item = Thing(kind, algorithm, data=dict(data))
            origin = things(asked.value(0))
            if kind == KEY and algorithm and any(o.data.get("loaded") for o in origin):
                asked.api = option.name
                item.uses = (asked.report(algorithm),)
            found.append(item)
    return merged(*found) or asked.value(0)


def compared(asked):
    """A comparison inspects something. Only a token's algorithm is a rule by it."""
    by_name = False
    asked.args = [
        part
        for value in asked.args
        for part in (value.values if isinstance(value, Seq) else [value])
    ]
    for value in asked.args:
        by_name = by_name or bool(things(value, "go.token-algorithm"))
    for value in asked.args:
        refs = [
            o.name for o in options(value) if isinstance(o, Ref) and o.name in TOKENS
        ]
        curve_of(asked, value)
        names = asked.names(merged(*[o for o in options(value) if isinstance(o, Ref)]))
        texts = asked.texts(value) if by_name else []
        if refs:
            asked.api = refs[0]
        elif by_name:
            asked.api = f"{JWT[0]}.SigningMethod.Alg"
        for text in [*(names if refs else ()), *texts]:
            if named := catalog.jose(text):
                asked.found(named)
                asked.flow.checking.add(asked.flow.inside)


# TLS


VERSION_NUMBERS = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}
GROUP_NUMBERS = {
    23: "P-256",
    24: "P-384",
    25: "P-521",
    29: "X25519",
    30: "X448",
    514: "ML-KEM-1024",
    4587: "SecP256r1MLKEM768",
    4588: "X25519MLKEM768",
    4589: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
}
SUITE_NUMBERS = {
    0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
}
TLS = "crypto/tls.Config"


def tls_names(asked, value, known):
    return spelled(asked, value) + [known[n] for n in numbers(value) if n in known]


def tls_version(asked, value, place=None):
    highest = asked.api.endswith("MaxVersion")
    names = []
    for passed, part in by_call(asked, value):
        for name in dict.fromkeys(tls_names(asked, part, VERSION_NUMBERS)):
            if name in catalog.ORDER:
                more = None
                if highest and name != "TLS 1.3":
                    more = OLD_ONLY
                elif not highest and name in ("SSL 3.0", "TLS 1.0"):
                    more = catalog.NEWER_TOO
                asked.report(name, EXCHANGE, note=more, place=passed or place)
                names.append(name)
    if not names and not empty(value):
        asked.report(UNKNOWN, EXCHANGE, place=place)
    return names


def tls_groups(asked, value, place=None):
    texts = tls_names(asked, value, GROUP_NUMBERS)
    found = catalog.offered([g for t in texts if (g := catalog.group(t))])
    if open_ended(value, texts):
        found.append(Named(UNKNOWN, EXCHANGE))
    for named in found:
        asked.found(named, place=place)


def tls_suites(asked, value, place=None):
    texts = tls_names(asked, value, SUITE_NUMBERS)
    found = catalog.suites(":".join(texts))
    if open_ended(value, texts):
        found.append(Named(UNKNOWN, EXCHANGE))
    for named in found:
        asked.found(named._replace(note=named.note or OLD_SUITES), place=place)


def open_ended(value, texts):
    """Whether a part of a list is not visible."""
    if empty(value):
        return False
    if isinstance(value, Seq):
        return None in value.values or len(texts) < len(value.values)
    return not texts


TLS_FIELDS = {
    "MinVersion": tls_version,
    "MaxVersion": tls_version,
    "CurvePreferences": tls_groups,
    "CipherSuites": tls_suites,
}


def tls_config(asked):
    named = asked.named
    lowest = highest = []
    for field in ("MinVersion", "MaxVersion", "CurvePreferences", "CipherSuites"):
        if field not in named:
            continue
        if field == "CipherSuites" and lowest == ["TLS 1.3"]:
            # Go ignores the list then.
            asked.names(named[field])
            continue
        asked.api = f"{TLS}.{field}"
        names = TLS_FIELDS[field](asked, named[field], asked.places[field])
        if field == "MinVersion":
            lowest = names
        elif field == "MaxVersion":
            highest = names
    place = asked.node.line, asked.node.column
    chosen = "CurvePreferences" in named and not empty(named["CurvePreferences"])
    if not chosen and place not in asked.flow.groups:
        asked.api = TLS
        old = highest and "TLS 1.3" not in highest
        asked.hint("crypto/tls", DEFAULT, OLD_ONLY if old else DEFAULT_GROUPS)
    return Thing(TLS, data={":place": place})


def tls_setting(field):
    def rule(asked):
        value = asked.value(0)
        owner = asked.owner
        if field == "CurvePreferences" and owner and not empty(value):
            asked.flow.groups.add(owner.data.get(":place"))
        TLS_FIELDS[field](asked, value)

    return rule


def by_field(field, library):
    """A setting on an object that is out of sight, such as server.TLS.MinVersion."""

    def rule(asked):
        value = asked.value(0)
        parts = value.values if isinstance(value, Seq) else [value]
        refs = [o for part in parts for o in options(part) if isinstance(o, Ref)]
        if any(ref.name.startswith(library.rpartition(".")[0] + ".") for ref in refs):
            asked.api = f"{library}.{field}"
            (TLS_FIELDS if library == TLS else SSH_FIELDS)[field](asked, value)

    return rule


def tls_default(index):
    """A call that takes a *tls.Config. Without one, everything is left to Go."""

    def rule(asked):
        if index is None or not asked.given(index) or empty(asked.value(index)):
            asked.hint(asked.api.rpartition(".")[0], DEFAULT, DEFAULT_GROUPS)

    return rule


def served(asked):
    """server.ListenAndServeTLS in a file without any settings for TLS."""
    if not any(api.startswith(TLS) for api in asked.flow.reach()):
        asked.hint("crypto/tls", DEFAULT, DEFAULT_GROUPS)


# Certificates


def certificate_template(asked):
    data = dict(asked.named)
    signature = asked.value(name="SignatureAlgorithm")
    asked.api += ".SignatureAlgorithm"
    data[":schemes"] = signature_schemes(
        asked, signature, asked.places.get("SignatureAlgorithm")
    )
    return Thing("go.template", data=data)


def signature_schemes(asked, value, place=None):
    found = []
    for text in spelled(asked, value) if value is not None else ():
        if named := catalog.signature(text):
            named = named._replace(purpose=CERTIFICATE)
            found.append((named, asked.found(named, place=place, loose=True)))
    return found


def template_scheme(asked):
    asked.owner.data[":schemes"] = signature_schemes(asked, asked.value(0))


def is_true(value):
    return isinstance(value, Lit) and value.value is True


def long_lived(template):
    usage = template.data.get("ExtKeyUsage")
    signing = isinstance(usage, Seq) and any(
        isinstance(o, Ref) and o.name.endswith("ExtKeyUsageCodeSigning")
        for part in usage.values
        for o in options(part)
    )
    return is_true(template.data.get("IsCA")) or signing or None


def issued(template, key):
    """x509.CreateCertificate and similar. The template or the key names the algorithm."""

    def rule(asked):
        templates = things(asked.value(template), "go.template")
        keys = things(asked.value(key))
        for item in keys:
            for use in item.uses:
                use.purposes.add(CERTIFICATE)
        lasting = next(filter(None, map(long_lived, templates)), None)
        schemes = [s for t in templates for s in t.data.get(":schemes", ())]
        for named, use in schemes:
            asked.absorb(use, True)
            asked.report(
                named.algorithm,
                CERTIFICATE,
                long_lived=lasting,
                **named.parameters,
            )
        if schemes:
            return
        curves = {}
        for item in keys:
            algorithm = "ECDSA" if item.algorithm == "EC" else item.algorithm
            curves.setdefault(algorithm or UNKNOWN, set()).add(item.data.get("curve"))
        for algorithm, names in (curves or {UNKNOWN: {None}}).items():
            name = names.pop() if len(names) == 1 else None
            asked.report(algorithm, CERTIFICATE, curve=name, long_lived=lasting)

    return rule


def pem_cipher(asked):
    for name in asked.names(asked.value(4)):
        asked.report(name)


# Hash functions


def hash_function(algorithm, *, direct=False):
    def rule(asked):
        use = asked.found(Named(algorithm), loose=not direct)
        return Thing("go.digest" if direct else "go.hash", algorithm, (use,))

    return rule


def digest_of(asked):
    """hash.Sum(nil): the value that goes into a signature."""
    return Thing("go.digest", asked.owner.algorithm)


def keyed(algorithm, index):
    """HMAC and key derivation. The hash function inside is a part of them."""

    def rule(asked):
        asked.mac(algorithm, hashes(asked, asked.value(index)))

    return rule


# Curves and key encapsulation


def curve(algorithm, name=None):
    def rule(asked):
        named = Named(algorithm, None, {"curve": name} if name else {})
        data = {"curve": name} if name else {}
        return Thing(CURVE, algorithm, (asked.found(named, loose=True),), data)

    return rule


def curve_key(asked):
    """ecdh.Curve.GenerateKey, NewPrivateKey and NewPublicKey."""
    owner = thing(asked.owner)
    if asked.flow.picking or not owner.uses:
        # The curve is chosen at run time or out of sight, so this call is the place.
        asked.api = f"crypto/ecdh.{asked.api.rpartition('.')[2]}"
        for use in owner.uses:
            asked.absorb(use)
        curve = {k: v for k, v in owner.data.items() if k == "curve"}
        named = Named(owner.algorithm, EXCHANGE, curve)
        return pair(Thing(KEY, owner.algorithm, (asked.found(named),), owner.data))
    for use in owner.uses:
        use.loose = use.absorbed = False
    return pair(Thing(KEY, owner.algorithm, owner.uses, owner.data))


def elliptic_key(asked):
    asked.report("EC", curve=curve_of(asked, asked.value(0)))


def classical_kem(asked):
    """hpke.DHKEM(ecdh.X25519())"""
    curves = things(asked.value(0), CURVE)
    name = curve_of(asked, asked.value(0))
    for algorithm in dict.fromkeys(item.algorithm for item in curves) or ("ECDH",):
        asked.report(algorithm, EXCHANGE, curve=name)


HPKE_NUMBERS = {
    0x0010: "P-256",
    0x0011: "P-384",
    0x0012: "P-521",
    0x0020: "X25519",
    0x0021: "X448",
    0x0041: "ML-KEM-768",
    0x0042: "ML-KEM-1024",
    0x0050: "MLKEM768-P256",
    0x0051: "MLKEM1024-P384",
    0x647A: "MLKEM768-X25519",
}


def numbered_kem(asked):
    value = asked.value(0)
    texts = tls_names(asked, value, HPKE_NUMBERS)
    found = [g for t in texts if (g := catalog.group(t))]
    for named in found or [Named(UNKNOWN, EXCHANGE)]:
        asked.found(named)


def modern(name, *, several=0, result=None):
    """A function that always means one post-quantum algorithm."""
    named = catalog.post_quantum(name)

    def rule(asked):
        use = asked.found(named)
        key = Thing(KEY, named.algorithm, (use,), {"named": named})
        return Seq([key] * several + [None]) if several else key

    return rule


def mldsa_key(asked):
    known = [
        named
        for text in spelled(asked, asked.value(0))
        if (named := catalog.post_quantum(text))
    ]
    use = asked.found(known[0] if len(known) == 1 else Named("ML-DSA", SIGNATURE))
    return pair(Thing(KEY, "ML-DSA", (use,)))


def kem_method(asked):
    """Encapsulate and Decapsulate on a key whose origin is out of sight."""
    key = thing(asked.owner)
    if not key.uses:
        named = key.data.get("named") or Named("ML-KEM", EXCHANGE)
        asked.api = f"{OWN_TYPE['ML-KEM']}.{asked.api.rpartition('.')[2]}"
        key.uses = (asked.found(named),)


def by_text(read, index, purpose, *, result=None):
    """A function that takes the name of the algorithm as text or constant."""

    def rule(asked):
        value = asked.value(index)
        if isinstance(value, Lit) and isinstance(value.value, bool):
            # jwx: WithVerify(false) says that a token is not checked here.
            return None
        methods = things(value, METHOD)
        uses = [use for method in methods for use in method.uses]
        for place, part in by_call(asked, value) if not methods else ():
            texts = spelled(asked, part)
            found = catalog.distinct([k for t in texts if (k := read(t))])
            if not found and not (texts and all(t == "none" for t in texts)):
                found = [Named(UNKNOWN, purpose)]
            if asked.picked:
                found = [k._replace(purpose=k.purpose or purpose) for k in found]
            uses += [asked.found(named, place=place) for named in found]
        return result(tuple(uses)) if result else None

    return rule


# JSON Web Tokens


METHOD = "go.token-method"


def token(uses):
    return Thing("go.token", None, uses)


def token_method(uses):
    return Thing(METHOD, None, uses)


def signed_token(asked):
    for key in things(asked.value(0)):
        for use in key.uses:
            use.purposes.add(SIGNATURE)


def token_field(field, purpose, read=catalog.jose):
    """jose.SigningKey{Algorithm: jose.RS256}"""

    def rule(asked):
        if not asked.given(0, field):
            return
        asked.api += f".{field}"
        for key in things(asked.value(1, "Key")):
            for use in key.uses:
                use.purposes.add(purpose)
        for place, part in by_call(asked, asked.value(0, field)):
            texts = spelled(asked, part)
            found = catalog.distinct([k for t in texts if (k := read(t))])
            for named in found or [Named(UNKNOWN, purpose)]:
                asked.found(named, place=place or asked.places.get(field))

    return rule


PARSER = "go.token-parser"
CHECKED = "go.token-check"


def limited(uses):
    """What WithValidMethods returns."""
    return Thing(CHECKED)


def is_limited(values):
    parts = [
        part
        for value in values
        for part in (value.values if isinstance(value, Seq) else [value])
    ]
    return any(things(part, CHECKED) for part in parts)


def token_parser(asked):
    """jwt.NewParser(jwt.WithValidMethods(...)) or jwt.Parser{ValidMethods: ...}"""
    if asked.given(name="ValidMethods"):
        token_field("ValidMethods", SIGNATURE)(asked)
    known = asked.given(name="ValidMethods") or is_limited(asked.args)
    return Thing(PARSER, data={"limited": known})


def parsed_token(index):
    """jwt.Parse(text, key function). The key shows the algorithm if it is visible."""

    def rule(asked):
        finders = [o for o in options(asked.value(index)) if isinstance(o, Local)]
        parser = thing(asked.owner)
        if parser:
            asked.api = f"{JWT[0]}.Parser.{asked.api.rpartition('.')[2]}"
        limits = (
            parser
            and parser.data["limited"]
            or is_limited(asked.args[index + 1 :])
            or any(id(o.node) in asked.flow.checking for o in finders)
        )
        returned = [
            part
            for option in finders
            for result in options(option.result)
            if isinstance(result, Seq)
            for part in result.values[:1]
        ]
        keys = [key for part in returned for key in things(part) if key.algorithm]
        for key in keys:
            algorithm = "ECDSA" if key.algorithm == "EC" else key.algorithm
            operate(asked, [key], algorithm, SIGNATURE)
        if any(is_bytes(option) for part in returned for option in options(part)):
            # Only HMAC takes plain bytes as its key.
            asked.report("HMAC")
        elif not keys and not limits:
            asked.found(Named(UNKNOWN, SIGNATURE, note=NAMED_BY_DATA))

    return rule


def is_bytes(option):
    text = isinstance(option, Lit) and isinstance(option.value, str)
    return text or isinstance(option, Thing) and option.kind == "go.bytes"


def token_algorithm(asked):
    """token.Method.Alg() is compared with the names that are allowed."""
    return Thing("go.token-algorithm")


def constant(asked):
    """A function that only returns the name of an algorithm."""
    return Ref(asked.api)


def named_method(asked):
    return Ref(asked.api.rpartition(".")[0])


# SSH


SSH = "golang.org/x/crypto/ssh"
SSH_CONFIG = f"{SSH}.Config"


def ssh_exchange(text):
    """A key exchange method by its name in SSH."""
    name = text.removesuffix("@libssh.org").removesuffix("@openssh.com")
    if name == "curve25519-sha256":
        return Named("X25519", EXCHANGE)
    if name.startswith("ecdh-sha2-"):
        known = catalog.curve(name.removeprefix("ecdh-sha2-"))
        return Named("ECDH", EXCHANGE, {"curve": known} if known else {})
    if name.startswith("diffie-hellman-group"):
        size = {"1": 1024, "14": 2048, "15": 3072, "16": 4096, "18": 8192}
        group = re.match("diffie-hellman-group([0-9]+)-", name)
        known = {"key_bits": size[group[1]]} if group and group[1] in size else {}
        return Named("DH", EXCHANGE, known)
    found = catalog.post_quantum(name)
    return found if found and found.purpose == EXCHANGE else None


def ssh_exchanges(asked, value, place=None):
    texts = spelled(asked, value)
    found = catalog.offered([k for t in texts if (k := ssh_exchange(t))])
    if any(t.startswith("diffie-hellman") and t.endswith("-sha1") for t in texts):
        found.append(Named("SHA-1", EXCHANGE))
    ssh_found(asked, value, texts, found, EXCHANGE, place)


def ssh_ciphers(asked, value, place=None):
    texts = spelled(asked, value)
    found = [Named(k, EXCHANGE) for t in texts if (k := catalog.cipher(t))]
    ssh_found(asked, value, texts, catalog.distinct(found), EXCHANGE, place)


def ssh_keys(asked, value, place=None):
    texts = spelled(asked, value)
    found = [k for t in texts if (k := catalog.ssh_key(ssh_name(t)))]
    ssh_found(asked, value, texts, catalog.distinct(found), SIGNATURE, place)


def ssh_macs(asked, value, place=None):
    texts = [t.casefold() for t in spelled(asked, value)]
    weak = {"md5": "MD5", "sha1": "SHA-1"}
    found = [name for text in texts for part, name in weak.items() if part in text]
    if texts:
        asked.mac("HMAC", found or ["SHA-2"])


def ssh_name(text):
    """Go's own names for certificates end in the name of its domain."""
    return text.removesuffix("@golang.org").removesuffix("-cert")


def ssh_found(asked, value, texts, found, purpose, place):
    if open_ended(value, texts):
        found = [*found, Named(UNKNOWN, purpose)]
    for named in found:
        asked.found(named, place=place)


SSH_FIELDS = {
    "KeyExchanges": ssh_exchanges,
    "Ciphers": ssh_ciphers,
    "MACs": ssh_macs,
    "HostKeyAlgorithms": ssh_keys,
    "PublicKeyAuthAlgorithms": ssh_keys,
}


def ssh_config(asked):
    kind = asked.api
    place = asked.node.line, asked.node.column
    for field, read in SSH_FIELDS.items():
        if field in asked.named:
            asked.api = f"{kind}.{field}"
            read(asked, asked.named[field], asked.places[field])
    inner = things(asked.value(name="Config"), SSH_CONFIG)
    chosen = "KeyExchanges" in asked.named or any(i.data.get(":chosen") for i in inner)
    if kind != SSH_CONFIG and not chosen and place not in asked.flow.groups:
        asked.hint(SSH, DEFAULT, DEFAULT_SSH)
    return Thing(SSH_CONFIG, data={":place": place, ":chosen": chosen})


def ssh_setting(field):
    def rule(asked):
        if field == "KeyExchanges" and asked.owner:
            asked.flow.groups.add(asked.owner.data.get(":place"))
        SSH_FIELDS[field](asked, asked.value(0))

    return rule


def ssh_inner(asked):
    """client.Config = ssh.Config{...}"""
    for item in things(asked.value(0), SSH_CONFIG):
        if item.data.get(":chosen"):
            asked.flow.groups.add(asked.owner.data.get(":place"))


def ssh_key_exchange_dsa(asked):
    use = asked.report("DSA", SIGNATURE)
    return pair(Thing(KEY, "DSA", (use,)))


# OpenPGP


OPENPGP = {
    1: Named("RSA"),
    2: Named("RSA", EXCHANGE),
    3: Named("RSA", SIGNATURE),
    16: Named("ElGamal"),
    17: Named("DSA"),
    18: Named("ECDH"),
    19: Named("ECDSA"),
    22: Named("EdDSA"),
    25: Named("X25519"),
    26: Named("X448"),
    27: Named("Ed25519"),
    28: Named("Ed448"),
}
OPENPGP_KEYS = {
    "RSA": 1,
    "RSAEncryptOnly": 2,
    "RSASignOnly": 3,
    "ElGamal": 16,
    "DSA": 17,
    "ECDH": 18,
    "ECDSA": 19,
    "EdDSA": 22,
    "X25519": 25,
    "X448": 26,
    "Ed25519": 27,
    "Ed448": 28,
}


def openpgp_config(asked):
    """packet.Config. The kind of key is reported where the key is made."""
    data = {
        "kinds": asked.names(asked.value(name="Algorithm")),
        "bits": asked.number(asked.value(name="RSABits")),
    }
    kind = asked.api
    for name in hashes(asked, asked.value(name="DefaultHash")):
        asked.api = f"{kind}.DefaultHash"
        asked.report(name, SIGNATURE, place=asked.places["DefaultHash"])
    for name in asked.names(asked.value(name="DefaultCipher")):
        asked.api = f"{kind}.DefaultCipher"
        asked.report(name, place=asked.places["DefaultCipher"])
    return Thing("go.openpgp", data=data)


def openpgp_entity(always=None):
    def rule(asked):
        config = next(iter(things(asked.value(3), "go.openpgp")), None)
        data = config.data if config else {"kinds": [], "bits": None}
        found = [OPENPGP[OPENPGP_KEYS[k]] for k in data["kinds"] if k in OPENPGP_KEYS]
        if not found and (always or data["bits"]):
            found = [Named("RSA")]
        for named in found:
            size = data["bits"] if named.algorithm == "RSA" else None
            asked.report(named.algorithm, named.purpose, key_bits=size)
        if not found:
            asked.hint(asked.api.rpartition(".")[0], DEFAULT, DEFAULT_OPENPGP)
        return pair(Thing(KEY, found[0].algorithm if found else None))

    return rule


def openpgp_use(purpose):
    """Encrypt and sign with keys whose kind comes from the key ring."""
    return lambda asked: asked.found(Named(UNKNOWN, purpose)) and None


# Small parts of the language


def appended(asked):
    """append(list, more...)

    If one of them can be several lists, each of their items can be at every place.
    """
    items, several, length = [], False, 0
    for number, value in enumerate(asked.args):
        value = asked.flow.copied(value, asked.node, name=number)
        lists, rest = asked.split(value)
        found = [option.values for option in lists]
        if rest is not None or not lists:
            found.append([rest])
        several = several or len(found) > 1
        length += max(map(len, found))
        for part in found:
            asked.flow.steps += min(len(part), MAX_ITEMS) // 4
            items += part[:MAX_ITEMS]
    if not several:
        return Seq(items[:MAX_ITEMS])
    distinct = dict.fromkeys(items)
    every = merged(*distinct, limit=MAX_ITEMS)
    places = min(length, MAX_PLACES, 1 + 100 // max(len(options(every)), 1))
    unknown = [None] if None in distinct else []
    return Seq([every] * places + unknown if every is not None else unknown)


def converted(asked):
    """uint16(tls.VersionTLS10) names something, but does not use it yet."""
    value = asked.value(0)
    asked.flow.taken.update((id(option), option) for option in options(value))
    asked.flow._mention(value, asked.node)
    return value


def plain_bytes(asked):
    """[]byte(text), or a variable of that type."""
    known = asked.value(0)
    return known if isinstance(known, Lit) else Thing("go.bytes")


def program(asked):
    """A started program. Only openssl is told, and only as a hint."""
    first = 1 if asked.api.endswith("Context") else 0
    for text in asked.texts(merged(*asked.args[first : first + 1])):
        if text.replace("\\", "/").rpartition("/")[2] in ("openssl", "openssl.exe"):
            asked.hint("openssl", PROGRAM)


def fresh(asked):
    """new(tls.Config)"""
    found = zero(asked)
    asked.flow.pointers.update(o for o in options(found) if isinstance(o, Object))
    return found


def zero(asked):
    """var settings Plan"""
    made = [
        asked.flow._new(option, asked.node, [], {})
        for option in options(asked.value(0))
        if isinstance(option, Type)
    ]
    return merged(*made) or typed(asked)


def each(asked):
    """A loop over a list or map uses every entry, so none of them is a choice."""
    base = asked.value(0)
    found = []
    for option in options(base):
        if isinstance(option, (Seq, Rows)):
            asked.flow.steps += len(option.values)
        if isinstance(option, Seq):
            found += option.values
        elif isinstance(option, Rows):
            found += [
                asked.flow._field(option, name, asked.node) for name in option.values
            ]
    value = merged(*found)
    if isinstance(value, Many) and isinstance(base, Many) and base.picked:
        return replace(value, picked=True)
    return value


def table(prefix, rows, rule):
    return {f"{prefix}.{name}": rule(value) for name, value in rows.items()}


HASHES = {
    "crypto/md5": ("MD5", ("New",), ("Sum",)),
    "crypto/sha1": ("SHA-1", ("New",), ("Sum",)),
    "crypto/sha256": ("SHA-2", ("New", "New224"), ("Sum256", "Sum224")),
    "crypto/sha512": (
        "SHA-2",
        ("New", "New384", "New512_224", "New512_256"),
        ("Sum512", "Sum384", "Sum512_224", "Sum512_256"),
    ),
    "crypto/sha3": (
        "SHA-3",
        (
            *("New224", "New256", "New384", "New512", "NewSHAKE128", "NewSHAKE256"),
            *("NewCSHAKE128", "NewCSHAKE256"),
        ),
        ("Sum224", "Sum256", "Sum384", "Sum512", "SumSHAKE128", "SumSHAKE256"),
    ),
    "golang.org/x/crypto/md4": ("MD4", ("New",), ()),
    "golang.org/x/crypto/ripemd160": ("RIPEMD-160", ("New",), ()),
    "golang.org/x/crypto/sha3": (
        "SHA-3",
        (
            *("New224", "New256", "New384", "New512", "NewShake128", "NewShake256"),
            *("NewCShake128", "NewCShake256"),
            *("NewLegacyKeccak256", "NewLegacyKeccak512"),
        ),
        ("Sum224", "Sum256", "Sum384", "Sum512", "ShakeSum128", "ShakeSum256"),
    ),
    "golang.org/x/crypto/blake2b": (
        "BLAKE2",
        ("New", "New256", "New384", "New512", "NewXOF"),
        ("Sum256", "Sum384", "Sum512"),
    ),
    "golang.org/x/crypto/blake2s": (
        "BLAKE2",
        ("New128", "New256", "NewXOF"),
        ("Sum256",),
    ),
}
CRYPTO_HASHES = {
    "MD4": "MD4",
    "MD5": "MD5",
    "SHA1": "SHA-1",
    "RIPEMD160": "RIPEMD-160",
    **dict.fromkeys(
        ("SHA224", "SHA256", "SHA384", "SHA512", "SHA512_224", "SHA512_256"), "SHA-2"
    ),
    **dict.fromkeys(("SHA3_224", "SHA3_256", "SHA3_384", "SHA3_512"), "SHA-3"),
    **dict.fromkeys(
        ("BLAKE2s_256", "BLAKE2b_256", "BLAKE2b_384", "BLAKE2b_512"), "BLAKE2"
    ),
}
CIPHERS = {
    "crypto/aes.NewCipher": "AES",
    "crypto/des.NewCipher": "DES",
    "crypto/des.NewTripleDESCipher": "3DES",
    "crypto/rc4.NewCipher": "RC4",
    "golang.org/x/crypto/blowfish.NewCipher": "Blowfish",
    "golang.org/x/crypto/blowfish.NewSaltedCipher": "Blowfish",
    "golang.org/x/crypto/cast5.NewCipher": "CAST5",
    "golang.org/x/crypto/tea.NewCipher": "XTEA",
    "golang.org/x/crypto/tea.NewCipherWithRounds": "XTEA",
    "golang.org/x/crypto/xtea.NewCipher": "XTEA",
    "golang.org/x/crypto/twofish.NewCipher": "Twofish",
    "golang.org/x/crypto/chacha20poly1305.New": "ChaCha20",
    "golang.org/x/crypto/chacha20poly1305.NewX": "ChaCha20",
    "golang.org/x/crypto/chacha20.NewUnauthenticatedCipher": "ChaCha20",
    "golang.org/x/crypto/salsa20.XORKeyStream": "Salsa20",
    "golang.org/x/crypto/nacl/secretbox.Seal": "Salsa20",
    "golang.org/x/crypto/nacl/secretbox.Open": "Salsa20",
    "golang.org/x/crypto/nacl/auth.Sum": "HMAC",
    "golang.org/x/crypto/nacl/auth.Verify": "HMAC",
    "golang.org/x/crypto/poly1305.New": "Poly1305",
    "golang.org/x/crypto/poly1305.Sum": "Poly1305",
    "golang.org/x/crypto/argon2.Key": "Argon2",
    "golang.org/x/crypto/argon2.IDKey": "Argon2",
    "golang.org/x/crypto/bcrypt.GenerateFromPassword": "bcrypt",
    "golang.org/x/crypto/bcrypt.CompareHashAndPassword": "bcrypt",
    "golang.org/x/crypto/scrypt.Key": "scrypt",
}
BOX = (
    *("GenerateKey", "Seal", "Open", "SealAnonymous", "OpenAnonymous", "Precompute"),
    *("SealAfterPrecomputation", "OpenAfterPrecomputation"),
)

JWT = ("github.com/golang-jwt/jwt", "github.com/dgrijalva/jwt-go")
JOSE = (
    "github.com/go-jose/go-jose",
    "gopkg.in/go-jose/go-jose",
    "gopkg.in/square/go-jose",
    "github.com/square/go-jose",
)
JWX = "github.com/lestrrat-go/jwx"
OTHER_JWT = ("github.com/cristalhq/jwt", "github.com/kataras/jwt")
SHORT = "github.com/gbrlsnchs/jwt"
CHI, GIN, ECHO = (
    "github.com/go-chi/jwtauth",
    "github.com/appleboy/gin-jwt",
    "github.com/labstack/echo-jwt",
)
JWS_NAMES = [f"{a}{n}" for a in ("RS", "PS", "ES", "HS") for n in (256, 384, 512)]
JOSE_KEYS = {
    "RSA1_5": "RSA1_5",
    "RSA_OAEP": "RSA-OAEP",
    "RSA_OAEP_256": "RSA-OAEP-256",
    "RSA_OAEP_384": "RSA-OAEP-384",
    "RSA_OAEP_512": "RSA-OAEP-512",
    "ECDH_ES": "ECDH-ES",
    "ECDH_ES_A128KW": "ECDH-ES+A128KW",
    "ECDH_ES_A192KW": "ECDH-ES+A192KW",
    "ECDH_ES_A256KW": "ECDH-ES+A256KW",
    "PBES2_HS256_A128KW": "PBES2-HS256+A128KW",
    "PBES2_HS384_A192KW": "PBES2-HS384+A192KW",
    "PBES2_HS512_A256KW": "PBES2-HS512+A256KW",
    **{f"A{n}KW": f"A{n}KW" for n in (128, 192, 256)},
    **{f"A{n}GCMKW": f"A{n}GCMKW" for n in (128, 192, 256)},
    "DIRECT": "dir",
}
JWX_NAMES = {
    **{name: name for name in (*JWS_NAMES, "ES256K", "EdDSA")},
    "EdDSAEd25519": "Ed25519",
    "NoSignature": "none",
    **{f"MLDSA{n}": f"ML-DSA-{n}" for n in (44, 65, 87)},
    **JOSE_KEYS,
}
TOKENS = {
    **{f"{path}.SigningMethod{name}": name for path in JWT for name in JWS_NAMES},
    **{f"{path}.SigningMethodEdDSA": "Ed25519" for path in JWT},
    **{f"{path}.SigningMethodNone": "none" for path in JWT},
    **{f"{path}.{name}": name for path in JOSE for name in (*JWS_NAMES, "EdDSA")},
    **{f"{path}.MLDSA{n}": f"ML-DSA-{n}" for path in JOSE for n in (44, 65, 87)},
    **{f"{path}.{name}": text for path in JOSE for name, text in JOSE_KEYS.items()},
    **{f"{JWX}/jwa.{name}": text for name, text in JWX_NAMES.items()},
    **{f"{path}.{name}": name for path in OTHER_JWT for name in JWS_NAMES},
    **{f"{path}.EdDSA": "Ed25519" for path in OTHER_JWT},
}
METHOD_TYPES = {
    f"{path}.SigningMethod{kind}": named
    for path in JWT
    for kind, named in (
        ("RSA", Named("RSA", SIGNATURE)),
        ("RSAPSS", Named("RSA", SIGNATURE)),
        ("ECDSA", Named("ECDSA", SIGNATURE)),
        ("Ed25519", Named("Ed25519", SIGNATURE)),
        ("HMAC", Named("HMAC")),
    )
}

SSH_NAMES = {
    "InsecureKeyExchangeDH1SHA1": "diffie-hellman-group1-sha1",
    "InsecureKeyExchangeDH14SHA1": "diffie-hellman-group14-sha1",
    "InsecureKeyExchangeDHGEXSHA1": "diffie-hellman-group-exchange-sha1",
    "KeyExchangeDH14SHA256": "diffie-hellman-group14-sha256",
    "KeyExchangeDH16SHA512": "diffie-hellman-group16-sha512",
    "KeyExchangeDHGEXSHA256": "diffie-hellman-group-exchange-sha256",
    "KeyExchangeECDHP256": "ecdh-sha2-nistp256",
    "KeyExchangeECDHP384": "ecdh-sha2-nistp384",
    "KeyExchangeECDHP521": "ecdh-sha2-nistp521",
    "KeyExchangeCurve25519": "curve25519-sha256",
    "KeyExchangeMLKEM768X25519": "mlkem768x25519-sha256",
    "InsecureCipherAES128CBC": "aes128-cbc",
    "InsecureCipherTripleDESCBC": "3des-cbc",
    "InsecureCipherRC4": "arcfour",
    "InsecureCipherRC4128": "arcfour128",
    "InsecureCipherRC4256": "arcfour256",
    "CipherAES128GCM": "aes128-gcm@openssh.com",
    "CipherAES256GCM": "aes256-gcm@openssh.com",
    "CipherChaCha20Poly1305": "chacha20-poly1305@openssh.com",
    **{f"CipherAES{n}CTR": f"aes{n}-ctr" for n in (128, 192, 256)},
    "HMACSHA256ETM": "hmac-sha2-256-etm@openssh.com",
    "HMACSHA512ETM": "hmac-sha2-512-etm@openssh.com",
    "HMACSHA256": "hmac-sha2-256",
    "HMACSHA512": "hmac-sha2-512",
    "HMACSHA1": "hmac-sha1",
    "InsecureHMACSHA196": "hmac-sha1-96",
    **{
        name: text
        for kind, text in (
            ("RSA", "ssh-rsa"),
            ("DSA", "ssh-dss"),
            ("RSASHA256", "rsa-sha2-256"),
            ("RSASHA512", "rsa-sha2-512"),
            ("ECDSA256", "ecdsa-sha2-nistp256"),
            ("ECDSA384", "ecdsa-sha2-nistp384"),
            ("ECDSA521", "ecdsa-sha2-nistp521"),
            ("SKECDSA256", "sk-ecdsa-sha2-nistp256"),
            ("ED25519", "ssh-ed25519"),
            ("SKED25519", "sk-ssh-ed25519"),
            ("MLDSA44", "ssh-mldsa-44"),
            ("MLDSA65", "ssh-mldsa-65"),
            ("MLDSA87", "ssh-mldsa-87"),
            ("MLDSA44Ed25519", "ssh-mldsa44-ed25519"),
        )
        for name in (f"KeyAlgo{kind}", f"CertAlgo{kind}v01")
    },
    "InsecureKeyAlgoDSA": "ssh-dss",
    "InsecureCertAlgoDSAv01": "ssh-dss",
    "SigAlgoRSA": "ssh-rsa",
    "SigAlgoRSASHA2256": "rsa-sha2-256",
    "SigAlgoRSASHA2512": "rsa-sha2-512",
}
SIGNATURE_SCHEMES = {
    **{
        name: name
        for name in (
            *("MD2WithRSA", "MD5WithRSA", "SHA1WithRSA", "SHA256WithRSA"),
            *("SHA384WithRSA", "SHA512WithRSA", "DSAWithSHA1", "DSAWithSHA256"),
            *("ECDSAWithSHA1", "ECDSAWithSHA256", "ECDSAWithSHA384"),
            *("ECDSAWithSHA512", "SHA256WithRSAPSS", "SHA384WithRSAPSS"),
            "SHA512WithRSAPSS",
        )
    },
    "PureEd25519": "Ed25519",
    **{f"MLDSA{n}": f"ML-DSA-{n}" for n in (44, 65, 87)},
}
PROTON = "github.com/ProtonMail/go-crypto/openpgp"
OLD_PGP = "golang.org/x/crypto/openpgp"
CIRCL = "github.com/cloudflare/circl"
SECP = ("github.com/decred/dcrd/dcrec/secp256k1", "github.com/btcsuite/btcd/btcec")
ETHEREUM = "github.com/ethereum/go-ethereum/crypto"
OQS = "github.com/open-quantum-safe/liboqs-go/oqs"
AGE = "filippo.io/age"
CURVES = {"P224": "P-224", "P256": "P-256", "P384": "P-384", "P521": "P-521"}

NAMES = {
    **{f"crypto.{name}": algorithm for name, algorithm in CRYPTO_HASHES.items()},
    **{
        f"{package}.{name}": algorithm
        for package, (algorithm, makers, _) in HASHES.items()
        for name in makers
    },
    "crypto/tls.VersionSSL30": "SSL 3.0",
    **{f"crypto/tls.VersionTLS1{n}": f"TLS 1.{n}" for n in range(4)},
    **{f"crypto/tls.{name}": name for name in SUITE_NUMBERS.values()},
    **{
        f"crypto/tls.TLS_ECDHE_{k}_WITH_CHACHA20_POLY1305": (
            f"TLS_ECDHE_{k}_WITH_CHACHA20_POLY1305_SHA256"
        )
        for k in ("RSA", "ECDSA")
    },
    **{f"crypto/tls.Curve{name}": known for name, known in CURVES.items()},
    **{
        f"crypto/tls.{name}": name
        for name in (
            *("X25519", "X25519MLKEM768", "SecP256r1MLKEM768"),
            *("SecP384r1MLKEM1024", "MLKEM1024"),
        )
    },
    **{f"crypto/x509.{name}": text for name, text in SIGNATURE_SCHEMES.items()},
    "crypto/x509.PEMCipherDES": "DES",
    "crypto/x509.PEMCipher3DES": "3DES",
    **{f"crypto/x509.PEMCipherAES{n}": "AES" for n in (128, 192, 256)},
    **{f"crypto/mldsa.MLDSA{n}": f"ML-DSA-{n}" for n in (44, 65, 87)},
    **{f"{SSH}.{name}": text for name, text in SSH_NAMES.items()},
    **TOKENS,
    **{
        f"{path}/packet.PubKeyAlgo{name}": name
        for path in (PROTON, OLD_PGP)
        for name in OPENPGP_KEYS
    },
    **{
        f"{path}/packet.Cipher{name}": known
        for path in (PROTON, OLD_PGP)
        for name, known in (
            ("3DES", "3DES"),
            ("CAST5", "CAST5"),
            *((f"AES{n}", "AES") for n in (128, 192, 256)),
        )
    },
    **{
        f"{CIRCL}/hpke.KEM_{name}": known
        for name, known in (
            ("P256_HKDF_SHA256", "P-256"),
            ("P384_HKDF_SHA384", "P-384"),
            ("P521_HKDF_SHA512", "P-521"),
            ("X25519_HKDF_SHA256", "X25519"),
            ("X448_HKDF_SHA512", "X448"),
            ("X25519_KYBER768_DRAFT00", "X25519Kyber768Draft00"),
            ("XWING", "X-Wing"),
        )
    },
}

# type: (kind, algorithm, data) of a variable of that type
TYPES = {
    "crypto/rsa.PrivateKey": (KEY, "RSA", {}),
    "crypto/rsa.PublicKey": (KEY, "RSA", {}),
    "crypto/dsa.PrivateKey": (KEY, "DSA", {}),
    "crypto/dsa.PublicKey": (KEY, "DSA", {}),
    "crypto/ecdsa.PrivateKey": (KEY, "ECDSA", {}),
    "crypto/ecdsa.PublicKey": (KEY, "ECDSA", {}),
    "crypto/ed25519.PrivateKey": (KEY, "Ed25519", {}),
    "crypto/ed25519.PublicKey": (KEY, "Ed25519", {}),
    "crypto/ecdh.PrivateKey": (KEY, "ECDH", {}),
    "crypto/ecdh.PublicKey": (KEY, "ECDH", {}),
    "crypto/ecdh.Curve": (CURVE, "ECDH", {}),
    "crypto/mldsa.PrivateKey": (KEY, "ML-DSA", {}),
    "crypto/mldsa.PublicKey": (KEY, "ML-DSA", {}),
    **{
        f"crypto/mlkem.{half}Key{size}": (
            KEY,
            "ML-KEM",
            {"named": catalog.post_quantum(f"ML-KEM-{size}")},
        )
        for half in ("Encapsulation", "Decapsulation")
        for size in (768, 1024)
    },
    "crypto.Signer": (KEY, None, {}),
    "crypto.Decrypter": (KEY, None, {}),
    TLS: (TLS, None, {}),
    **{
        f"{SSH}.{name}": (SSH_CONFIG, None, {})
        for name in ("Config", "ClientConfig", "ServerConfig")
    },
    f"{SSH}.Signer": ("go.ssh-signer", None, {}),
    "crypto/x509.Certificate": ("go.template", None, {}),
    "crypto/x509.CertificateRequest": ("go.template", None, {}),
    f"{OQS}.KeyEncapsulation": ("go.oqs", None, {"purpose": EXCHANGE}),
    f"{OQS}.Signature": ("go.oqs", None, {"purpose": SIGNATURE}),
    **{
        f"{path}/packet.Config": ("go.openpgp", None, {"kinds": [], "bits": None})
        for path in (PROTON, OLD_PGP)
    },
}


def oqs_start(asked):
    """kem := oqs.KeyEncapsulation{}; kem.Init("ML-KEM-768", nil)"""
    purpose = asked.owner.data["purpose"]
    kind = "KeyEncapsulation" if purpose == EXCHANGE else "Signature"
    asked.api = f"{OQS}.{kind}.Init"
    by_text(catalog.post_quantum, 0, purpose)(asked)


def pss_or_hash(asked):
    hashes(asked, asked.value(0))


def dsa_parameters(asked):
    """dsa.GenerateParameters(&params, rand.Reader, dsa.L1024N160)"""
    sizes = [
        int(match[1])
        for option in options(asked.value(2))
        if isinstance(option, Ref)
        and (match := re.fullmatch(r"crypto/dsa\.L([0-9]{4})N[0-9]{3}", option.name))
    ]
    use = asked.report("DSA", SIGNATURE, key_bits=min(sizes, default=None))
    for key in things(asked.value(0)):
        key.uses = (use,)


def dsa_generate(asked):
    keys = things(asked.value(0))
    if not any(key.uses for key in keys):
        operate(asked, keys, "DSA", SIGNATURE)


CALLS = {
    "go.typed": typed,
    "go.asserted": asserted,
    "go.compared": compared,
    "go.append": appended,
    "go.same": converted,
    "go.new": fresh,
    "go.zero": zero,
    "go.each": each,
    "go.bytes": plain_bytes,
    "os/exec.Command": program,
    "os/exec.CommandContext": program,
    **{
        name: converted
        for name in (
            "crypto/tls.CurveID",
            *(f"{p}.{t}Algorithm" for p in JOSE for t in ("Signature", "Key")),
            f"{JWX}/jwa.SignatureAlgorithm",
            f"{JWX}/jwa.KeyEncryptionAlgorithm",
            f"{JWX}/jwa.NewSignatureAlgorithm",
            f"{JWX}/jwa.NewKeyEncryptionAlgorithm",
        )
    },
    "slices.Concat": appended,
    **dict.fromkeys(
        (
            *("slices.Contains", "slices.Index", "crypto/tls.VersionName"),
            "crypto/tls.CipherSuiteName",
        ),
        compared,
    ),
    "slices.Clone": converted,
    "bytes.Clone": converted,
    # Hash functions
    **{
        f"{package}.{name}": hash_function(algorithm, direct=name in direct)
        for package, (algorithm, makers, direct) in HASHES.items()
        for name in (*makers, *direct)
    },
    **{
        f"crypto.{name}.New": hash_function(algorithm)
        for name, algorithm in CRYPTO_HASHES.items()
    },
    "go.hash.Sum": digest_of,
    "crypto/hmac.New": keyed("HMAC", 0),
    "crypto/pbkdf2.Key": keyed("PBKDF2", 0),
    "golang.org/x/crypto/pbkdf2.Key": keyed("PBKDF2", 4),
    **{
        f"{package}.{name}": keyed("HKDF", 0)
        for package in ("crypto/hkdf", "golang.org/x/crypto/hkdf")
        for name in ("Key", "New", "Extract", "Expand")
    },
    **{name: fixed(algorithm) for name, algorithm in CIPHERS.items()},
    # RSA
    "crypto/rsa.GenerateKey": made("RSA", bits=1),
    "crypto/rsa.GenerateMultiPrimeKey": made("RSA", bits=2),
    "crypto/rsa.SignPKCS1v15": with_key("RSA", SIGNATURE, 1, 2, 3),
    "crypto/rsa.SignPSS": with_key("RSA", SIGNATURE, 1, 2, 3),
    "crypto/rsa.VerifyPKCS1v15": with_key("RSA", SIGNATURE, 0, 1, 2),
    "crypto/rsa.VerifyPSS": with_key("RSA", SIGNATURE, 0, 1, 2),
    "crypto/rsa.EncryptPKCS1v15": with_key("RSA", EXCHANGE, 1),
    "crypto/rsa.DecryptPKCS1v15": with_key("RSA", EXCHANGE, 1),
    "crypto/rsa.DecryptPKCS1v15SessionKey": with_key("RSA", EXCHANGE, 1),
    "crypto/rsa.EncryptOAEP": sealed(2),
    "crypto/rsa.DecryptOAEP": sealed(2),
    "crypto/rsa.EncryptOAEPWithOptions": with_key("RSA", EXCHANGE, 1),
    "crypto/rsa.PSSOptions": scheme("Hash"),
    "crypto/rsa.OAEPOptions": scheme("Hash"),
    # DSA, ECDSA, Ed25519
    "crypto/dsa.GenerateParameters": dsa_parameters,
    "crypto/dsa.GenerateKey": dsa_generate,
    "crypto/dsa.Sign": with_key("DSA", SIGNATURE, 1, 2),
    "crypto/dsa.Verify": with_key("DSA", SIGNATURE, 0, 1),
    "crypto/ecdsa.GenerateKey": made("ECDSA", curve=0),
    "crypto/ecdsa.ParseRawPrivateKey": made("ECDSA", curve=0),
    "crypto/ecdsa.ParseUncompressedPublicKey": made("ECDSA", curve=0),
    "crypto/ecdsa.Sign": with_key("ECDSA", SIGNATURE, 1, 2),
    "crypto/ecdsa.SignASN1": with_key("ECDSA", SIGNATURE, 1, 2),
    "crypto/ecdsa.Verify": with_key("ECDSA", SIGNATURE, 0, 1),
    "crypto/ecdsa.VerifyASN1": with_key("ECDSA", SIGNATURE, 0, 1),
    "crypto/elliptic.GenerateKey": elliptic_key,
    **{f"crypto/elliptic.{name}": curve("EC", c) for name, c in CURVES.items()},
    **{
        f"{package}.{name}": rule
        for package in (
            "crypto/ed25519",
            "golang.org/x/crypto/ed25519",
            f"{CIRCL}/sign/ed25519",
        )
        for name, rule in (
            ("GenerateKey", made("Ed25519", several=2)),
            ("NewKeyFromSeed", single(made("Ed25519"))),
            ("Sign", with_key("Ed25519", SIGNATURE, 0)),
            ("Verify", with_key("Ed25519", SIGNATURE, 0)),
            ("VerifyWithOptions", with_key("Ed25519", SIGNATURE, 0)),
        )
    },
    # Key agreement and key encapsulation
    **{
        f"crypto/ecdh.{name}": curve("ECDH", known)
        for name, known in CURVES.items()
        if name != "P224"
    },
    "crypto/ecdh.X25519": curve("X25519"),
    **{
        f"{CURVE}.{name}": curve_key
        for name in ("GenerateKey", "NewPrivateKey", "NewPublicKey")
    },
    **{
        f"golang.org/x/crypto/curve25519.{name}": fixed("X25519")
        for name in ("X25519", "ScalarMult", "ScalarBaseMult")
    },
    **{f"golang.org/x/crypto/nacl/box.{name}": fixed("X25519") for name in BOX},
    **{
        f"golang.org/x/crypto/nacl/sign.{name}": fixed("Ed25519")
        for name in ("GenerateKey", "Sign", "Open")
    },
    **{
        f"crypto/mlkem.{name}{size}": modern(f"ML-KEM-{size}", several=1)
        for size in (768, 1024)
        for name in ("GenerateKey", "NewDecapsulationKey", "NewEncapsulationKey")
    },
    "crypto/mldsa.GenerateKey": mldsa_key,
    "crypto/mldsa.NewPrivateKey": mldsa_key,
    "crypto/mldsa.NewPublicKey": mldsa_key,
    "crypto/mldsa.Verify": with_key("ML-DSA", SIGNATURE, 0),
    **{f"crypto/mldsa.MLDSA{n}": constant for n in (44, 65, 87)},
    "crypto/hpke.DHKEM": classical_kem,
    "crypto/hpke.NewKEM": numbered_kem,
    **{
        f"crypto/hpke.{name}": modern(text)
        for name, text in (
            ("MLKEM768", "ML-KEM-768"),
            ("MLKEM1024", "ML-KEM-1024"),
            ("MLKEM768X25519", "MLKEM768-X25519"),
            ("MLKEM768P256", "MLKEM768-P256"),
            ("MLKEM1024P384", "MLKEM1024-P384"),
        )
    },
    # Operations on keys
    f"{KEY}.Sign": by_method(SIGNATURE, "Sign", 1, 2),
    f"{KEY}.SignMessage": by_method(SIGNATURE, "SignMessage", 2),
    f"{KEY}.SignDeterministic": by_method(SIGNATURE, "SignDeterministic"),
    f"{KEY}.Decrypt": by_method(EXCHANGE, "Decrypt"),
    f"{KEY}.ECDH": by_method(EXCHANGE, "ECDH"),
    f"{KEY}.Encapsulate": kem_method,
    f"{KEY}.Decapsulate": kem_method,
    **{
        f"{KEY}.{name}": same
        for name in ("Public", "PublicKey", "EncapsulationKey", "Encapsulator")
    },
    # Certificates and stored keys
    "crypto/x509.Certificate": certificate_template,
    "crypto/x509.CertificateRequest": certificate_template,
    "crypto/x509.RevocationList": certificate_template,
    "go.template.SignatureAlgorithm": template_scheme,
    "crypto/x509.CreateCertificate": issued(1, 4),
    "crypto/x509.CreateCertificateRequest": issued(1, 2),
    "crypto/x509.CreateRevocationList": issued(1, 3),
    "crypto/x509.EncryptPEMBlock": pem_cipher,
    "crypto/x509.ParsePKCS1PrivateKey": made("RSA"),
    "crypto/x509.ParsePKCS1PublicKey": made("RSA"),
    "crypto/x509.ParseECPrivateKey": made("EC"),
    "crypto/x509.ParsePKCS8PrivateKey": loaded(),
    "crypto/x509.ParsePKIXPublicKey": loaded(),
    "crypto/tls.LoadX509KeyPair": loaded(),
    "crypto/tls.X509KeyPair": loaded(),
    "golang.org/x/crypto/pkcs12.Decode": loaded(),
    "golang.org/x/crypto/pkcs12.ToPEM": loaded(),
    # TLS
    TLS: tls_config,
    **{f"{TLS}.{field}": tls_setting(field) for field in TLS_FIELDS},
    f"{TLS}.Clone": same,
    "crypto/tls.Dial": tls_default(2),
    "crypto/tls.DialWithDialer": tls_default(3),
    "crypto/tls.Listen": tls_default(2),
    "crypto/tls.NewListener": tls_default(1),
    "crypto/tls.Client": tls_default(1),
    "crypto/tls.Server": tls_default(1),
    "net/http.ListenAndServeTLS": tls_default(None),
    "golang.org/x/crypto/acme/autocert.NewListener": lambda asked: asked.hint(
        "golang.org/x/crypto/acme/autocert", DEFAULT, DEFAULT_ACME
    ),
    "golang.org/x/crypto/acme/autocert.Manager": lambda asked: asked.hint(
        "golang.org/x/crypto/acme/autocert", DEFAULT, DEFAULT_ACME
    ),
    # SSH
    **{f"{SSH}.{name}": ssh_config for name in ("Config", "ClientConfig")},
    f"{SSH}.ServerConfig": ssh_config,
    **{f"{SSH_CONFIG}.{field}": ssh_setting(field) for field in SSH_FIELDS},
    f"{SSH_CONFIG}.Config": ssh_inner,
    f"{SSH}.ParsePrivateKey": loaded(),
    f"{SSH}.ParsePrivateKeyWithPassphrase": loaded(),
    f"{SSH}.ParseRawPrivateKey": loaded(),
    f"{SSH}.ParseRawPrivateKeyWithPassphrase": loaded(),
    f"{SSH}.ParseDSAPrivateKey": ssh_key_exchange_dsa,
    f"{SSH}.FingerprintLegacyMD5": fixed("MD5"),
    f"{SSH}.NewSignerWithAlgorithms": lambda asked: ssh_keys(asked, asked.value(1)),
    f"{SSH}.GenerateCompositeKey": lambda asked: ssh_keys(asked, asked.value(0)),
    # JSON Web Tokens
    **{
        f"{path}.{name}": rule
        for path in JWT
        for name, rule in (
            ("New", by_text(catalog.jose, 0, SIGNATURE, result=token)),
            ("NewWithClaims", by_text(catalog.jose, 0, SIGNATURE, result=token)),
            (
                "GetSigningMethod",
                by_text(catalog.jose, 0, SIGNATURE, result=token_method),
            ),
            (
                "WithValidMethods",
                by_text(catalog.jose, 0, SIGNATURE, result=limited),
            ),
            ("Parser", token_parser),
            ("NewParser", token_parser),
            ("Parse", parsed_token(1)),
            ("ParseWithClaims", parsed_token(2)),
            ("ParseRSAPrivateKeyFromPEM", made("RSA")),
            ("ParseRSAPrivateKeyFromPEMWithPassword", made("RSA")),
            ("ParseRSAPublicKeyFromPEM", made("RSA")),
            ("ParseECPrivateKeyFromPEM", made("EC")),
            ("ParseECPublicKeyFromPEM", made("EC")),
            ("ParseEdPrivateKeyFromPEM", made("Ed25519")),
            ("ParseEdPublicKeyFromPEM", made("Ed25519")),
        )
    },
    **{
        f"{name}.{verb}": fixed(catalog.jose(text).algorithm, SIGNATURE)
        for name, text in TOKENS.items()
        if ".SigningMethod" in name and text != "none"
        for verb in ("Sign", "Verify")
    },
    **{f"{name}.Alg": named_method for name in TOKENS if ".SigningMethod" in name},
    "go.token.SignedString": signed_token,
    f"{PARSER}.Parse": parsed_token(1),
    f"{PARSER}.ParseWithClaims": parsed_token(2),
    **{
        f"{path}.{name}": rule
        for path in JOSE
        for name, rule in (
            ("SigningKey", token_field("Algorithm", SIGNATURE)),
            ("Recipient", token_field("Algorithm", EXCHANGE)),
            ("JSONWebKey", token_field("Algorithm", None)),
            *(
                (n, by_text(catalog.jose, 1, SIGNATURE))
                for n in ("ParseSigned", "ParseSignedCompact", "ParseSignedJSON")
            ),
            *(
                (n, by_text(catalog.jose, 1, EXCHANGE))
                for n in (
                    *("ParseEncrypted", "ParseEncryptedCompact"),
                    "ParseEncryptedJSON",
                )
            ),
        )
    },
    **{f"{path}/jwt.ParseSigned": by_text(catalog.jose, 1, SIGNATURE) for path in JOSE},
    **{
        f"{JWX}/{part}.{name}": by_text(catalog.jose, 0, purpose)
        for part, name, purpose in (
            ("jws", "WithKey", SIGNATURE),
            ("jwt", "WithKey", None),
            ("jwe", "WithKey", EXCHANGE),
            ("jwt", "WithVerify", SIGNATURE),
        )
    },
    **{f"{JWX}/jwa.{name}": constant for name in JWX_NAMES},
    **{
        f"{OTHER_JWT[0]}.New{role}{kind}": by_text(catalog.jose, 0, SIGNATURE)
        for role in ("Signer", "Verifier")
        for kind in ("RS", "PS", "ES", "HS")
    },
    **{
        f"{OTHER_JWT[0]}.New{role}EdDSA": fixed("Ed25519")
        for role in ("Signer", "Verifier")
    },
    **{
        f"{OTHER_JWT[1]}.{name}": by_text(catalog.jose, 0, SIGNATURE)
        for name in ("Sign", "Verify", "SignWithHeader", "VerifyWithHeaderValidator")
    },
    **{
        f"{SHORT}.New{name}": fixed(catalog.jose(name).algorithm, SIGNATURE)
        for name in JWS_NAMES
        if name[0] != "H"
    },
    **{f"{SHORT}.NewHS{n}": fixed("HMAC") for n in (256, 384, 512)},
    f"{SHORT}.NewEd25519": fixed("Ed25519"),
    f"{CHI}.New": by_text(catalog.jose, 0, SIGNATURE),
    f"{GIN}.GinJWTMiddleware": token_field("SigningAlgorithm", SIGNATURE),
    f"{ECHO}.Config": token_field("SigningMethod", SIGNATURE),
    # OpenPGP
    f"{OLD_PGP}.NewEntity": openpgp_entity(always=True),
    f"{PROTON}.NewEntity": openpgp_entity(),
    f"{OLD_PGP}/elgamal.Encrypt": fixed("ElGamal"),
    f"{OLD_PGP}/elgamal.Decrypt": fixed("ElGamal"),
    f"{PROTON}/elgamal.Encrypt": fixed("ElGamal"),
    f"{PROTON}/elgamal.Decrypt": fixed("ElGamal"),
    **{
        f"{path}.{name}": rule
        for path in (PROTON, OLD_PGP)
        for name, rule in (
            ("Encrypt", openpgp_use(EXCHANGE)),
            ("Sign", openpgp_use(SIGNATURE)),
            ("DetachSign", openpgp_use(SIGNATURE)),
            ("DetachSignText", openpgp_use(SIGNATURE)),
            ("ArmoredDetachSign", openpgp_use(SIGNATURE)),
            ("ArmoredDetachSignText", openpgp_use(SIGNATURE)),
            ("CheckDetachedSignature", openpgp_use(SIGNATURE)),
            ("CheckArmoredDetachedSignature", openpgp_use(SIGNATURE)),
        )
    },
    **{f"{path}/packet.Config": openpgp_config for path in (PROTON, OLD_PGP)},
    # Other packages
    **{
        f"{CIRCL}/kem/mlkem/mlkem{n}.{name}": modern(f"ML-KEM-{n}")
        for n in (512, 768, 1024)
        for name in ("GenerateKeyPair", "NewKeyFromSeed", "Scheme")
    },
    **{
        f"{CIRCL}/sign/mldsa/mldsa{n}.{name}": modern(f"ML-DSA-{n}")
        for n in (44, 65, 87)
        for name in ("GenerateKey", "NewKeyFromSeed", "Scheme", "SignTo", "Verify")
    },
    **{
        f"{CIRCL}/sign/slhdsa.{name}": modern("SLH-DSA")
        for name in ("GenerateKey", "SignDeterministic", "SignRandomized", "Verify")
    },
    **{
        f"{CIRCL}/kem/kyber/kyber{n}.{name}": modern(f"Kyber{n}")
        for n in (512, 768, 1024)
        for name in ("GenerateKeyPair", "NewKeyFromSeed", "Scheme")
    },
    **{
        f"{CIRCL}/sign/dilithium/mode{n}.{name}": modern(f"Dilithium{n}")
        for n in (2, 3, 5)
        for name in ("GenerateKey", "NewKeyFromSeed", "Scheme", "SignTo", "Verify")
    },
    **{
        f"{CIRCL}/kem/xwing.{name}": modern("X-Wing")
        for name in (
            *("GenerateKeyPair", "GenerateKeyPairPacked", "DeriveKeyPair"),
            *("Encapsulate", "Decapsulate", "Scheme"),
        )
    },
    f"{CIRCL}/kem/hybrid.X25519MLKEM768": modern("X25519MLKEM768"),
    **{
        f"{CIRCL}/kem/hybrid.{name}": modern(name)
        for name in (
            *("Kyber512X25519", "Kyber768X25519", "Kyber768X448"),
            *("Kyber1024X448", "P256Kyber768Draft00"),
        )
    },
    f"{CIRCL}/kem/schemes.ByName": by_text(catalog.group, 0, EXCHANGE),
    f"{CIRCL}/hpke.NewSuite": numbered_kem,
    **{
        f"{CIRCL}/sign/ed448.{name}": fixed("Ed448")
        for name in ("GenerateKey", "NewKeyFromSeed", "Sign", "Verify", "Scheme")
    },
    f"{CIRCL}/dh/x25519.KeyGen": fixed("X25519"),
    f"{CIRCL}/dh/x25519.Shared": fixed("X25519"),
    f"{CIRCL}/dh/x448.KeyGen": fixed("X448"),
    f"{CIRCL}/dh/x448.Shared": fixed("X448"),
    **{
        f"filippo.io/mlkem768.{name}": modern("ML-KEM-768", several=1)
        for name in ("GenerateKey", "NewKeyFromSeed", "Encapsulate", "Decapsulate")
    },
    **{
        f"filippo.io/mlkem768/xwing.{name}": modern("X-Wing", several=1)
        for name in ("GenerateKey", "NewKeyFromSeed", "Encapsulate", "Decapsulate")
    },
    "go.oqs.Init": oqs_start,
    **{
        f"{AGE}.{name}": fixed("X25519")
        for name in (
            *("GenerateX25519Identity", "ParseX25519Identity"),
            "ParseX25519Recipient",
        )
    },
    **{
        f"{AGE}.{name}": modern("ML-KEM hybrid", several=1)
        for name in (
            *("GenerateHybridIdentity", "ParseHybridIdentity"),
            "ParseHybridRecipient",
        )
    },
    f"{AGE}.NewScryptRecipient": fixed("scrypt"),
    f"{AGE}.NewScryptIdentity": fixed("scrypt"),
    f"{AGE}/agessh.NewRSARecipient": fixed("RSA", EXCHANGE),
    f"{AGE}/agessh.NewRSAIdentity": fixed("RSA", EXCHANGE),
    f"{AGE}/agessh.NewEd25519Recipient": fixed("X25519"),
    f"{AGE}/agessh.NewEd25519Identity": fixed("X25519"),
    **{
        f"{path}.{name}": made("EC", parameters={"curve": "secp256k1"})
        for path in SECP
        for name in (
            *("GeneratePrivateKey", "NewPrivateKey", "PrivKeyFromBytes"),
            "ParsePubKey",
        )
    },
    **{f"{path}.GenerateSharedSecret": fixed("ECDH") for path in SECP},
    **{
        f"{path}/ecdsa.{name}": fixed("ECDSA")
        for path in SECP
        for name in ("Sign", "SignCompact", "RecoverCompact")
    },
    f"{ETHEREUM}.GenerateKey": made("ECDSA", parameters={"curve": "secp256k1"}),
    f"{ETHEREUM}.HexToECDSA": made("ECDSA", parameters={"curve": "secp256k1"}),
    f"{ETHEREUM}.Sign": with_key("ECDSA", SIGNATURE, 1),
    f"{ETHEREUM}.VerifySignature": fixed("ECDSA"),
}
# A call on an object that is out of sight
METHODS = {
    "SignedString": signed_token,
    "Alg": token_algorithm,
    "ListenAndServeTLS": served,
}
# A setting on such an object
SETTINGS = {
    **{field: by_field(field, TLS) for field in TLS_FIELDS},
    **{field: by_field(field, SSH_CONFIG) for field in SSH_FIELDS},
}
PACKAGES = {
    "github.com/dgrijalva/jwt-go": "jwt",
    **dict.fromkeys(JOSE, "jose"),
    "github.com/cristalhq/jwt": "jwt",
    GIN: "jwt",
    ECHO: "echojwt",
}
LIBRARIES = (
    *("crypto/des", "crypto/dsa", "crypto/ecdh", "crypto/ecdsa", "crypto/ed25519"),
    *("crypto/elliptic", "crypto/hpke", "crypto/md5", "crypto/mldsa"),
    *("crypto/mlkem", "crypto/rc4", "crypto/rsa", "crypto/sha1", "crypto/tls"),
    "crypto/x509",
    *(
        f"golang.org/x/crypto/{name}"
        for name in (
            *("acme", "blowfish", "bn256", "cast5", "curve25519", "ed25519", "md4"),
            *("nacl/box", "nacl/sign", "ocsp", "openpgp", "otr", "pkcs12", "ssh"),
            *("tea", "xtea"),
        )
    ),
    *(
        *JWT,
        *JOSE,
        *OTHER_JWT,
        JWX,
        SHORT,
        CHI,
        GIN,
        ECHO,
        "github.com/pascaldekloe/jwt",
    ),
    *(PROTON, CIRCL, *SECP, ETHEREUM, OQS, AGE, "filippo.io/mlkem768"),
    "filippo.io/edwards25519",
)
RULES = Rules(
    calls=CALLS,
    names=NAMES,
    bare={
        **{
            name: Named(known)
            for name, known in NAMES.items()
            if known in catalog.ALGORITHMS and catalog.ALGORITHMS[known][0]
        },
        **{
            name: named
            for name, text in TOKENS.items()
            if (named := catalog.jose(text)) and catalog.ALGORITHMS[named.algorithm][0]
        },
        **{
            f"crypto/x509.{name}": catalog.signature(text)
            for name, text in SIGNATURE_SCHEMES.items()
        },
    },
    libraries=LIBRARIES,
    methods=METHODS,
    settings=SETTINGS,
    builtins={
        TYPED: "go.typed",
        ASSERTED: "go.asserted",
        COMPARED: "go.compared",
        BYTES: "go.bytes",
        "append": "go.append",
        "new": "go.new",
        ZERO: "go.zero",
        EACH: "go.each",
        **dict.fromkeys(
            (":same", "int", "int64", "uint", "uint16", "uint32", "string"), "go.same"
        ),
    },
    own=(),
    constructors=(),
    assigns_outward=True,
)


DIRECTIVE = re.compile(r"//go:debug[ \t]+([a-z0-9]+)=([01])[ \t\r]*")
DEBUG = {
    ("tls10server", "1"): Named("TLS 1.0", note=REMOVED.format("1.27")),
    ("tls3des", "1"): Named("3DES", note=REMOVED.format("1.27")),
    ("tlsrsakex", "1"): Named("RSA", EXCHANGE, note=REMOVED.format("1.27")),
    ("tlssha1", "1"): Named("SHA-1", SIGNATURE),
    ("x509sha1", "1"): Named("SHA-1", CERTIFICATE, note=REMOVED.format("1.24")),
    ("tlsmlkem", "0"): Named("ECDH", EXCHANGE, note=NO_HYBRID),
}


def directives(reader):
    """//go:debug lines above the package clause are settings, not comments."""
    found = []
    for line, text in reader.directives:
        match = DIRECTIVE.fullmatch(text)
        if match and (named := DEBUG.get(match.groups())):
            found.append(Use(f"go:debug {match[1]}", *named, line))
    return found
