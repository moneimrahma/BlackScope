"""Read Python with the standard ast module, and know its cryptography libraries."""

import ast
import re
import warnings
from bisect import bisect_left
from dataclasses import replace

from . import crypto_catalog as catalog
from .crypto_analysis import BROKEN, DEFAULT, LOADED_KEY, PROGRAM, Analysis
from .crypto_catalog import CERTIFICATE, EXCHANGE, SIGNATURE, UNKNOWN, Named
from .crypto_flow import (
    ELSE,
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
    Flow,
    Function,
    Group,
    Import,
    Index,
    Join,
    Lit,
    Many,
    Name,
    Other,
    Outward,
    Ref,
    Return,
    Rows,
    Rules,
    Seq,
    Table,
    Tests,
    Thing,
    Try,
    Typed,
    bound,
    fixed,
    key,
    merged,
    options,
    result,
)
from .crypto_outline import outline

LANGUAGE = "python"
MAX_TYPE = 200
SUFFIXES = (".py", ".pyw", ".pyi")
SHEBANG = re.compile(rb"#![^\n]{0,80}python")
# Decorators and base classes that write a constructor for the fields of a class.
FILLED = {
    "dataclass",
    "define",
    "frozen",
    "mutable",
    "attrs",
    "NamedTuple",
    "BaseModel",
}
# What describes a field in such a class, instead of being its default.
FIELDS = {"field", "Field", "attrib", "ib"}
SIGNS = {
    **{ast.Eq: "==", ast.Is: "==", ast.NotEq: "!=", ast.IsNot: "!="},
    **{ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">="},
}
OPERATORS = {ast.Add: "+", ast.Mult: "*", ast.LShift: "<<", ast.Sub: "-"}


class Reader:
    """Turn a syntax tree into the nodes that crypto_flow follows.

    start is added to every line number.
    """

    def __init__(self, source, start=0):
        self.start = start
        # The same line ends as Python uses, so that line numbers agree.
        text = source.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        self.lines = text.split(b"\n")
        self.inner = {}
        self.inside = None  # the class whose body is read
        self.outward = []  # names that the function being read sets outside itself
        self.tests = Tests()

    def place(self, line, offset):
        """Count characters. The syntax tree counts bytes."""
        if not 0 < line <= len(self.lines):
            return line, offset + 1
        inner = self.inner.get(line)
        if inner is None:
            # The bytes inside a character, found once, because a line can be very long.
            row = self.lines[line - 1]
            many = [] if row.isascii() else enumerate(row)
            inner = self.inner[line] = [i for i, byte in many if byte & 0xC0 == 0x80]
        return line, offset + 1 - bisect_left(inner, offset)

    def at(self, node):
        line, column = self.place(node.lineno, node.col_offset)
        return line + self.start, column

    def many(self, nodes):
        return [self.read(node) for node in nodes if node is not None]

    def body(self, nodes):
        """A function. What it says about names holds from its start, also in a loop."""
        around, self.outward = self.outward, []
        body = self.many(nodes)
        body, self.outward = [*self.outward, *body], around
        return body

    def parts(self, node):
        return self.many(ast.iter_child_nodes(node))

    def read(self, node):
        method = getattr(self, f"_{type(node).__name__}", None)
        if method:
            return method(node)
        return Other(items=self.parts(node))

    def _If(self, node):
        first, paths = [self.read(node.test)], [self.many(node.body)]
        while len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If):
            # A long chain of elif is flat for the reader of the code, and here.
            (node,) = node.orelse
            first.append(self.read(node.test))
            paths.append(self.many(node.body))
        paths.append(self.many(node.orelse))
        tests = *map(self.tests.of, first), ELSE
        return Branch(first=first, paths=paths, complete=True, tests=tests)

    def _For(self, node):
        each = Index(base=self.read(node.iter))
        target = Assign(target=self.read(node.target), value=each)
        body = [target, *self.many(node.body)]
        return Block(body=body, loop=True, orelse=self.many(node.orelse))

    _AsyncFor = _For

    def _While(self, node):
        body, orelse = self.many([node.test, *node.body]), self.many(node.orelse)
        endless = isinstance(node.test, ast.Constant) and bool(node.test.value)
        return Block(body=body, loop=True, orelse=orelse, endless=endless)

    def _Try(self, node):
        return Try(
            body=self.many(node.body),
            handlers=[self.many([h.type, *h.body]) for h in node.handlers],
            orelse=self.many(node.orelse),
            last=self.many(node.finalbody),
        )

    _TryStar = _Try

    def _Match(self, node):
        paths = [self.many([c.pattern, c.guard, *c.body]) for c in node.cases]
        last = node.cases[-1]
        every = isinstance(last.pattern, ast.MatchAs) and last.pattern.pattern is None
        complete = every and last.guard is None
        subject = self.read(node.subject)
        tests = [self.matched(subject, case) for case in node.cases]
        tests = (*tests[:-1], ELSE) if complete else tests
        return Branch(first=[subject], paths=paths, complete=complete, tests=(*tests,))

    def matched(self, subject, case):
        """What has to hold for a case with plain values."""
        found, waiting = [], [case.pattern]
        while waiting:
            pattern = waiting.pop()
            if isinstance(pattern, ast.MatchOr):
                waiting += pattern.patterns
            elif isinstance(pattern, ast.MatchValue):
                value = self.read(pattern.value)
                found.append(self.tests.pair("==", subject, value))
            else:
                return None
        return ("or", found) if case.guard is None else ("and", [("or", found), None])

    def _Raise(self, node):
        items = Other(items=self.many([node.exc, node.cause]))
        return Block(body=[items, Exit()], always=True)

    def _Break(self, node):
        return Exit(loop=True)

    def _Continue(self, node):
        return Exit(loop=True, again=True)

    def _Expr(self, node):
        return self.read(node.value)

    _Await = _Starred = _Expr

    def _Constant(self, node):
        return Const(*self.at(node), node.value)

    def _Name(self, node):
        return Name(*self.at(node), node.id)

    def _Attribute(self, node):
        return Attr(*self.at(node), self.read(node.value), node.attr)

    def _Subscript(self, node):
        return Index(*self.at(node), self.read(node.value), self.read(node.slice))

    def _Call(self, node):
        named = {k.arg: self.read(k.value) for k in node.keywords if k.arg}
        spread = [self.read(k.value) for k in node.keywords if not k.arg]
        call = Call(*self.at(node), self.read(node.func), self.many(node.args), named)
        return Either(items=[call, Other(items=spread)]) if spread else call

    def _List(self, node):
        return Group(*self.at(node), self.many(node.elts))

    _Tuple = _Set = _List

    def _Dict(self, node):
        pairs = []
        for name, value in zip(node.keys, node.values, strict=True):
            pairs.append((self.read(name) if name else Other(), self.read(value)))
        return Table(*self.at(node), pairs)

    def _IfExp(self, node):
        chosen = Either(items=self.many([node.body, node.orelse]))
        return Either(items=[Other(items=[self.read(node.test)]), chosen])

    def _BoolOp(self, node):
        found = Either(items=self.many(node.values))
        kind = "and" if isinstance(node.op, ast.And) else "or"
        return self.tests.add(found, (kind, [*map(self.tests.of, found.items)]))

    def _UnaryOp(self, node):
        found = Other(items=self.parts(node))
        opposite = isinstance(node.op, ast.Not) and self.tests.of(found.items[-1])
        return self.tests.add(found, ("not", opposite) if opposite else None)

    def _BinOp(self, node):
        operator = OPERATORS.get(type(node.op))
        if operator is None:
            return Other(items=self.many([node.left, node.right]))
        items = []
        while isinstance(node, ast.BinOp) and OPERATORS.get(type(node.op)) == operator:
            items.append(node.right)
            node = node.left
        return Join(*self.at(node), operator, self.many([node, *reversed(items)]))

    def _JoinedStr(self, node):
        if all(isinstance(value, ast.Constant) for value in node.values):
            return Join(items=self.many(node.values))
        return Other(items=self.many(node.values))

    def _NamedExpr(self, node):
        return Assign(target=self.read(node.target), value=self.read(node.value))

    def _Lambda(self, node):
        body = [Return(value=self.read(node.body))]
        return Function(*self.at(node), None, self.parameters(node.args), body)

    def _Assign(self, node):
        value = self.read(node.value)
        targets = self.many(node.targets)
        for target in targets:
            value = Assign(target=target, value=value)
        return value

    def _AnnAssign(self, node):
        value = self.read(node.value) if node.value else None
        value, target = self.typed(node.annotation, value), self.read(node.target)
        if value is None:
            return Other()
        return Assign(target=target, value=value, keeps=node.value is None)

    def typed(self, annotation, value=None):
        """The value, or an object of the written type, such as X, "X" or X | None."""
        names, waiting = [], [annotation]
        while waiting and len(names) < 8:
            node = waiting.pop()
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                tree, _ = parse(
                    node.value[:MAX_TYPE].strip().encode("utf-8", "replace")
                )
                waiting += [s.value for s in tree.body if isinstance(s, ast.Expr)]
            elif isinstance(node, ast.BinOp):
                waiting += [node.right, node.left]
            elif isinstance(node, ast.Subscript):
                name = getattr(node.value, "attr", getattr(node.value, "id", ""))
                if name in ("Optional", "Annotated"):
                    inner = node.slice
                    waiting.append(
                        inner.elts[0]
                        if isinstance(inner, ast.Tuple) and inner.elts
                        else inner
                    )
                elif name == "Union" and isinstance(node.slice, ast.Tuple):
                    waiting += node.slice.elts[::-1]
            elif isinstance(node, (ast.Name, ast.Attribute)):
                names.append(self.read(node))
        return Typed(type=Either(items=names), value=value) if names else value

    def _Global(self, node):
        module = isinstance(node, ast.Global)
        self.outward.append(Outward(names=node.names, module=module))
        return Other()

    _Nonlocal = _Global

    def _Compare(self, node):
        items = self.many([node.left, *node.comparators])
        signs = [SIGNS.get(type(sign)) for sign in node.ops]
        test = self.tests.pair(signs[0], *items) if len(signs) == 1 else None
        return self.tests.add(Other(items=items, quiet=True), test)

    def _MatchValue(self, node):
        return Other(items=[self.read(node.value)], quiet=True)

    def _comprehension(self, node):
        body = []
        for part in node.generators:
            each = Index(base=self.read(part.iter))
            target = self.read(part.target)
            body.append(Assign(target=target, value=each, declares=True))
            body += self.many(part.ifs)
        if isinstance(node, ast.DictComp):
            body.append(Other(items=self.many([node.key, node.value])))
        else:
            body.append(Other(items=[self.read(node.elt)]))
        return Block(body=body, scoped=True)

    _ListComp = _SetComp = _DictComp = _GeneratorExp = _comprehension

    def _AugAssign(self, node):
        operator = OPERATORS.get(type(node.op), "")
        target, value = self.read(node.target), self.read(node.value)
        return Adjust(*self.at(node), target, operator, value)

    def _With(self, node):
        body = []
        for item in node.items:
            value = self.read(item.context_expr)
            if item.optional_vars is not None:
                value = Assign(target=self.read(item.optional_vars), value=value)
            body.append(value)
        return Block(body=body + self.many(node.body), always=True)

    _AsyncWith = _With

    def _Import(self, node):
        found = []
        for alias in node.names:
            name = alias.asname or alias.name.partition(".")[0]
            target = alias.name if alias.asname else name
            found.append(Import(*self.at(node), name, target, alias.name))
        return Other(items=found)

    def _ImportFrom(self, node):
        found, module = [], "." * node.level + (node.module or "")
        for alias in node.names:
            star = alias.name == "*"
            dot = "" if module.endswith(".") else "."
            target = module if star else f"{module}{dot}{alias.name}"
            name = None if star else alias.asname or alias.name
            found.append(Import(*self.at(node), name, target, target))
        return Other(items=found)

    def parameters(self, args):
        positional = [*args.posonlyargs, *args.args]
        missing = [None] * (len(positional) - len(args.defaults))
        pairs = [
            *zip(positional, [*missing, *args.defaults], strict=True),
            *zip(args.kwonlyargs, args.kw_defaults, strict=True),
            *((extra, None) for extra in (args.vararg, args.kwarg) if extra),
        ]
        extra = {args.vararg, args.kwarg}
        return [
            (
                arg.arg,
                self.typed(
                    arg.annotation if arg not in extra else None,
                    self.read(value) if value else None,
                ),
            )
            for arg, value in pairs
        ]

    def _FunctionDef(self, node):
        kinds = {d.id for d in node.decorator_list if isinstance(d, ast.Name)}
        parameters = self.parameters(node.args)
        if "classmethod" in kinds and parameters and self.inside:
            parameters[0] = parameters[0][0], Name(name=self.inside)
        inside, self.inside = self.inside, None
        function = Function(
            *self.at(node),
            node.name,
            parameters,
            self.body(node.body),
            method="staticmethod" not in kinds,
            returns=self.typed(node.returns),
        )
        self.inside = inside
        return Other(items=[*self.many(node.decorator_list), function])

    _AsyncFunctionDef = _FunctionDef

    def _ClassDef(self, node):
        inside, self.inside = self.inside, node.name
        body = self.many(node.body)
        self.inside = inside
        if self.stores_fields(node):
            body.append(self.filled(node))
        found = Class(*self.at(node), node.name, body, self.many(node.bases))
        return Other(items=[*self.many(node.decorator_list), found])

    @staticmethod
    def stores_fields(node):
        """Whether the class gets a constructor from the names in it."""
        if any(getattr(item, "name", None) == "__init__" for item in node.body):
            return False
        makers = [getattr(d, "func", d) for d in node.decorator_list] + node.bases
        names = {getattr(m, "attr", getattr(m, "id", None)) for m in makers}
        return not names.isdisjoint(FILLED)

    def filled(self, node):
        """def __init__(self, bits, kind="x"): self.bits = bits; self.kind = kind"""
        parameters, body = [("self", None)], []
        for item in node.body:
            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                name, value = item.target.id, item.value
                made = value.func if isinstance(value, ast.Call) else None
                if getattr(made, "attr", getattr(made, "id", None)) in FIELDS:
                    given = {k.arg: k.value for k in value.keywords}
                    value = given.get("default", next(iter(value.args), None))
                value = self.read(value) if value else None
                parameters.append((name, self.typed(item.annotation, value)))
                target = Attr(*self.at(item), Name(name="self"), name)
                body.append(Assign(target=target, value=Name(name=name)))
        return Function(*self.at(node), "__init__", parameters, body, method=True)

    def _Return(self, node):
        return Return(value=self.read(node.value) if node.value else None)


# Python's own parser needs memory by the square of the parts of one imported name:
# 7 GB for 160 KB. Nothing can stop it on the way, so it does not get such a file.
_GAP = rb"(?:[ \t\f]|\\\r?\n)*+"
LONG = re.compile(
    rb"(?<![\w\x80-\xff])(?:[\w\x80-\xff]++" + _GAP + rb"[.]" + _GAP + rb"){200}"
)


# Python 3.14 reads "except A, B:". Older versions want brackets there.
UNBRACKETED = re.compile(
    rb"(?m)^([ \t]*+except\*?[ \t]++)"
    rb"([\w.]++(?:[ \t]*+,[ \t]*+[\w.]++)+(?:[ \t]*+,)?+)(?=[ \t]*+:)"
)


def parse(source):
    """Return the syntax tree and the first line that could not be read, if any.

    After a syntax error the lines before the broken statement are still read.
    """
    if LONG.search(source):
        raise MemoryError
    with warnings.catch_warnings():
        # A warning would print part of the scanned file.
        warnings.simplefilter("ignore")
        try:
            return ast.parse(source), None
        except (SyntaxError, ValueError) as error:
            line = getattr(error, "lineno", None) or 1
            if "must be parenthesized" in str(error):
                source = UNBRACKETED.sub(rb"\1(\2)", source)
                try:
                    return ast.parse(source), None
                except (SyntaxError, ValueError) as error:
                    line = getattr(error, "lineno", None) or 1
        lines = source.split(b"\n")
        for _ in range(3):
            line = min(line, len(lines))
            while line > 1 and (
                not lines[line - 1].strip() or lines[line - 1][:1] in b" \t)]}#@"
            ):
                line -= 1
            try:
                return ast.parse(b"\n".join(lines[: line - 1])), line
            except (SyntaxError, ValueError) as error:
                line = min(line - 1, getattr(error, "lineno", None) or 1)
            if line < 2:
                break
    return ast.Module([], []), 1


# Rules. Each function reads one call. Names are the full names of the library.


def _security(asked):
    """False if the call says that the hash is not for security."""
    value = asked.value(name="usedforsecurity")
    return not (isinstance(value, Lit) and value.value is False)


def _hashed(asked, algorithm):
    if algorithm in ("MD5", "SHA-1") and not _security(asked):
        algorithm += ", not for security"
    asked.report(algorithm)
    return Thing("hashlib.hash", algorithm)


def _hashlib(algorithm):
    return lambda asked: _hashed(asked, algorithm)


def _new_hash(index):
    def rule(asked):
        for algorithm in asked.hashes(index, "name") or [UNKNOWN]:
            _hashed(asked, algorithm)
        return Thing("hashlib.hash")

    return rule


def _file_digest(asked):
    for algorithm in asked.hashes(1, "digest") or [UNKNOWN]:
        asked.report(algorithm)


def copied(asked):
    return asked.flow.duplicate(asked.value(0), asked.node, asked.named)


def takes_hash(algorithm, *places):
    """HMAC and key derivation. The hash function inside is part of them."""

    def rule(asked):
        hashed = [h for index, name in places for h in asked.hashes(index, name)]
        if algorithm == "HMAC":
            asked.mac(algorithm, hashed)
        else:
            asked.report(algorithm)

    return rule


def _tls(asked, values, lowest=False):
    """Protocol versions that a call or setting names."""
    for name in asked.names(values):
        if not name.startswith(("TLS", "SSL")):
            continue
        if catalog.ALGORITHMS[name][0]:
            more = lowest and name != "TLS 1.1"
            asked.report(name, note=catalog.NEWER_TOO if more else None)
        else:
            _default(asked)


def _default(asked):
    """The library chooses the key exchange, so the result depends on its version."""
    asked.hint("TLS settings of the library", DEFAULT)
    return Thing("ssl.SSLContext")


def _context(asked):
    if asked.names(asked.value(0, "protocol")):
        _tls(asked, asked.value(0, "protocol"))
    else:
        _default(asked)
    return Thing("ssl.SSLContext")


def _wrap_socket(asked):
    _tls(asked, asked.value(None, "ssl_version"))
    for text in asked.texts(asked.value(None, "ciphers")):
        for named in catalog.suites(text):
            asked.found(named)


def _setting(asked):
    asked.api = f"ssl.SSLContext.{asked.api.rpartition('.')[2]}"
    _tls(asked, asked.value(0), asked.api.endswith(".minimum_version"))


def _ciphers(asked):
    asked.api = "ssl.SSLContext.set_ciphers"
    for text in asked.texts(asked.value(0)):
        for named in catalog.suites(text):
            asked.found(named)


def _groups(asked):
    asked.api = f"ssl.SSLContext.{asked.api.rpartition('.')[2]}"
    unclear = [Named(UNKNOWN, EXCHANGE)] if asked.owner else []
    for text in asked.texts(asked.value(0)):
        for named in catalog.groups(text) or unclear:
            asked.found(named)


PYCA = "cryptography.hazmat.primitives"
ASYMMETRIC = f"{PYCA}.asymmetric"
PYCA_KEY = "cryptography.key"
CLASSES = {
    "RSA": f"{ASYMMETRIC}.rsa.RSAPrivateKey",
    "DSA": f"{ASYMMETRIC}.dsa.DSAPrivateKey",
    "DH": f"{ASYMMETRIC}.dh.DHPrivateKey",
    "ECDSA": f"{ASYMMETRIC}.ec.EllipticCurvePrivateKey",
    "ECDH": f"{ASYMMETRIC}.ec.EllipticCurvePrivateKey",
    "EC": f"{ASYMMETRIC}.ec.EllipticCurvePrivateKey",
    "Ed25519": f"{ASYMMETRIC}.ed25519.Ed25519PrivateKey",
    "Ed448": f"{ASYMMETRIC}.ed448.Ed448PrivateKey",
    "X25519": f"{ASYMMETRIC}.x25519.X25519PrivateKey",
    "X448": f"{ASYMMETRIC}.x448.X448PrivateKey",
}


def used_for(thing, purpose):
    """Tell the call that made a key what the key is used for."""
    for use in thing.uses if isinstance(thing, Thing) else ():
        use.purposes.add(purpose)


def settled(asked, thing, purpose):
    """True if the call that made this key is already reported with its algorithm."""
    used_for(thing, purpose)
    return isinstance(thing, Thing) and bool(thing.algorithm) and asked.near(thing)


def _weak(asked, hashed, purpose):
    """A weak hash chosen for a known key is a result of its own."""
    for name in dict.fromkeys(hashed):
        if name in catalog.WEAK_HASHES:
            asked.report(name, purpose)


def _things(asked, kind):
    values = [*asked.args, *asked.named.values()]
    return [
        o for v in values for o in options(v) if isinstance(o, Thing) and o.kind == kind
    ]


def _pyca_key(purpose, verb):
    """sign, verify, encrypt, decrypt and exchange on a key object."""

    def rule(asked):
        owner = asked.owner if isinstance(asked.owner, Thing) else None
        schemes = _things(asked, "cryptography.scheme")
        algorithm = schemes[0].algorithm if schemes else None
        if owner is None and algorithm is None:
            return None
        hashed = [h for scheme in schemes for h in scheme.data.get("hashes", ())]
        for value in _things(asked, "cryptography.hash"):
            hashed += asked.names(value)
        if purpose != SIGNATURE:
            hashed = []
        known = bool(owner) and settled(asked, owner, purpose)
        algorithm = algorithm or (owner.algorithm if owner else None) or UNKNOWN
        if known and owner.algorithm == UNKNOWN != algorithm:
            # This call shows what an earlier one with the same key left open.
            owner.algorithm = algorithm
            for use in owner.uses:
                use.algorithm, use.note = algorithm, catalog.note(algorithm, purpose)
        asked.api = f"{CLASSES.get(algorithm, PYCA_KEY)}.{verb}"
        if known:
            _weak(asked, hashed, purpose)
            return None
        use = asked.signed(algorithm, purpose, hashed)
        if owner:
            # Later calls on this key belong to the same result.
            owner.algorithm = algorithm
            owner.uses = (*owner.uses, use) if owner.uses else (use,)
        return None

    return rule


def _scheme(algorithm, *places):
    """padding.PSS, ec.ECDSA and similar objects that go into a key's method."""

    def rule(asked):
        hashed = [h for index, name in places for h in asked.hashes(index, name)]
        return Thing("cryptography.scheme", algorithm, data={"hashes": hashed})

    return rule


def _curve_key(index):
    def rule(asked):
        names = asked.names(asked.value(index, "curve"))
        use = asked.report("EC", curve=next(iter(names), None))
        return Thing(PYCA_KEY, "EC", (use,))

    return rule


def _loaded(asked):
    """A key from a file or variable. Its later use may show the algorithm."""
    asked.hint("key of a type that is not visible", LOADED_KEY)
    return Thing(PYCA_KEY)


def _same_key(asked):
    return asked.owner


def _digest_object(algorithm):
    def rule(asked):
        use = asked.found(Named(algorithm), loose=True)
        return Thing("cryptography.hash", algorithm, (use,))

    return rule


def _hash_context(asked):
    for algorithm in asked.hashes(0, "algorithm") or [UNKNOWN]:
        asked.report(algorithm)


def _signed_certificate(asked):
    """A certificate or request is signed. The key decides the algorithm."""
    keys = [k for k in options(asked.value(0, "private_key")) if isinstance(k, Thing)]
    algorithm = keys[0].algorithm if keys else None
    for owner in keys:
        used_for(owner, CERTIFICATE)
    algorithm = "ECDSA" if algorithm == "EC" else algorithm or UNKNOWN
    asked.signed(algorithm, CERTIFICATE, asked.hashes(1, "algorithm"))


def _kem_key(family):
    def rule(asked):
        named = catalog.post_quantum(family)
        return Thing(PYCA_KEY, named.algorithm, (asked.found(named),))

    return rule


def _encapsulate(asked):
    asked.api = f"{ASYMMETRIC}.mlkem public key encapsulate"
    if not settled(asked, asked.owner, EXCHANGE):
        asked.report("ML-KEM", EXCHANGE)


def _decapsulate(asked):
    asked.api = f"{ASYMMETRIC}.mlkem private key decapsulate"
    if not settled(asked, asked.owner, EXCHANGE):
        asked.report("ML-KEM", EXCHANGE)


def _jose(index, name, default=None):
    """Algorithm names of JSON Web Tokens, as one name or a list."""

    def rule(asked):
        value = asked.value(index, name)
        if value is None:
            value = asked.option("alg")[0] or asked.option("alg", None)[0]
        found = [catalog.jose(text) for text in asked.texts(value)]
        found = catalog.distinct([item for item in found if item])
        if not found and not asked.given(index, name):
            found = [default] if default else []
        elif not found:
            found = [Named(UNKNOWN, SIGNATURE)]
        for named in found:
            asked.found(named)

    return rule


def _jwk(asked):
    """jwcrypto: JWK.generate(kty="RSA", size=2048) or crv="P-256"."""
    for text in asked.texts(asked.value(0, "kty")):
        named = catalog.key(text)
        crv = next(iter(asked.texts(asked.value(None, "crv"))), "")
        special = catalog.key(crv)
        if special:
            asked.found(special)
        elif named:
            asked.report(
                named.algorithm,
                key_bits=asked.number(asked.value(None, "size")),
                curve=catalog.curve(crv),
            )


def _curve_text(kind, index, name):
    """A key made for a curve that is given as text or as an object."""

    def rule(asked):
        value = asked.value(index, name)
        texts = asked.texts(value)
        special = next((k for t in texts if (k := catalog.key(t))), None)
        if special:
            return Thing(kind, special.algorithm, (asked.found(special),))
        curves = [c for t in texts if (c := catalog.curve(t))] + asked.names(value)
        use = asked.report("EC", curve=next(iter(curves), None))
        return Thing(kind, "EC", (use,))

    return rule


def _with_key(purpose, default):
    """PyCryptodome objects that take a key as their first argument."""

    def rule(asked):
        for index, name in ((1, "hashAlgo"), (1, "mask_func")):
            asked.hashes(index, name)
        owners = options(asked.value(0, "rsa_key")) + options(asked.value(None, "key"))
        if not any([settled(asked, owner, purpose) for owner in owners]):
            asked.report(default or UNKNOWN, purpose)

    return rule


def _rsa_pair(asked):
    use = asked.report("RSA", key_bits=asked.number(asked.value(0, "nbits")))
    return Seq([Thing("rsa.key", "RSA", (use,)), Thing("rsa.key", "RSA", (use,))])


def _rsa_package(purpose, hashed=None):
    def rule(asked):
        owners = [o for value in asked.args for o in options(value)]
        weak = asked.hashes(*hashed) if hashed else []
        if any([settled(asked, owner, purpose) for owner in owners]):
            _weak(asked, weak, purpose)
        else:
            asked.signed("RSA", purpose, weak)

    return rule


def _named_key(index, name, thing, bits=(None, None)):
    """A key whose kind is given as text or as a known constant."""

    def rule(asked):
        value = asked.value(index, name)
        known = [
            k for t in asked.texts(value) if (k := catalog.ssh_key(t) or catalog.key(t))
        ]
        known += [Named(name) for name in asked.names(value)]
        use = None
        for named in known or [Named(UNKNOWN)]:
            size = asked.number(asked.value(*bits))
            more = {"key_bits": size} if size else {}
            use = asked.found(named._replace(parameters=dict(named.parameters) | more))
        return Thing(thing, use.algorithm, (use,))

    return rule


def _openssl_key(asked):
    known = asked.names(asked.value(0, "type"))
    size = asked.number(asked.value(1, "bits"))
    for algorithm in known or [UNKNOWN]:
        use = asked.report(algorithm, key_bits=size)
        if isinstance(asked.owner, Thing):
            asked.owner.algorithm = use.algorithm
            asked.owner.uses = (use,)


def _openssl_certificate(asked):
    keys = [k for k in options(asked.value(0, "pkey")) if isinstance(k, Thing)]
    for owner in keys:
        used_for(owner, CERTIFICATE)
    algorithm = keys[0].algorithm if keys else None
    asked.signed(algorithm or UNKNOWN, CERTIFICATE, asked.hashes(1, "digest"))


def _ecdsa(index):
    def rule(asked):
        curves = asked.names(asked.value(index, "curve"))
        asked.report("ECDSA", SIGNATURE, curve=next(iter(curves), None))

    return rule


def _oqs(purpose):
    def rule(asked):
        texts = asked.texts(asked.value(0, "alg_name"))
        known = [k for t in texts if (k := catalog.post_quantum(t))]
        for named in known or [Named(UNKNOWN, purpose)]:
            asked.found(named)

    return rule


def _getattr(asked):
    names, found, flow = asked.value(1), [], asked.flow
    for base in options(asked.value(0)):
        if isinstance(base, Ref) and flow.rules.library(base.name):
            flow.cut(names)
        for name in options(names):
            if isinstance(name, Lit) and isinstance(name.value, str):
                flow.mentioned.pop(id(name), None)
                found.append(flow._field(base, name.value, asked.node))
    value = merged(*found)
    if isinstance(value, Many) and isinstance(names, Many) and names.picked:
        return replace(value, picked=True)
    return value


def _entries(asked):
    rows = asked.owner.values.items()
    asked.flow.steps += len(rows)
    if asked.api == "dict.values":
        return Seq([value for _, (value, _) in rows])
    if asked.api == "dict.keys":
        return Seq([Lit(name) for name, _ in rows])
    return Seq([Seq([Lit(name), value]) for name, (value, _) in rows])


def _module(asked):
    texts = asked.texts(asked.value(0))
    return Ref(RULES.proper(texts[0])) if texts else None


def _program(asked):
    """A started program. Only the openssl program is told, and only as a hint."""
    words = " ".join(asked.texts(asked.value(0, "args"))[:1]).split()
    if words and words[0].rpartition("/")[2] in ("openssl", "openssl.exe"):
        asked.hint("openssl", PROGRAM)


def _hybrid_key(asked):
    """A named hybrid made of two keys. A key is a result only if it is used alone too."""
    name = re.sub("(?:Private|Public)Key$", "", asked.api.rpartition(".")[2])
    use = asked.found(catalog.post_quantum(name))
    for part in [o for value in asked.args for o in options(value)]:
        for inner in part.uses if isinstance(part, Thing) else ():
            inner.absorbed = False
            if not inner.purposes:
                asked.absorb(inner, True)
    return Thing(PYCA_KEY, use.algorithm, (use,))


def _hpke(asked):
    for name in asked.names(asked.value(0, "kem")) or [UNKNOWN]:
        curve = name if name in catalog.CURVES else None
        asked.report("ECDH" if curve else name, EXCHANGE, curve=curve)


CIPHER_CLASSES = {
    "TripleDES": "3DES",
    "ARC4": "RC4",
    "RC2": "RC2",
    "Blowfish": "Blowfish",
    "CAST5": "CAST5",
    "IDEA": "IDEA",
    "SEED": "SEED",
    "SM4": "SM4",
    "Camellia": "Camellia",
    "AES": "AES",
    "AES128": "AES",
    "AES256": "AES",
    "ChaCha20": "ChaCha20",
}
AEAD = {
    **dict.fromkeys(("AESGCM", "AESCCM", "AESSIV", "AESOCB3", "AESGCMSIV"), "AES"),
    "ChaCha20Poly1305": "ChaCha20",
}
PYCA_HASHES = {
    "MD5": "MD5",
    "SHA1": "SHA-1",
    **dict.fromkeys(
        ("SHA224", "SHA256", "SHA384", "SHA512", "SHA512_224", "SHA512_256"), "SHA-2"
    ),
    **dict.fromkeys(
        ("SHA3_224", "SHA3_256", "SHA3_384", "SHA3_512", "SHAKE128", "SHAKE256"),
        "SHA-3",
    ),
    "BLAKE2b": "BLAKE2",
    "BLAKE2s": "BLAKE2",
    "SM3": "SM3",
}
PYCA_CURVES = {
    **{f"SECP{n}R1": f"P-{n}" for n in (192, 224, 256, 384, 521)},
    "SECP256K1": "secp256k1",
    **{f"BrainpoolP{n}R1": f"brainpoolP{n}r1" for n in (256, 384, 512)},
}
HASHLIB = {
    "md5": "MD5",
    "sha1": "SHA-1",
    **dict.fromkeys(("sha224", "sha256", "sha384", "sha512"), "SHA-2"),
    **dict.fromkeys(
        ("sha3_224", "sha3_256", "sha3_384", "sha3_512", "shake_128", "shake_256"),
        "SHA-3",
    ),
    **dict.fromkeys(("blake2b", "blake2s"), "BLAKE2"),
}
PYCRYPTODOME = {
    **{
        f"Crypto.Cipher.{name}.new": algorithm
        for name, algorithm in (
            ("DES", "DES"),
            ("DES3", "3DES"),
            ("ARC2", "RC2"),
            ("ARC4", "RC4"),
            ("Blowfish", "Blowfish"),
            ("CAST", "CAST5"),
            ("AES", "AES"),
            ("ChaCha20", "ChaCha20"),
            ("ChaCha20_Poly1305", "ChaCha20"),
            ("Salsa20", "Salsa20"),
        )
    },
    **{
        f"Crypto.Hash.{name}.new": algorithm
        for name, algorithm in (
            ("MD2", "MD2"),
            ("MD4", "MD4"),
            ("MD5", "MD5"),
            ("SHA", "SHA-1"),
            ("SHA1", "SHA-1"),
            *((f"SHA{n}", "SHA-2") for n in (224, 256, 384, 512)),
            *((f"SHA3_{n}", "SHA-3") for n in (224, 256, 384, 512)),
            ("RIPEMD160", "RIPEMD-160"),
            ("BLAKE2b", "BLAKE2"),
            ("BLAKE2s", "BLAKE2"),
        )
    },
    "Crypto.Hash.CMAC.new": "CMAC",
    "Crypto.Protocol.KDF.scrypt": "scrypt",
    "Crypto.Protocol.KDF.bcrypt": "bcrypt",
}
HPKE = {
    "MLKEM768_X25519": "MLKEM768-X25519",
    "MLKEM1024_P384": "MLKEM1024-P384",
    **dict.fromkeys(("MLKEM768", "MLKEM1024"), "ML-KEM"),
    **{f"P{n}": f"P-{n}" for n in (256, 384, 521)},
    "X25519": "X25519",
}
KEM_SIZES = ("768", "1024")
DSA_SIZES = ("44", "65", "87")

CALLS = {
    "builtins.getattr": _getattr,
    **dict.fromkeys(
        ("copy.copy", "copy.deepcopy", "copy.replace", "dataclasses.replace"), copied
    ),
    "functools.partial": bound,
    **{f"dict.{name}": _entries for name in ("keys", "values", "items")},
    "importlib.import_module": _module,
    "builtins.__import__": _module,
    **{
        f"subprocess.{name}": _program
        for name in ("run", "Popen", "call", "check_call", "check_output")
    },
    "os.system": _program,
    "os.popen": _program,
    # Standard library
    **{f"hashlib.{name}": _hashlib(a) for name, a in HASHLIB.items()},
    "hashlib.new": _new_hash(0),
    "hashlib.file_digest": _file_digest,
    "hashlib.pbkdf2_hmac": takes_hash("PBKDF2", (0, "hash_name")),
    "hashlib.scrypt": fixed("scrypt"),
    "hmac.new": takes_hash("HMAC", (2, "digestmod")),
    "hmac.HMAC": takes_hash("HMAC", (2, "digestmod")),
    "hmac.digest": takes_hash("HMAC", (2, "digest")),
    "ssl.SSLContext": _context,
    "ssl.create_default_context": _default,
    "ssl._create_unverified_context": _default,
    "ssl._create_stdlib_context": _default,
    "ssl.wrap_socket": _wrap_socket,
    "ssl.get_server_certificate": _wrap_socket,
    "ssl.SSLContext.minimum_version": _setting,
    "ssl.SSLContext.maximum_version": _setting,
    "ssl.SSLContext.set_ciphers": _ciphers,
    "ssl.SSLContext.set_cipher_list": _ciphers,
    "ssl.SSLContext.set_ecdh_curve": _groups,
    "ssl.SSLContext.set_groups": _groups,
    # cryptography
    f"{ASYMMETRIC}.rsa.generate_private_key": key(
        "RSA", PYCA_KEY, bits=1, name="key_size"
    ),
    **{
        f"{ASYMMETRIC}.rsa.{name}": fixed("RSA", thing=PYCA_KEY)
        for name in ("RSAPublicNumbers", "RSAPrivateNumbers")
    },
    f"{ASYMMETRIC}.dsa.generate_private_key": key(
        "DSA", PYCA_KEY, bits=0, name="key_size"
    ),
    f"{ASYMMETRIC}.dsa.generate_parameters": key(
        "DSA", PYCA_KEY, bits=0, name="key_size"
    ),
    f"{ASYMMETRIC}.dh.generate_parameters": key(
        "DH", PYCA_KEY, bits=1, name="key_size"
    ),
    f"{ASYMMETRIC}.dh.DHParameterNumbers": fixed("DH", thing=PYCA_KEY),
    f"{ASYMMETRIC}.ec.generate_private_key": _curve_key(0),
    f"{ASYMMETRIC}.ec.derive_private_key": _curve_key(1),
    **{
        f"{ASYMMETRIC}.{module}.{proper}{half}Key.{maker}": fixed(
            proper, thing=PYCA_KEY
        )
        for module, proper in (
            ("ed25519", "Ed25519"),
            ("ed448", "Ed448"),
            ("x25519", "X25519"),
            ("x448", "X448"),
        )
        for half, maker in (
            ("Private", "generate"),
            ("Private", "from_private_bytes"),
            ("Public", "from_public_bytes"),
        )
    },
    **{
        f"{ASYMMETRIC}.mlkem.MLKEM{size}{half}Key.{maker}": _kem_key(f"ML-KEM-{size}")
        for size in KEM_SIZES
        for half, maker in (
            ("Private", "generate"),
            ("Private", "from_seed_bytes"),
            ("Public", "from_public_bytes"),
        )
    },
    **{
        f"{ASYMMETRIC}.mldsa.MLDSA{size}{half}Key.{maker}": _kem_key(f"ML-DSA-{size}")
        for size in DSA_SIZES
        for half, maker in (
            ("Private", "generate"),
            ("Private", "from_seed_bytes"),
            ("Public", "from_public_bytes"),
        )
    },
    **{
        f"{PYCA}.hpke.{name}{half}Key": _hybrid_key
        for name in ("MLKEM768X25519", "MLKEM1024P384")
        for half in ("Private", "Public")
    },
    f"{PYCA}.hpke.Suite": _hpke,
    f"{ASYMMETRIC}.padding.PSS": _scheme("RSA"),
    f"{ASYMMETRIC}.padding.PKCS1v15": _scheme("RSA"),
    f"{ASYMMETRIC}.padding.OAEP": _scheme("RSA", (0, "mgf"), (1, "algorithm")),
    f"{ASYMMETRIC}.padding.MGF1": _scheme("RSA", (0, "algorithm")),
    f"{ASYMMETRIC}.ec.ECDSA": _scheme("ECDSA", (0, "signature_algorithm")),
    f"{ASYMMETRIC}.ec.ECDH": _scheme("ECDH"),
    **{
        f"{ASYMMETRIC}.ec.{name}": result("cryptography.curve", known)
        for name, known in PYCA_CURVES.items()
    },
    **{
        f"{PYCA}.serialization.{name}": _loaded
        for name in (
            "load_pem_private_key",
            "load_der_private_key",
            "load_ssh_private_key",
            "load_pem_public_key",
            "load_der_public_key",
            "load_ssh_public_key",
        )
    },
    f"{PYCA_KEY}.sign": _pyca_key(SIGNATURE, "sign"),
    f"{PYCA_KEY}.verify": _pyca_key(SIGNATURE, "verify"),
    f"{PYCA_KEY}.encrypt": _pyca_key(EXCHANGE, "encrypt"),
    f"{PYCA_KEY}.decrypt": _pyca_key(EXCHANGE, "decrypt"),
    f"{PYCA_KEY}.exchange": _pyca_key(EXCHANGE, "exchange"),
    f"{PYCA_KEY}.encapsulate": _encapsulate,
    f"{PYCA_KEY}.decapsulate": _decapsulate,
    f"{PYCA_KEY}.public_key": _same_key,
    f"{PYCA_KEY}.generate_private_key": _same_key,
    f"{PYCA_KEY}.parameters": _same_key,
    f"{PYCA_KEY}.private_key": _same_key,
    **{f"{PYCA}.hashes.{n}": _digest_object(a) for n, a in PYCA_HASHES.items()},
    f"{PYCA}.hashes.Hash": _hash_context,
    f"{PYCA}.hmac.HMAC": takes_hash("HMAC", (1, "algorithm")),
    f"{PYCA}.cmac.CMAC": fixed("CMAC"),
    **{
        f"{PYCA}.kdf.{name}": takes_hash(algorithm, (0, "algorithm"))
        for name, algorithm in (
            ("pbkdf2.PBKDF2HMAC", "PBKDF2"),
            ("hkdf.HKDF", "HKDF"),
            ("hkdf.HKDFExpand", "HKDF"),
            ("concatkdf.ConcatKDFHash", "Key derivation"),
            ("concatkdf.ConcatKDFHMAC", "Key derivation"),
            ("x963kdf.X963KDF", "Key derivation"),
            ("scrypt.Scrypt", "scrypt"),
            ("argon2.Argon2id", "Argon2"),
        )
    },
    **{
        f"{PYCA}.ciphers.algorithms.{name}": fixed(algorithm)
        for name, algorithm in CIPHER_CLASSES.items()
    },
    **{f"{PYCA}.ciphers.aead.{n}": fixed(a) for n, a in AEAD.items()},
    "cryptography.fernet.Fernet": fixed("Fernet"),
    "cryptography.fernet.MultiFernet": fixed("Fernet"),
    "cryptography.x509.CertificateBuilder": result("cryptography.x509.Builder"),
    "cryptography.x509.CertificateSigningRequestBuilder": result(
        "cryptography.x509.Builder"
    ),
    "cryptography.x509.CertificateRevocationListBuilder": result(
        "cryptography.x509.Builder"
    ),
    "cryptography.x509.Builder.sign": _signed_certificate,
    # PyCryptodome and PyCrypto
    **{name: fixed(algorithm) for name, algorithm in PYCRYPTODOME.items()},
    "Crypto.Hash.HMAC.new": takes_hash("HMAC", (2, "digestmod")),
    "Crypto.Protocol.KDF.PBKDF2": takes_hash("PBKDF2", (5, "hmac_hash_module")),
    "Crypto.Protocol.KDF.HKDF": takes_hash("HKDF", (3, "hashmod")),
    "Crypto.PublicKey.RSA.generate": key("RSA", "Crypto.key", bits=0, name="bits"),
    **{
        f"Crypto.PublicKey.RSA.{name}": fixed("RSA", thing="Crypto.key")
        for name in ("import_key", "importKey", "construct")
    },
    "Crypto.PublicKey.DSA.generate": key("DSA", "Crypto.key", bits=0, name="bits"),
    "Crypto.PublicKey.DSA.import_key": fixed("DSA", thing="Crypto.key"),
    "Crypto.PublicKey.DSA.construct": fixed("DSA", thing="Crypto.key"),
    "Crypto.PublicKey.ElGamal.generate": key("ElGamal", "Crypto.key", bits=0),
    "Crypto.PublicKey.ECC.generate": _curve_text("Crypto.key", None, "curve"),
    "Crypto.PublicKey.ECC.construct": _curve_text("Crypto.key", None, "curve"),
    "Crypto.PublicKey.ECC.import_key": fixed("EC", thing="Crypto.key"),
    **{
        f"Crypto.key.{name}": _same_key
        for name in ("public_key", "publickey", "has_private")
    },
    "Crypto.Cipher.PKCS1_OAEP.new": _with_key(EXCHANGE, "RSA"),
    "Crypto.Cipher.PKCS1_v1_5.new": _with_key(EXCHANGE, "RSA"),
    "Crypto.Signature.pkcs1_15.new": _with_key(SIGNATURE, "RSA"),
    "Crypto.Signature.PKCS1_v1_5.new": _with_key(SIGNATURE, "RSA"),
    "Crypto.Signature.pss.new": _with_key(SIGNATURE, "RSA"),
    "Crypto.Signature.PKCS1_PSS.new": _with_key(SIGNATURE, "RSA"),
    "Crypto.Signature.DSS.new": _with_key(SIGNATURE, None),
    "Crypto.Signature.eddsa.new": _with_key(SIGNATURE, "EdDSA"),
    "Crypto.Protocol.DH.key_agreement": fixed("ECDH", EXCHANGE),
    # JSON Web Tokens
    "jwt.encode": _jose(2, "algorithm", Named("HMAC")),
    "jwt.decode": _jose(2, "algorithms"),
    "jose.jwt.encode": _jose(2, "algorithm", Named("HMAC")),
    "jose.jwt.decode": _jose(2, "algorithms"),
    "jose.jws.sign": _jose(3, "algorithm", Named("HMAC")),
    "jose.jws.verify": _jose(2, "algorithms"),
    "jose.jwe.encrypt": _jose(3, "algorithm", Named("AES")),
    "authlib.jose.jwt.encode": _jose(None, "alg"),
    "authlib.jose.JsonWebSignature": _jose(0, "algorithms"),
    "authlib.jose.JsonWebToken": _jose(0, "algorithms"),
    "jwcrypto.jwk.JWK.generate": _jwk,
    "jwcrypto.jwk.JWK": _jwk,
    "jwcrypto.jwt.JWT": _jose(None, "alg"),
    # Other packages
    "rsa.newkeys": _rsa_pair,
    "rsa.encrypt": _rsa_package(EXCHANGE),
    "rsa.decrypt": _rsa_package(EXCHANGE),
    "rsa.sign": _rsa_package(SIGNATURE, (2, "hash_method")),
    "rsa.verify": _rsa_package(SIGNATURE),
    **{
        f"rsa.{half}.{maker}": fixed("RSA", thing="rsa.key")
        for half in ("PublicKey", "PrivateKey")
        for maker in ("load_pkcs1", "load_pkcs1_openssl_pem")
    },
    "ecdsa.SigningKey.generate": _ecdsa(0),
    "ecdsa.SigningKey.from_pem": fixed("ECDSA", SIGNATURE),
    "ecdsa.SigningKey.from_string": _ecdsa(1),
    "ecdsa.SigningKey.from_secret_exponent": _ecdsa(1),
    "ecdsa.VerifyingKey.from_pem": fixed("ECDSA", SIGNATURE),
    "ecdsa.VerifyingKey.from_string": _ecdsa(1),
    "ecdsa.ECDH": fixed("ECDH", EXCHANGE),
    "nacl.public.PrivateKey.generate": fixed("X25519", EXCHANGE),
    "nacl.public.PrivateKey": fixed("X25519", EXCHANGE),
    "nacl.public.Box": fixed("X25519", EXCHANGE),
    "nacl.public.SealedBox": fixed("X25519", EXCHANGE),
    "nacl.signing.SigningKey.generate": fixed("Ed25519", SIGNATURE),
    "nacl.signing.SigningKey": fixed("Ed25519", SIGNATURE),
    "nacl.signing.VerifyKey": fixed("Ed25519", SIGNATURE),
    "nacl.secret.SecretBox": fixed("Salsa20"),
    "paramiko.RSAKey.generate": key(
        "RSA", "paramiko.key", bits=0, name="bits", purpose=SIGNATURE
    ),
    "paramiko.DSSKey.generate": key("DSA", "paramiko.key", bits=0, name="bits"),
    "paramiko.ECDSAKey.generate": fixed("ECDSA", thing="paramiko.key"),
    **{
        f"paramiko.{name}{maker}": fixed(algorithm, SIGNATURE, thing="paramiko.key")
        for name, algorithm in (
            ("RSAKey", "RSA"),
            ("DSSKey", "DSA"),
            ("ECDSAKey", "ECDSA"),
            ("Ed25519Key", "Ed25519"),
        )
        for maker in ("", ".from_private_key", ".from_private_key_file")
    },
    "asyncssh.generate_private_key": _named_key(
        0, "alg_name", "asyncssh.key", (None, "key_size")
    ),
    "OpenSSL.crypto.PKey": result("OpenSSL.crypto.PKey"),
    "OpenSSL.crypto.PKey.generate_key": _openssl_key,
    "OpenSSL.crypto.X509": result("OpenSSL.crypto.X509"),
    "OpenSSL.crypto.X509.sign": _openssl_certificate,
    "OpenSSL.crypto.X509Req": result("OpenSSL.crypto.X509"),
    "OpenSSL.SSL.Context": _context,
    "M2Crypto.RSA.gen_key": key("RSA", "M2Crypto.key", bits=0, name="bits"),
    "M2Crypto.RSA.load_key": fixed("RSA"),
    "oqs.KeyEncapsulation": _oqs(EXCHANGE),
    "oqs.Signature": _oqs(SIGNATURE),
    "oqs.StatefulSignature": _oqs(SIGNATURE),
    "bcrypt.hashpw": fixed("bcrypt"),
    "bcrypt.checkpw": fixed("bcrypt"),
    "argon2.PasswordHasher": fixed("Argon2"),
    "argon2.low_level.hash_secret": fixed("Argon2"),
}


VERSIONS = {
    "ssl.PROTOCOL_SSLv2": "SSL 2.0",
    "ssl.PROTOCOL_SSLv3": "SSL 3.0",
    "ssl.PROTOCOL_TLSv1": "TLS 1.0",
    "ssl.PROTOCOL_TLSv1_1": "TLS 1.1",
    "ssl.PROTOCOL_TLSv1_2": "TLS 1.2",
    "ssl.TLSVersion.SSLv3": "SSL 3.0",
    "ssl.TLSVersion.TLSv1": "TLS 1.0",
    "ssl.TLSVersion.TLSv1_1": "TLS 1.1",
    "ssl.TLSVersion.TLSv1_2": "TLS 1.2",
    "ssl.TLSVersion.TLSv1_3": "TLS 1.3",
    "OpenSSL.SSL.SSLv2_METHOD": "SSL 2.0",
    "OpenSSL.SSL.SSLv3_METHOD": "SSL 3.0",
    "OpenSSL.SSL.TLSv1_METHOD": "TLS 1.0",
    "OpenSSL.SSL.TLSv1_1_METHOD": "TLS 1.1",
    "OpenSSL.SSL.TLSv1_2_METHOD": "TLS 1.2",
}
NAMES = {
    **VERSIONS,
    **{f"hashlib.{name}": algorithm for name, algorithm in HASHLIB.items()},
    **{f"{PYCA}.hashes.{name}": a for name, a in PYCA_HASHES.items()},
    **{f"{ASYMMETRIC}.ec.{name}": curve for name, curve in PYCA_CURVES.items()},
    **{
        name.removesuffix(".new"): algorithm
        for name, algorithm in PYCRYPTODOME.items()
        if ".Hash." in name
    },
    **{f"{PYCA}.hpke.KEM.{name}": known for name, known in HPKE.items()},
    "ecdsa.NIST192p": "P-192",
    "ecdsa.NIST224p": "P-224",
    "ecdsa.NIST256p": "P-256",
    "ecdsa.NIST384p": "P-384",
    "ecdsa.NIST521p": "P-521",
    "ecdsa.SECP256k1": "secp256k1",
    "OpenSSL.crypto.TYPE_RSA": "RSA",
    "OpenSSL.crypto.TYPE_DSA": "DSA",
}
TLS_METHODS = {
    "set_ciphers": _ciphers,
    "set_cipher_list": _ciphers,
    "set_groups": _groups,
    "set_ecdh_curve": _groups,
}
METHODS = {
    **{
        verb: CALLS[f"{PYCA_KEY}.{verb}"]
        for verb in ("sign", "verify", "encrypt", "decrypt", "exchange")
    },
    **TLS_METHODS,
}
TYPES = {
    "ssl.SSLContext": ("ssl.SSLContext", None),
    "OpenSSL.SSL.Context": ("ssl.SSLContext", None),
    "Crypto.PublicKey.RSA.RsaKey": ("Crypto.key", "RSA"),
    **{
        f"{ASYMMETRIC}.{module}.{name}{half}Key": (PYCA_KEY, algorithm)
        for module, name, algorithm in (
            ("rsa", "RSA", "RSA"),
            ("dsa", "DSA", "DSA"),
            ("dh", "DH", "DH"),
            ("ec", "EllipticCurve", "EC"),
            ("ed25519", "Ed25519", "Ed25519"),
            ("ed448", "Ed448", "Ed448"),
            ("x25519", "X25519", "X25519"),
            ("x448", "X448", "X448"),
            *(("mlkem", f"MLKEM{size}", "ML-KEM") for size in KEM_SIZES),
            *(("mldsa", f"MLDSA{size}", "ML-DSA") for size in DSA_SIZES),
        )
        for half in ("Private", "Public")
    },
    **{
        f"{ASYMMETRIC}.types.{name}Types": (PYCA_KEY, None)
        for name in ("PrivateKey", "PublicKey")
    },
}
RULES = Rules(
    calls=CALLS,
    names=NAMES,
    bare={
        **{f"hashlib.{name}": Named(a) for name, a in HASHLIB.items()},
        **{f"{PYCA}.hashes.{name}": Named(a) for name, a in PYCA_HASHES.items()},
        **{
            name: Named(version)
            for name, version in VERSIONS.items()
            if catalog.ALGORITHMS[version][0]
        },
    },
    libraries=(
        *("hashlib", "hmac", "ssl", "cryptography", "Crypto", "jwt", "jose"),
        *("authlib", "jwcrypto", "rsa", "ecdsa", "nacl", "paramiko"),
        *("asyncssh", "OpenSSL", "M2Crypto", "oqs", "bcrypt", "argon2"),
        *("passlib", "gnupg", "pgpy", "tlslite"),
    ),
    methods=METHODS,
    settings={"minimum_version": _setting, "maximum_version": _setting},
    types=TYPES,
    fluent=("cryptography.x509.Builder",),
    builtins={"getattr": "builtins.getattr", "__import__": "builtins.__import__"},
    renamed=(
        ("Cryptodome", "Crypto"),
        ("cryptography.hazmat.decrepit", PYCA),
        ("jwt.api_jwt", "jwt"),
        ("jose.backends", "jose"),
    ),
    explicit_self=True,
    grows={
        "append": (0, False, False),
        "add": (0, False, False),
        "extend": (0, False, True),
        "insert": (1, True, False),
    },
)


# Without one of these words in a file, no rule above can apply.
WORDS = re.compile(
    "|".join(
        sorted(
            {name.partition(".")[0] for name in RULES.libraries}
            | {"Cryptodome", "import_module", "__import__", "openssl"}
            | set(TLS_METHODS)
        )
    ).encode()
)


def _repaired(content):
    """The same text without bytes that Python refuses, so that the rest is read."""
    if any(b"coding" in line for line in content.split(b"\n", 2)[:2]):
        return content
    return content.decode("utf-8", "replace").encode()


def _silent(content):
    """Whether no known library can be named. Python also reads other spellings of a
    name, so this is only certain for plain text without an encoding of its own."""
    return (
        content.isascii()
        and not any(b"coding" in line for line in content.split(b"\n", 2)[:2])
        and not WORDS.search(content)
    )


def wants(path, head):
    return path.endswith(SUFFIXES) or (
        "." not in path.rpartition("/")[2] and SHEBANG.match(head) is not None
    )


class PythonFlow(Flow):
    """What Python does differently: the entries of a dict through its methods."""

    def _field(self, base, name, node):
        if isinstance(base, Rows) and name in ("keys", "values", "items"):
            return Ref(f"dict.{name}", base)
        return super()._field(base, name, node)

    def _import(self, node):
        if node.target[:1] != ".":
            super()._import(node)
        elif self.linker:
            self.linker.imported(self, node)


def read(path, content, start=0):
    """Return the statements of a file, and why part of it was left out, or None."""
    written, content = content, _repaired(content)
    tree, broken = parse(content)
    problem = BROKEN if broken or written != content else None
    return Reader(content, start).many(tree.body), problem


def follow(linker):
    """A Flow through several files, see crypto_project."""
    return PythonFlow(RULES, linker)


def analyze(path, content):
    body, problem = read(path, content)
    if _silent(content):
        return Analysis(LANGUAGE, problem=problem, outline=outline(body, outward=False))
    flow = PythonFlow(RULES)
    uses = flow.run(body)
    return Analysis(
        LANGUAGE,
        uses,
        flow.hints(),
        problem or flow.problem,
        outline(body, outward=False),
        tuple(flow.wanting),
        flow.carried(),
    )
