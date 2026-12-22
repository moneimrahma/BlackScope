"""Predictable random numbers for secrets, and connections that trust everybody, in Java.

read looks at one method after the other. A helper that only makes a random text is
noted, and connect then looks at what those who call it do with the result.
"""

import re
from dataclasses import dataclass, field

from . import weakness_java
from .crypto_flow import Assign, Attr, Branch, Call, Const, Exit, Index, Name, Return
from .weakness import CHECK, FOUND, Step, Weakness
from .weakness_code import children, dotted, walk
from .weakness_java_code import Kind, Made, Method

NAME = "java-settings"
WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
SECRET = frozenset(
    "token password passwd pwd passphrase secret salt nonce otp csrf xsrf credential "
    "credentials jwt captcha totp".split()
)
# Two words that only mean a secret together.
PAIRS = {
    "code": frozenset(
        "verify verification verified auth authorization activation activate reset "
        "confirm confirmation valid validate validation sms mail email phone mobile "
        "login invite recovery check security access captcha".split()
    ),
    "key": frozenset(
        "api access secret private aes crypt encryption app signing".split()
    ),
    "id": frozenset(("session", "sid", "ticket")),
    "pass": frozenset("user temp new random default gen generate".split()),
    "me": frozenset(("remember",)),
    "pin": frozenset("user card new login".split()),
}
# A name such as passwordLength or tokenCount says something about a secret.
ABOUT = frozenset(
    "length len size count index max min num number limit time timeout expire expires "
    "expiration ttl interval type retry retries delay minutes seconds strength policy "
    "tokenizer width height color font image rate bucket name prefix url".split()
)
# Names that say nothing of their own, so that the name of the class counts.
GENERIC = re.compile(
    r"(?:generate|create|make|next|new|build|random|issue)(?:Random|New|Value|String|"
    r"Id|Instance)?"
)
LETTERS = re.compile(
    r"(?i)char|alpha|letter|digit|symbol|str|base|code|seed|number|pool|sour|dict|word|hex"
)
PLAIN_RANDOM = frozenset(("Random", "SplittableRandom"))
TEXTS = re.compile(r"(?:^|\.)RandomStringUtils\.(?:insecure\(\)\.)?(?:random|next)\w*$")
HUTOOL = re.compile(
    r"(?:^|\.)RandomUtil\.random(?:String|Numbers|Int|Long|Char|Number)\w*$"
)
NUMBERS = re.compile(r"(?:^|\.)RandomUtils\.next\w*$")
NEXT = re.compile(r"next[A-Z]\w*|ints|doubles|longs")
TRUSTING = {
    "NoopHostnameVerifier": "hostname",
    "AllowAllHostnameVerifier": "hostname",
    "ALLOW_ALL_HOSTNAME_VERIFIER": "hostname",
    "InsecureTrustManagerFactory": "certificate",
    "TrustAllStrategy": "certificate",
    "TrustAllCerts": None,
}
VERIFIERS = frozenset(
    "setHostnameVerifier setDefaultHostnameVerifier hostnameVerifier "
    "setSSLHostnameVerifier".split()
)
RANDOM = "A secret value is made with random numbers that can be predicted"
MADE = "The random text is made here"
USED = "It is used as a secret here"
CERTIFICATE = (
    "Any certificate is accepted, so anybody on the way can read and change this"
)
HOSTNAME = "The name in the certificate is not compared with the server"
OLD = "Does this version of Commons Lang use SecureRandom here? Older ones do not."
SWITCH = "Is this only switched on for tests or for systems on the same machine?"
PICTURE = "Is this only for a picture that keeps programs away, and not for a sign-in?"
NAMED = (
    "Does this make a secret, such as a token or a key, as the name of its class says?"
)
CONSTANT = re.compile(rb"Random|Trust|Verifier|VERIFIER|ObjectInputStream|forName")
# Object streams of a project that refuse classes, as their names say.
REFUSING = re.compile(
    r"(?i)valid|safe|secur|filter|restrict|look|allow|white|trust|check"
)
LIMITING = frozenset("setObjectInputFilter setInternalObjectInputFilter accept".split())
OBJECTS = "Java objects are made from data that a caller hands over"
BYTES = (
    "Can somebody else set the data that is read here? It can run code of the program."
)
CLASSES = "The name of a class is cut out of a text, and an object of it is made"
NAMES = "Can somebody else set this text? It can then have an object of any class made."
CUT = re.compile(
    r"split|substring\w*|\w*(?:Attribute|AttributeValue|NodeValue|TextContent)|"
    r"readUTF|readLine|nextToken"
)
KNOWING = re.compile(
    r"(?i)isAssignableFrom|asSubclass|startsWith|contains\w*|matches|\w*(?:allow|valid|"
    r"check|verify|permit|trust)\w*"
)


@dataclass(slots=True)
class Facts:
    """spots: (rule, line, column, api, question, note). helpers: {name of a method:
    (line, api, question)} for methods that give back a random text."""

    spots: list = field(default_factory=list)
    helpers: dict = field(default_factory=dict)


def wants(path, head):
    return weakness_java.is_code(path)


def secret(name):
    """Whether a name says that this value has to stay unknown."""
    words = [part.lower() for part in WORD.findall(name[:200])]
    if not words or words[-1] in ABOUT:
        return False
    if SECRET & {*words, *(w.removesuffix("s") for w in words[-1:])}:
        return True
    joined = "".join(words)
    if joined.endswith(("verifycode", "authcode", "smscode", "checkcode", "apikey")):
        return True
    return any(w in PAIRS and PAIRS[w] & {*words} for w in words)


def read(file):
    if not CONSTANT.search(file.content):
        return None
    found = Facts()
    for node in file.code().body:
        _classes(node, found)
    return found if found.spots or found.helpers else None


def _classes(node, found):
    for item in walk(node):
        if not isinstance(item, Kind):
            continue
        name = item.name or ""
        kinds = {n: k.name.rpartition(".")[2] for n, (k, _, _) in item.fields.items()}
        for part in item.body:
            if isinstance(part, Assign) and isinstance(part.target, Name):
                if made := _made(part.value):
                    kinds[part.target.name] = made
        _trusting(item, found)
        for method in item.body:
            if isinstance(method, Method):
                Random(method, name, kinds, found).run()
                _calls(method, found)
                _handed(method, found)


def _made(value):
    """The class of a new object, also behind a written type."""
    while type(value).__name__ == "Typed":
        value = value.value
    if isinstance(value, Made):
        return value.func.name.rpartition(".")[2]
    if isinstance(value, Call):
        name = dotted(value.func) or ""
        if name.endswith("ThreadLocalRandom.current"):
            return "Random"
        if "SecureRandom." in name:
            return "SecureRandom"
    return None


class Random:
    """The values of one method that come from predictable random numbers."""

    def __init__(self, method, home, kinds, found):
        self.method, self.home, self.found = method, home, found
        self.kinds = {**kinds}
        for name, typed in method.parameters:
            self.kinds[name] = None  # the caller can hand over a secure one
        self.weak = {}  # {name: (api, question)}
        self.seen = False

    def run(self):
        for _ in range(2):  # a loop can use what is set further down
            for node in walk(self.method.body):
                self.look(node)
            if not self.weak:
                break

    def look(self, node):
        if isinstance(node, Assign):
            target = node.target
            name = getattr(target, "name", None)
            if name is None:
                return
            made = _made(node.value)
            if made and isinstance(target, Name):
                self.kinds[name] = made
            source = self.source(node.value)
            if source:
                self.weak[name] = source
                if secret(name):
                    self.spot(node.value, source, name)
        elif isinstance(node, Return):
            source = self.source(node.value)
            if source:
                name = self.method.name or ""
                if secret(name):
                    self.spot(node, source, name)
                elif secret(self.home) and GENERIC.fullmatch(name):
                    self.spot(node, (source[0], source[1] or NAMED), name)
                else:
                    self.found.helpers.setdefault(name, (self.line(node), *source))
        elif isinstance(node, Call) and node.args:
            self.called(node)

    def called(self, node):
        name = getattr(node.func, "name", "").rpartition(".")[2]
        if self.is_random(node):
            if name == "nextBytes" and isinstance(node.args[0], Name):
                self.weak[node.args[0].name] = "java.util.Random", None
                if secret(node.args[0].name):
                    self.spot(node, self.weak[node.args[0].name], node.args[0].name)
            return
        sources = [self.source(item) for item in node.args]
        source = next((s for s in sources if s), None)
        if source is None:
            return
        if name in ("append", "add", "insert", "push"):
            base = node.func.base if isinstance(node.func, Attr) else None
            while isinstance(base, Call) and isinstance(base.func, Attr):
                base = base.func.base
            if isinstance(base, Name):
                self.weak[base.name] = source
                if secret(base.name) and base.name not in self.kinds:
                    self.spot(node, source, base.name)
            return
        first = node.args[0]
        key = first.value if isinstance(first, Const) else getattr(first, "name", "")
        key = key if isinstance(key, str) and not sources[0] else ""
        setter = name if name.startswith(("set", "save", "with", "put")) else ""
        if name == "Cookie" or secret(setter) or len(node.args) > 1 and secret(key):
            self.spot(node, source, setter + key)

    def source(self, node, depth=0):
        """(api, question) if a value is made from predictable random numbers."""
        if node is None or depth > 12 or isinstance(node, (Method, Kind)):
            return None
        if isinstance(node, Name):
            return self.weak.get(node.name)
        if isinstance(node, Call):
            known = self.is_random(node)
            if known:
                return known
            if isinstance(node.func, Attr):
                last = node.func.name
                if last in ("get", "elementAt", "equals", "contains", "remove"):
                    if last != "get" or not self.letters(node.func.base):
                        return None
                found = self.source(node.func.base, depth + 1)
                if found:
                    return found
            for item in node.args:
                if found := self.source(item, depth + 1):
                    return found
            return None
        if isinstance(node, Index):
            if self.source(node.key, depth + 1) and self.letters(node.base):
                return self.source(node.key, depth + 1)
            return self.source(node.base, depth + 1)
        if type(node).__name__ == "Compare":
            return None
        if type(node).__name__ == "Choice":
            return self.source(node.yes, depth + 1) or self.source(node.no, depth + 1)
        for item in children(node):
            if found := self.source(item, depth + 1):
                return found
        return None

    @staticmethod
    def letters(node):
        """One of many characters is chosen, and not one of several things."""
        if isinstance(node, Call):
            return getattr(node.func, "name", "") == "toCharArray"
        name = getattr(node, "name", "")
        return bool(LETTERS.search(name)) or name.isupper()

    def is_random(self, node):
        func = node.func
        if not isinstance(func, Attr):
            return None
        full = dotted(func) or ""
        if TEXTS.search(full):
            return "commons-lang.RandomStringUtils", OLD
        if HUTOOL.search(full):
            return "hutool.RandomUtil", None
        if full in ("Math.random", "java.lang.Math.random"):
            return "java.lang.Math.random", None
        if NUMBERS.search(full):
            return "commons-lang.RandomUtils", OLD
        if not NEXT.fullmatch(func.name):
            return None
        base = func.base
        kind = self.kinds.get(base.name) if isinstance(base, Name) else _made(base)
        if isinstance(base, Attr) and isinstance(base.base, Name):
            kind = self.kinds.get(base.name) if base.base.name == "this" else None
        return ("java.util.Random", None) if kind in PLAIN_RANDOM else None

    def line(self, node):
        return node.line or self.method.line or 1

    def spot(self, node, source, name):
        """One for each method."""
        if self.seen:
            return
        self.seen = True
        api, question = source
        if question in (None, NAMED) and "captcha" in (name + self.home).lower():
            question = PICTURE
        column = max(1, node.column or 1)
        row = "weak-random", self.line(node), column, api, question, RANDOM
        self.found.spots.append(row)


def _is_true(body):
    """A body that only says yes."""
    items = [n for n in body if n is not None]
    if len(items) != 1 or not isinstance(items[0], Return):
        return False
    value = items[0].value
    return isinstance(value, Const) and value.value is True


def _trusting(kind, found):
    """A class that accepts every certificate or every name."""
    above = {base.name.rpartition(".")[2] for base in kind.supers}
    methods = [m for m in kind.body if isinstance(m, Method) and not m.open]
    line, column = kind.line or 1, max(1, kind.column or 1)
    if above & {"X509TrustManager", "X509ExtendedTrustManager"}:
        checks = [m for m in methods if m.name == "checkServerTrusted"]
        if checks and all(_empty(m) for m in checks):
            line = checks[0].line or line
            row = "unsafe-transport", line, column, "java.X509TrustManager"
            found.spots.append((*row, None, CERTIFICATE))
    if above & {"HostnameVerifier", "X509HostnameVerifier"}:
        checks = [m for m in methods if m.name == "verify"]
        if checks and all(_accepts(m) for m in checks):
            line = checks[0].line or line
            row = "unsafe-transport", line, column, "java.HostnameVerifier"
            found.spots.append((*row, None, HOSTNAME))


def _accepts(method):
    """Every way through it ends with yes, and nothing is looked at."""
    ends = [node.value for node in walk(method.body) if isinstance(node, Return)]
    yes = all(isinstance(end, Const) and end.value is True for end in ends)
    # The old interfaces refuse with an exception and return nothing.
    void = method.returns is not None and method.returns.name == "void"
    return _empty(method) and yes and (bool(ends) or void)


def _empty(method):
    """It neither calls anything that could refuse nor refuses itself."""
    for node in walk(method.body):
        if isinstance(node, Exit) and not (node.loop or node.label):
            return False
        if isinstance(node, Call):
            name = getattr(node.func, "name", "")
            if name.lower() not in ("debug", "info", "trace", "warn", "println"):
                return False
    return True


def _calls(method, found):
    """Names of libraries that trust everybody, and lambdas that say yes."""
    below = set()  # what only happens if something is switched on
    for node in walk(method.body):
        if isinstance(node, Branch):
            for path in node.paths:
                below.update(id(item) for item in walk(path))
    seen = set()
    for node in walk(method.body):
        kind = None
        if isinstance(node, Made):
            kind = TRUSTING.get(node.func.name.rpartition(".")[2])
        elif isinstance(node, Attr):
            kind = TRUSTING.get(node.name) or TRUSTING.get(
                getattr(node.base, "name", None)
            )
        elif isinstance(node, Call):
            name = getattr(node.func, "name", "")
            yes = any(isinstance(a, Method) and _is_true(a.body) for a in node.args)
            if yes and name in VERIFIERS:
                kind = "hostname"
            elif yes and name == "loadTrustMaterial":
                kind = "certificate"
        if kind and kind not in seen:
            seen.add(kind)
            certificate = kind == "certificate"
            found.spots.append(
                (
                    "unsafe-transport",
                    node.line or method.line or 1,
                    max(1, node.column or 1),
                    "java.TrustStrategy" if certificate else "java.HostnameVerifier",
                    SWITCH if id(node) in below else None,
                    CERTIFICATE if certificate else HOSTNAME,
                )
            )


def _handed(method, found):
    """Objects that are read or made from what a caller hands over. Who calls is not
    known here, so this is a question."""
    given = {name for name, kind in method.parameters if kind is not None}
    body = [*walk(method.body)]
    calls = [node for node in body if isinstance(node, Call)]
    names = {getattr(node.func, "name", "") or "" for node in calls}
    if not given or not names & {"readObject", "readUnshared", "newInstance"}:
        return
    streams, cut = set(), set()
    for _ in range(3):  # what is set further up can be used further down
        for node in body:
            if not isinstance(node, Assign) or not isinstance(node.target, Name):
                continue
            name, value = node.target.name, node.value
            if value is None or not _mentions(value, given):
                continue
            given.add(name)
            inner = [n for n in walk([value]) if isinstance(n, Call)]
            if any(_from_file(n) for n in inner):
                given.discard(name)  # only the name of the file is handed over
                continue
            if any(_stream(n) for n in inner):
                streams.add(name)
            if any(CUT.fullmatch(getattr(n.func, "name", "") or "") for n in inner):
                cut.add(name)
            elif _mentions(value, cut):
                cut.add(name)

    def place(node):
        return node.line or method.line or 1, max(1, node.column or 1)

    if streams and not names & LIMITING:
        for node in calls:
            if getattr(node.func, "name", "") in ("readObject", "readUnshared"):
                if _mentions(node.func, streams):
                    row = (
                        "unsafe-deserialization",
                        *place(node),
                        "java.ObjectInputStream",
                    )
                    found.spots.append((*row, BYTES, OBJECTS))
                    break
    if "newInstance" not in names or any(KNOWING.fullmatch(name) for name in names):
        return
    for node in calls:
        if (dotted(node.func) or "").endswith("Class.forName") and len(node.args) == 1:
            if _mentions(node.args[0], cut):
                row = "code-injection", *place(node), "java.Class.forName"
                found.spots.append((*row, NAMES, CLASSES))
                break


def _mentions(node, names):
    return any(isinstance(n, Name) and n.name in names for n in walk([node]))


def _from_file(node):
    name = getattr(node.func, "name", "") or ""
    return name.endswith(("FileInputStream", "newInputStream", "RandomAccessFile"))


def _stream(node):
    if not isinstance(node, Made):
        return False
    name = node.func.name.rpartition(".")[2]
    return name.endswith("ObjectInputStream") and not REFUSING.search(name)


def connect(project):
    facts = project.facts(NAME)
    helpers = {}
    for path, found in facts.items():
        for rule, line, column, api, question, what in found.spots:
            certainty = CHECK if question else FOUND
            yield Weakness(
                *(rule, path, line, certainty, what, api, column),
                question=question,
                key=f"{api} {what}",
            )
        for name, row in found.helpers.items():
            helpers[path, name] = row
    if helpers:
        yield from _through(project, helpers)


def _through(project, helpers):
    """Secrets that a helper of the project makes."""
    calls = weakness_java.calls(project)
    names = {name for _, name in helpers}
    for unit in calls.units.values():
        for number, site in enumerate(unit.sites):
            if site.kind == "return" or not names & {
                *(e[2][-1] for e in site.func if e[2]),
                *(e[1][-1].rpartition(".")[2] for e in site.func if e[1][0] == "name"),
            }:
                continue
            for target in calls.targets(unit, number):
                if target[0] != "unit":
                    continue
                made = calls.units[target[1]]
                row = helpers.get((made.id[0], made.name.rpartition(".")[2]))
                if row is None or not _used(unit, number):
                    continue
                line, api, question = row
                yield Weakness(
                    "weak-random",
                    unit.id[0],
                    site.line,
                    CHECK if question else FOUND,
                    RANDOM,
                    api,
                    max(1, site.column),
                    steps=(
                        Step(made.id[0], line, MADE),
                        Step(unit.id[0], site.line, USED),
                    ),
                    question=question,
                    key=f"{api} {unit.name}",
                )
                break


def _used(unit, number):
    """Whether the result of a call gets the name of a secret."""
    base = "call", unit.id, number
    held = {
        name
        for name, value in unit.vars.items()
        if any(e[1] == base and not e[0] for e in value)
    }
    if any(secret(name) for name in held):
        return True
    if any(e[1] == base for e in unit.returns):
        if secret(unit.name.rpartition(".")[2]):
            return True
    for _, path, value in unit.effects:
        if path and secret(str(path[-1])) and any(e[1] == base for e in value):
            return True
    for site in unit.sites:
        given = [any(e[1] == base for e in value) for value, _ in site.args]
        if not any(given):
            continue
        name = next((e[2][-1] for e in site.func if e[2]), "")
        if name.startswith(("set", "with", "save", "put")) and secret(name):
            return True
        keys = [e[1][1] for e in site.args[0][0] if e[1][0] == "const"]
        if len(given) > 1 and any(isinstance(k, str) and secret(k) for k in keys):
            return True
    return False
