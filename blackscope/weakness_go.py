"""Go in the weakness scan: links the files, and what is no flow of input.

Three things are reported here: routes without a needed check, connections that do not
check who answers, and secret values from predictable random numbers. Input is followed
by weakness_flow with the rules in go_rules.
"""

import re
from dataclasses import replace

from . import (
    access,
    go_access,
    go_doubts,
    go_link,
    go_rules,
    weakness_access,
    weakness_code,
)
from . import go_syntax as go
from .go_routes import children, flat, walk
from .go_types import Func, above, settings, strip
from .weakness import CHECK, FOUND, Step, Weakness

NAME = "go"
LANGUAGE = "go"
EXTRA = {LANGUAGE: go_rules.RULES}


def wants(path, head):
    return path.rpartition("/")[2] == "go.mod"


def read(file):
    return settings(file.text())


def link(files, project):
    return go_link.Linked({p: c.body for p, c in files.items()}, project.facts(NAME))


weakness_code.MORE[".go"] = LANGUAGE, go_link.read
weakness_code.LINK[LANGUAGE] = link
weakness_code.MADE.add(".go")


def connect(project):
    linked = project.linked(LANGUAGE)
    if linked is None:
        return
    yield from routes(linked.world)
    if linked.doubts is None:
        linked.doubts = go_doubts.Doubts(linked.world)
    for one in Places(linked.world).find():
        idle = [linked.doubts.idle(step) for step in one.steps]
        if one.certainty == FOUND and any(idle):
            question = next(filter(None, idle))
            one = replace(one, certainty=CHECK, question=question)
        yield one
    for path in sorted(linked.world.cut):
        project.partial(path, "too-complex")


# Routes

CALLED = "The function of the route calls it here"
WHAT = weakness_access.WHAT | {
    "role-neighbours-check": "Other routes next to this one ask for a role or right, and this one does not",
}


def routes(world):
    every = [
        one for one in go_access.facts(world) if one.facts.place.path not in world.tests
    ]
    found = access.judge(
        [one.facts for one in every], go_access.owned(world), roles=False
    )
    names = {one.facts.place: one.facts.name for one in every}
    calls = {one.facts.place: one.through for one in every}
    checked = {
        one.facts.place
        for one in every
        if one.facts.signed or one.facts.role or one.unsure or one.facts.unsure
    }
    found = [
        one
        for one in go_access.certain(every, found, go_access.checks_tokens(world))
        # One line can add a route to several groups, of which only some are for all.
        if one.reason != "neighbours-need-sign-in" or one.steps[0][0] not in checked
    ]
    found = go_access.worth(world, every, found) + [*go_access.roles(every)]
    for one in found:
        steps, inner = [], calls.get(one.steps[0][0], {}) if one.steps else {}
        for place, text in one.steps:
            call = inner.get(place)
            if call and call != place:
                steps.append(Step(call.path, call.line, CALLED))
            steps.append(Step(place.path, place.line, text))
        facts = ["needs-sign-in"] if one.rule in (access.OWNER, access.ROLE) else []
        if one.reason.startswith("reads-"):
            facts.append("read-only")
        if one.strength == 2:
            facts.append("others-ask")
        cwe = weakness_access.CWE
        yield Weakness(
            one.rule,
            one.place.path,
            one.place.line,
            one.certainty,
            WHAT[one.reason],
            api=f"{one.framework}.{one.reason}",
            steps=tuple(steps),
            question=one.question,
            framework=one.framework,
            facts=tuple(facts),
            cwe=cwe.get(one.rule) or cwe.get(one.reason),
            key=names.get(one.steps[0][0], "") if one.steps else "",
        )


# Settings of connections, and random numbers

SECRET = frozenset(
    "token tokens secret secrets password passwords passwd pwd passcode otp totp csrf xsrf "
    "apikey credential credentials sessionid sessionkey resetcode invitecode "
    "authcode verifycode verificationcode activationcode recoverycode confirmcode".split()
)
PAIRS = frozenset(
    (a, b)
    for a in "session api access secret private signing encryption auth reset verify "
    "verification activation recovery confirm confirmation invite login sms email".split()
    for b in ("id", "key", "code")
    if not (b == "id" and a != "session")
    and not (b == "key" and a in ("email", "login"))
)
PLAIN = frozenset("id name type kind count ttl expiry length size".split())
RANDOM = re.compile(
    r"math/rand(?:/v2)?\.(?:Rand\.)?(?:Int|Intn|IntN|N|Int31|Int31n|Int32|Int32N|Int63|"
    r"Int63n|Int64|Int64N|Uint32|Uint32N|Uint64|Uint64N|UintN|Read|Perm)$"
)
SESSION = re.compile(r"(?i)sess|token|auth|jwt|sid$|login")
STATES = re.compile(r"(?i)state|nonce|verifier")  # used once, and shown in the address
CROSSED = "Do browsers send the cookie of the sign-in with requests from other sites?"
STORES = ("github.com/gorilla/sessions", "github.com/gin-contrib/sessions")
KEEPS_HOME = frozenset(("SameSiteLaxMode", "SameSiteStrictMode"))
READABLE = "Scripts in the page can read the cookie of the sign-in"
REFLECTED = "Every site may ask in the name of a visitor who is signed in"
ANY_ORIGIN = "Pages of other sites can open this connection"
KEPT = re.compile(r"(?i)^(?:key|value|code|hash|id|string|text|data)$")
DUMMY = re.compile(r"(?i)insecure|invalid|dummy|fake|mock|fortests?$|testing|^test")
SWITCHES = re.compile(
    r"(?i)insecure|skip.?(?:tls|ssl|cert|verif)|"
    r"verify.?mode|ignore.?(?:tls|ssl|cert)|(?:tls|ssl|cert)\w*verif|probe|scann|"
    r"latency|health|fingerprint|testing|(?:^|/|_)(?:test|check(?!out|sum|redirect)|ping)"
)
# What cannot be worked out, also if something from math/rand stands beside it.
STRONG = re.compile(r"crypto/rand\.|github\.com/(?:google/|gofrs/|satori/go\.)uuid")
# Folders and files with data that is only for show.
SHOWN = re.compile(
    r"(?i)(?:^|[/_])(?:demo|samples?|seeds?|seeder|mocks?|fakes?|examples?|simulat\w*)"
    r"(?:[/_.-]|$)"
)
TIMES = re.compile(r"time\.")
STARTED = re.compile(r"math/rand\.(?!Rand\.)")
# From this version on such a call has a random start unless rand.Seed sets one, and from
# the other on rand.Seed does nothing.
UNSEEDED, SEEDLESS = 22, 24
LOOKS = frozenset(("VerifyConnection", "VerifyPeerCertificate"))
SEEN = frozenset(("Certificates", "PeerCertificates", "ConnectionState"))
MADE = "A predictable random number is made here"
USED = "It becomes a secret value here"
RELIED = "Does something rely on nobody being able to guess this?"
GUESSED = "math/rand has a random start here, but is not made for secrets. Does something rely on nobody being able to guess this?"
RANDOM_WHAT = "A secret value is made from math/rand, whose numbers can be worked out"


def secret(name):
    """Whether a name says that a value has to stay unknown to others."""
    parts = access.words(name or "")
    if parts and parts[-1] in PLAIN and "session" not in parts:
        return False
    if SECRET.intersection(parts) or "".join(parts) in SECRET:
        return True
    return any(pair in PAIRS for pair in zip(parts, parts[1:], strict=False))


def named_values(node):
    """Pairs of a name and the value that a statement or a record gives it."""
    if isinstance(node, (go.Assign, go.Declare)):
        targets = node.targets if isinstance(node, go.Assign) else node.names
        return [
            (t if isinstance(t, str) else getattr(t, "name", ""), value)
            for t, value in zip(targets, node.values, strict=False)
        ]
    if isinstance(node, go.Composite):
        return [
            (getattr(k, "name", "") or isinstance(k, go.Text) and k.value or "", v)
            for k, v in node.rows
        ]
    return []


def asks(function):
    """Whether a function puts cookies into requests of its own, not into an answer."""
    called = {
        (
            node.aim[0] if isinstance(node.aim, tuple) and node.aim else "",
            node.func.name,
        )
        for node in walk([function] if function else [])
        if isinstance(node, go.Call) and isinstance(node.func, go.Select)
    }
    if any(aim == "net/http.SetCookie" for aim, _ in called):
        return False
    return any(
        name in ("AddCookie", "SetCookies") or "resty" in str(aim) and "Cookie" in name
        for aim, name in called
    )


class Places:
    def __init__(self, world):
        self.world = world
        self.random = {}  # {function: line of the random number that it gives back}
        self.second, self.crosses = self.starts(), self.crossing()
        self.started = set()  # places with numbers whose start nobody can work out
        self.found = []

    def nodes(self):
        for one in self.world.functions:
            if one.path not in self.world.tests:
                yield from walk(one.node.body or ())
        for source in self.sources():
            yield from walk(source.file.values)

    def sources(self):
        for package in self.world.packages.values():
            for source in package.sources:
                if source.path not in self.world.tests:
                    yield source

    def starts(self):
        """Files in which the functions of math/rand begin at a random place."""
        seeded = any(
            isinstance(node, go.Call)
            and isinstance(node.aim, tuple)
            and node.aim[:1] == ("math/rand.Seed",)
            for node in self.nodes()
        )
        least, goes = SEEDLESS if seeded else UNSEEDED, self.world.goes
        return {
            source.path
            for source in self.sources()
            if any(path == "math/rand/v2" for _, path in source.file.imports)
            or next((goes[f] for f in above(source.path) if f in goes), 0) >= least
        }

    def crossing(self):
        """Whether the app sets a cookie for its sign-in that other sites can use."""
        found = any(
            path.startswith(STORES)
            for source in self.sources()
            for _, path in source.file.imports
        )
        for node in self.nodes():
            if getattr(node, "name", "") in KEEPS_HOME:
                return False
            if isinstance(node, go.Composite) and named(node.type) == "net/http.Cookie":
                name = next(
                    (v for k, v in node.rows if getattr(k, "name", "") == "Name"), None
                )
                found = found or bool(SESSION.search(go_access.written(name)))
            elif isinstance(node, go.Call) and isinstance(node.aim, tuple):
                if node.aim[:1] == ("github.com/gin-gonic/gin.Context.SetCookie",):
                    name = go_access.written(node.args[0]) if node.args else ""
                    found = found or bool(SESSION.search(name))
        return found

    def find(self):
        functions = [f for f in self.world.functions if f.path not in self.world.tests]
        inside = [(f, *self.inside(f)) for f in functions if not SHOWN.search(f.path)]
        strong = {f for f, _, calls in inside if self.strong(f)}
        strong |= {
            f for f, _, calls in inside if any(c.aim[0] in strong for c in calls)
        }
        inside = [
            (f, () if f in strong and self.gives(f) else numbers, calls)
            for f, numbers, calls in inside
        ]
        for function, numbers, _ in inside:
            if numbers and self.gives(function):
                self.random[function] = numbers[0].line, function.path
        # Helpers that call such helpers.
        for _ in range(3):
            for function, _, calls in inside:
                if function not in self.random and self.gives(function):
                    for call in calls:
                        if call.aim[0] in self.random and self.returned(function, call):
                            self.random[function] = self.random[call.aim[0]]
        for function, numbers, calls in inside:
            self.secrets(function, numbers, calls)
        for function in functions:
            self.origins(function)
            self.reach(function, function.node.body or ())
        for package in self.world.packages.values():
            for source in package.sources:
                if source.path in self.world.tests:
                    continue
                self.reach(source, source.file.values)
        return self.found

    def inside(self, function):
        """The random numbers and the calls of the project in one function."""
        numbers, calls = [], []
        waiting = [*flat(function.node.body or ())]
        while waiting:
            node = waiting.pop()
            if isinstance(node, go.Call):
                aim = node.aim if isinstance(node.aim, tuple) else ()
                if aim and isinstance(aim[0], str):
                    if TIMES.match(aim[0]):
                        continue  # a random time to wait
                    if RANDOM.match(aim[0]):
                        numbers.append(node)
                        if function.path in self.second and STARTED.match(aim[0]):
                            self.started.add((function.path, node.line))
                elif aim and isinstance(aim[0], Func):
                    calls.append(node)
                if node.aim == "convert" and named(node.type) == "time.Duration":
                    continue
            waiting += children(node)
        numbers.sort(key=lambda n: n.line)
        return numbers, calls

    @staticmethod
    def strong(function):
        return any(
            isinstance(node, go.Call)
            and isinstance(node.aim, tuple)
            and node.aim
            and isinstance(node.aim[0], str)
            and STRONG.match(node.aim[0])
            for node in walk(function.node.body or ())
        )

    @staticmethod
    def gives(function):
        """Whether a function gives back text or a number."""
        for kind in function.signature[2] if function.signature else ():
            kind = strip(kind)
            while kind and kind[0] == "list":
                kind = strip(kind[1])
            if kind and kind[0] == "basic" and kind[1] not in ("bool", "error"):
                return True
        return False

    @staticmethod
    def returned(function, call):
        waiting = [*flat(function.node.body or ())]
        while waiting:
            node = waiting.pop()
            if isinstance(node, go.Return):
                inner = [*flat(node.values)]
                while inner:
                    item = inner.pop()
                    if item is call:
                        return True
                    inner += children(item)
            waiting += children(node)
        return False

    def secrets(self, function, numbers, calls):
        path, name = function.path, function.name.rpartition(".")[2]
        if DUMMY.search(name):
            return
        if numbers and secret(name) and self.gives(function):
            question = None if self.relied(function) else RELIED
            self.weak(path, numbers[0].line, (path, numbers[0].line), name, question)
            return
        given = {id(n): (n.line, path) for n in numbers}
        for call in calls:
            made = self.random.get(call.aim[0])
            if made and not secret(call.aim[0].name.rpartition(".")[2]):
                given[id(call)] = made
        if given:
            self.used(function, given)

    def relied(self, function):
        """Whether what a function gives back gets the name of a secret somewhere."""
        for one in self.world.functions:
            if one.path in self.world.tests:
                continue
            for node in walk(one.node.body or ()):
                pairs = named_values(node)
                if isinstance(node, go.Return) and secret(one.name.rpartition(".")[2]):
                    pairs = [(one.name.rpartition(".")[2], v) for v in node.values]
                for name, value in pairs:
                    if secret(name) and any(
                        isinstance(item, go.Call)
                        and isinstance(item.aim, tuple)
                        and function in item.aim
                        for item in walk([value])
                    ):
                        return True
        return False

    def used(self, function, given):
        waiting = [*flat(function.node.body or ())]
        while waiting:
            node = waiting.pop()
            waiting += children(node)
            for name, value in named_values(node):
                if secret(name) and (made := self.holds(value, given)):
                    line, path = made
                    self.weak(function.path, node.line, (path, line), function.name)

    @staticmethod
    def holds(value, given):
        waiting = [value]
        while waiting:
            node = waiting.pop()
            if id(node) in given:
                return given[id(node)]
            if isinstance(node, (go.Closure, go.Index)):
                continue  # a random entry of a list is not the secret itself
            if isinstance(node, go.Composite):
                # ApiKey{Key: random(), Owner: rand.Intn(4)}: only the first is secret.
                waiting += [
                    value
                    for key, value in node.rows
                    if not (said := getattr(key, "name", ""))
                    or secret(said)
                    or KEPT.search(said)
                ]
                continue
            waiting += children(node)
        return None

    def weak(self, path, line, made, name, question=None):
        question = question or (GUESSED if made in self.started else None)
        steps = [Step(made[0], made[1], MADE)]
        if (path, line) != made:
            steps.append(Step(path, line, USED))
        self.found.append(
            Weakness(
                "weak-random",
                path,
                line,
                CHECK if question else FOUND,
                RANDOM_WHAT,
                question=question,
                api="math/rand",
                steps=tuple(steps),
                key=name,
            )
        )

    # Connections

    def reach(self, place, body):
        try:
            self.connections(place, flat(body), False)
        except RecursionError:
            self.world.cut.add(place.path)

    def connections(self, place, nodes, asked, inside=None):
        inside = inside or getattr(place, "node", None)
        for node in nodes:
            line = 0
            if (
                isinstance(node, go.Composite)
                and named(node.type) == "crypto/tls.Config"
            ):
                rows = {getattr(key, "name", ""): value for key, value in node.rows}
                own = LOOKS & set(rows) or self.verifies(inside)
                if yes(rows.get("InsecureSkipVerify")) and not own:
                    line = rows["InsecureSkipVerify"].line
            elif isinstance(node, go.Assign):
                for target, value in zip(node.targets, node.values, strict=False):
                    saidso = getattr(target, "name", "") == "InsecureSkipVerify"
                    if saidso and yes(value) and not self.verifies(inside):
                        line = node.line
            elif isinstance(node, go.Call) and isinstance(node.aim, tuple) and node.aim:
                if node.aim[0] == "golang.org/x/crypto/ssh.InsecureIgnoreHostKey":
                    self.open(
                        place,
                        node.line,
                        "x/crypto/ssh.InsecureIgnoreHostKey",
                        asked,
                        inside or node,
                    )
            self.browser(place, node, inside)
            if line:
                self.open(
                    place,
                    line,
                    "crypto/tls.Config.InsecureSkipVerify",
                    asked,
                    inside or node,
                )
            inner = asked or isinstance(node, (go.If, go.Switch))
            self.connections(place, children(node), inner, inside or node)

    @staticmethod
    def verifies(inside):
        """Whether a function has a look of its own at the certificate of the other. With
        several settings in it, nobody knows here which of them the look is for."""
        made = [
            node
            for node in walk([inside] if inside else [])
            if isinstance(node, go.Composite)
            and named(node.type) == "crypto/tls.Config"
        ]
        said = {
            getattr(item, "name", "")
            for node in walk([inside] if inside else [])
            for item in (
                node,
                *getattr(node, "targets", ()),
                *(key for key, _ in getattr(node, "rows", ())),
            )
        }
        return len(made) < 2 and not said.isdisjoint(LOOKS)

    def browser(self, place, node, inside):
        """Cookies that scripts can read, and connections open to pages of others."""
        api = question = None
        if isinstance(node, go.Composite):
            rows = {getattr(key, "name", ""): value for key, value in node.rows}
            kind = named(node.type)
            if yes(rows.get("AllowCredentials")) and any(
                agrees(rows.get(name))
                for name in ("AllowOriginFunc", "AllowOriginRequestFunc")
            ):
                api, what = "cors.AllowOriginFunc", REFLECTED
                question = None if self.crosses else CROSSED
            elif kind == "github.com/gorilla/websocket.Upgrader":
                if agrees(rows.get("CheckOrigin")):
                    api, what = "websocket.Upgrader.CheckOrigin", ANY_ORIGIN
                    question = "Do visitors sign in here with a cookie?"
            elif kind == "net/http.Cookie" and "HttpOnly" not in rows:
                value = rows.get("Value")
                name = go_access.written(rows.get("Name"))
                later = any(
                    getattr(target, "name", "") == "HttpOnly"
                    for item in walk([inside] if inside else [])
                    if isinstance(item, go.Assign)
                    for target in item.targets
                )
                fixed = value is None or go_access.written(value)
                fixed = fixed or isinstance(value, go.Text)
                fixed = fixed or bool(STATES.search(name))
                if SESSION.search(name) and not (fixed or later or asks(inside)):
                    api, what = "net/http.Cookie.HttpOnly", READABLE
        elif isinstance(node, go.Call) and isinstance(node.aim, tuple) and node.aim:
            if node.aim[0] == "github.com/gin-gonic/gin.Context.SetCookie":
                if len(node.args) == 7 and SESSION.search(
                    go_access.written(node.args[0])
                ):
                    last, value = node.args[6], node.args[1]
                    fixed = isinstance(value, go.Text) or go_access.written(value)
                    if getattr(last, "name", "") == "false" and not fixed:
                        api, what = "gin.Context.SetCookie", READABLE
        if api:
            self.found.append(
                Weakness(
                    "unsafe-cookie-or-cors",
                    place.path,
                    node.line,
                    CHECK if question else FOUND,
                    what,
                    api=api,
                    steps=(Step(place.path, node.line, what),),
                    question=question,
                    cwe=942 if what == REFLECTED else 352 if question else 1004,
                    key=getattr(place, "name", ""),
                )
            )

    def origins(self, function):
        """An answer that allows whatever site asks, together with cookies."""
        body, line, cookies, once = [*walk(function.node.body or ())], 0, False, {}
        for node in body:
            if isinstance(node, go.Assign) and len(node.targets) == len(node.values):
                for target, value in zip(node.targets, node.values, strict=True):
                    if isinstance(target, go.Ident) and target.aim:
                        once[target.aim] = value
            elif isinstance(node, go.If) and "origin" in go_access.Body.said(
                [node.test]
            ):
                return
            elif isinstance(node, go.Call) and len(node.args) == 2:
                name, value = go_access.written(node.args[0]).lower(), node.args[1]
                if name == "access-control-allow-credentials":
                    cookies = cookies or go_access.written(value).lower() == "true"
                elif name == "access-control-allow-origin":
                    if isinstance(value, go.Ident) and value.aim in once:
                        value = once[value.aim]
                    if any(
                        isinstance(item, go.Call)
                        and item.args
                        and go_access.written(item.args[0]).lower() == "origin"
                        for item in walk([value])
                    ):
                        line = node.line
        listed = any(
            isinstance(node, go.If) and go_doubts.within(node, line) for node in body
        )
        question = "Can only sites that the app knows get here?" if listed else None
        question = question or (None if self.crosses else CROSSED)
        if line and cookies:
            self.found.append(
                Weakness(
                    "unsafe-cookie-or-cors",
                    function.path,
                    line,
                    CHECK if question else FOUND,
                    REFLECTED,
                    api="net/http.Header.Set",
                    steps=(Step(function.path, line, REFLECTED),),
                    question=question,
                    cwe=942,
                    key=function.name,
                )
            )

    def open(self, place, line, api, asked, inside):
        # A setting switches it on, or it is there to try or look at a server.
        names = {getattr(place, "name", "").rpartition(".")[2], place.path}
        for node in walk([inside]):
            names.add(getattr(node, "name", ""))
            names |= {one for one in getattr(node, "names", ()) if isinstance(one, str)}
        names -= {"InsecureSkipVerify", "InsecureIgnoreHostKey"}
        # Kept beside the functions it is one of several, and with certificates of its
        # own it is often for a server, which does not use this setting. The function may
        # also look at the certificate that came.
        asked = asked or getattr(place, "node", None) is None
        asked = asked or bool(names & SEEN)
        asked = asked or any(isinstance(n, str) and SWITCHES.search(n) for n in names)
        ssh = "ssh" in api
        what = (
            "An SSH connection accepts any server"
            if ssh
            else "A TLS connection accepts any certificate"
        )
        self.found.append(
            Weakness(
                "unsafe-transport",
                place.path,
                line,
                CHECK if asked else FOUND,
                what,
                api=api,
                steps=(Step(place.path, line, what),),
                question="Who switches this on, and is it off by default?"
                if asked
                else None,
                cwe=295,
                key=getattr(place, "name", ""),
            )
        )


def agrees(node):
    """A function that says yes to everything."""
    body = node.body if isinstance(node, go.Closure) else ()
    return (
        len(body) == 1
        and isinstance(body[0], go.Return)
        and len(body[0].values) == 1
        and yes(body[0].values[0])
    )


def named(kind):
    kind = strip(kind)
    return kind[1] if kind and kind[0] == "named" else None


def yes(node):
    return isinstance(node, go.Ident) and node.name == "true"
