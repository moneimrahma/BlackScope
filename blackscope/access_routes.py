"""Find the routes of a web application, and what stands in front of each of them.

Next.js, Express, Fastify, Hono, NestJS, Flask, Django and FastAPI. Each route is then
followed with access_flow, and access.judge says what is missing.
"""

import collections
import re
import time
import zlib
from dataclasses import dataclass, field, replace

from . import access_reader
from .access import (
    CREATE,
    DELETE,
    FILE,
    FORWARDED,
    JOB,
    OFF,
    PROGRAM,
    READ,
    SHARED,
    UNSIGNED,
    UNVERIFIED,
    UPDATE,
    Facts,
    Operation,
    Place,
    held,
    judge,
    model,
    single,
    words,
)
from .access_flow import (
    AUTH,
    CRED,
    EMPTY,
    FEW_CALLS,
    FLAGS,
    LEFT,
    MAX_NAME,
    MAX_STEPS,
    NO_CHECK,
    PEEKS,
    REC,
    REQ,
    USER,
    USERS,
    Flow,
    Names,
    Query,
    Seen,
    TooLong,
    Value,
    chosen,
    everything,
    parts_of,
    request,
)
from .access_reader import From, Not, Unit
from .crypto_flow import (
    Assign,
    Attr,
    Block,
    Branch,
    Call,
    Class,
    Const,
    Function,
    Group,
    Index,
    Name,
    Node,
    Return,
    Table,
    Typed,
)

VERBS = {
    "get": "GET",
    "post": "POST",
    "put": "PUT",
    "patch": "PATCH",
    "delete": "DELETE",
    "del": "DELETE",
    "all": "ANY",
}
EXPORTED = ("GET", "POST", "PUT", "PATCH", "DELETE")
HOOKS = frozenset(("onRequest", "preHandler", "preValidation", "preParsing"))
APP_FILE = re.compile(r"((?:.*/)?)app/((?:.*/)?)(route|page|layout)\.[cm]?[jt]sx?")
PAGES_FILE = re.compile(r"((?:.*/)?)pages/(.*)\.[cm]?[jt]sx?")
FRONT_FILE = re.compile(r"((?:.*/)?)(?:middleware|proxy)\.[cm]?[jt]s")
HARMLESS = re.compile(
    r"(?i).*(?:async|catch|error|wrap|log|cors|sentry|rate|limit|valid|trace|metric|cache|"
    r"handler|action|helmet|json|urlencoded|static|compress|parser|schema|body|query|upload|"
    r"multer|csrf|exempt|transaction|atomic|require_?(?:get|post|http|safe)|swagger|doc|api_?view|"
    r"response|marshal|expect|throttle|never|condition|etag|vary|monitor|time|retry|inject|public|"
    r"zod|joi|parse|locale|i18n|request_?id|morgan|prefix|bind|tag|version|use_?interceptors|"
    r"http_?code|header|param|room|jsonify|cross_?origin|limiter|wraps|route|classmethod|"
    r"staticmethod|property|memo|connect|db|database|mongo).*"
)
OPENED = re.compile(
    "(?i)public|open|allow|except|ignore|skip|unauth|no_?auth|guest|white"
)
# @CurrentUser() user, @CurrentOrg() org: put there by who is signed in.
BY_USER = re.compile(
    "(?i)user|auth|session|account|org|team|tenant|workspace|company|member|principal|"
    "jwt|claims|customer"
)
RIGHTS = re.compile("(?i)admin|role|permission|superuser")
REFLECTS = frozenset(("get", "getAll", "getAllAndOverride", "getAllAndMerge"))
SHORT = re.compile("_?(?:id|Id|ID)$")
HANDLES = re.compile("(?i)(?:user|local|nick|screen|display)_?name|handle|slug|nick")
SAYS_SO = re.compile(
    "(?i).*(?:log_?in|sign_?in|auth|token|permission|role|admin|user)_?required|"
    "(?:require|ensure)_?(?:log_?in|sign_?in|auth(?:entication)?|admin|user)|"
    "is_?(?:authori[sz]ed|authenticated).*"
)
# What only those know who were given it. A zipCode or a country_code is none.
CODES = re.compile(
    "(?i)(?:(?:access|activation|auth|booking|claim|confirm(?:ation)?|download|event|guest|"
    "invit(?:e|ation)|join|login|meeting|pairing|pin|public|redeem|referral|reset|room|secret|"
    "session|share|short|tracking|unique|verif(?:y|ication)|view)_?)?code|"
    "(?:share|invite|download)_?(?:key|id|hash)|(?:access|view)_?(?:key|hash)|[a-z_]*token|secret"
)
# What a message from another service is about, such as "your customer has paid".
SENT = frozenset(("paid", "refunded", "webhook", "webhooks", "signature"))
SENT_TO = SENT | {"hook", "hooks", "callback", "callbacks", "notify", "ipn", "postback"}
PEOPLE = frozenset(("user", "account", "profile", "member", "person", "author"))
KEYS = frozenset(("token", "key", "secret"))
KEPT_KINDS = (READ, CREATE, UPDATE, DELETE, FILE, PROGRAM, JOB)
MAY_CHECK = re.compile(
    "(?i)with|guard|check|user|middleware|secure|private|only|auth|gate|protect|access|deny"
)
OPEN_MARK = re.compile(
    r"(?i)(?:is_?)?(?:public|skip_?auth|allow_?anonymous|no_?auth|allow_?any|login_?not_?required|unprotected|exempt_?from_?auth)"
)
# What makes a file worth a look for routes. Other files are read when one leads there.
ROUTE_WORDS = re.compile(
    rb"@Controller\b|APP_GUARD|useGlobalGuards|\.forRoutes\(|\burlpatterns\b|REST_FRAMEWORK|LoginRequiredMiddleware|"
    rb"add_url_rule|add_resource|include_router|register_blueprint|add_router|before_(?:app_)?request|\.middleware\(|"
    rb"@[\w.]+\.(?:route|get|post|put|patch|delete|api_route|websocket)\(|"
    rb"\.(?:get|post|put|patch|delete|del|all|route|use|register)\s*\(\s*\[?\s*['\"`](?:[/*:]|['\"`])|"
    rb"\.(?:use|addHook)\s*\(|\.register\s*\(\s*[\w(]|\.route\s*\(\s*\{|['\"]use server['\"]"
)
ADDRESSED = re.compile(
    rb"(?i)x-forwarded-for|x_forwarded_for|x-real-ip|x_real_ip|remote_addr|get_remote_address|\.ip\b|remoteAddress"
)
PROXY = re.compile(
    rb"ProxyFix|trust[ _]?proxy|proxy_headers|forwarded_allow_ips|set_real_ip"
)
TRUSTS_ALL = re.compile(rb"trust ?proxy['\"]?\s*[,:]\s*true")
SIGNS_IN = re.compile(
    rb"next-auth|@auth/|passport|@clerk|better-auth|lucia|iron-session|flask_login|flask_jwt|"
    rb"login_required|django\.contrib\.auth|OAuth2PasswordBearer|auth\.getUser|"
    rb"express-session|@nestjs/passport|firebase-admin/auth"
)
# These also serve programs that have no accounts, for example to call another server.
MAY_SIGN_IN = re.compile(rb"jsonwebtoken|jose|import jwt|bcrypt|argon2")
PRISMA = re.compile(rb"(?ms)^model[ \t]+(\w+)[ \t]*\{(.{0,20000}?)^\}")
TABLE = re.compile(
    rb"(?is)create\s+table\s+(?:if\s+not\s+exists\s+)?(?:[\"`]?\w+[\"`]?\.)?[\"`]?(\w+)[\"`]?\s*\((.{0,4000}?)\)\s{0,100};"
)
# The same in the text of a program: db.exec("CREATE TABLE ...")
MADE = re.compile(
    rb"(?is)create\s+table\s+(?:if\s+not\s+exists\s+)?[\"`]?(\w+)[\"`]?\s*\((.{0,4000}?)\)\s{0,100}[;'\"`]"
)
OWNED = re.compile(
    rb"(?im)^[ \t]*[\"`]?(user|owner|author|creator|created_?by|account|customer|member|tenant|org|organi[sz]ation|workspace|team|patient)_?(?:id)?[\"`]?(?:\s|$)"
)
FIELD_NAME = re.compile(rb"(?m)^[ \t]*[\"`]?([A-Za-z_]\w*)")
# Mongoose, Drizzle and TypeORM: a name, and what stands in the braces behind it.
OBJECTS = (
    re.compile(
        rb"\bmodel\s*(?:<[^>(]{0,200}>)?\(\s*['\"](\w+)['\"]\s*,\s*new\s+(?:\w+\.)?Schema\s*(?:<[^>(]{0,200}>)?\(\s*(?=\{)"
    ),
    re.compile(
        rb"\b(\w+)\s*(?::[^=;]{0,200})?=\s*(?:new\s+(?:\w+\.)?Schema\s*(?:<[^>(]{0,200}>)?\(|"
        rb"(?:pg|mysql|sqlite)Table\(\s*['\"]\w+['\"]\s*,)\s*(?=\{)"
    ),
    re.compile(
        rb"@Entity\([^)]{0,200}\)[^{;]{0,200}?\bclass\s+(\w+)[^{;]{0,200}(?=\{)"
    ),
)
SCHEMA_OF = re.compile(
    rb"\bmodel\s*(?:<[^>(]{0,200}>)?\(\s*['\"](\w+)['\"]\s*,\s*(\w+)\s*[,)]"
)
IN_OBJECT = re.compile(rb"[{}]|\b([A-Za-z_]\w*)[?!]?\s*:")
MAX_OBJECT = 4000
DIRECT = frozenset("user owner author creator created_by createdby".split())
PASSWORD = re.compile(rb"(?i)password|passwd|last_?login|email_?verified")
PERSON = re.compile(rb"AbstractUser|AbstractBaseUser|UserMixin|UserTable")
PYTHON_CLASS = re.compile(rb"^class\s+(\w+)\s*\(")
PYTHON_FIELD = re.compile(
    rb"\s+(\w+)\s*(?::[^=]*)?=\s*(?:\w+\.)*(?:Column|mapped_column|\w*Key|\w*Field|relationship|Field)\b"
)
LIBRARIES = (
    ("stripe", b"stripe"),
    ("svix", b"svix"),
    ("clerk", b"@clerk"),
    ("jsonwebtoken", b"jsonwebtoken"),
    ("jose", b"jose"),
)
GENERIC = {
    "DetailView": (READ,),
    "UpdateView": (UPDATE,),
    "DeleteView": (DELETE,),
    "RetrieveAPIView": (READ,),
    "UpdateAPIView": (UPDATE,),
    "DestroyAPIView": (DELETE,),
    "RetrieveUpdateAPIView": (READ, UPDATE),
    "RetrieveDestroyAPIView": (READ, DELETE),
    "RetrieveUpdateDestroyAPIView": (READ, UPDATE, DELETE),
    "ModelViewSet": (READ, UPDATE, DELETE),
    "ReadOnlyModelViewSet": (READ,),
    "ListView": ("list",),
    "ListAPIView": ("list",),
    "ListCreateAPIView": ("list", CREATE),
    "CreateAPIView": (CREATE,),
    "CreateView": (CREATE,),
}
CLASS_METHODS = {
    **{verb: name for verb, name in VERBS.items() if verb != "del"},
    "list": "GET",
    "retrieve": "GET",
    "create": "POST",
    "update": "PUT",
    "partial_update": "PATCH",
    "destroy": "DELETE",
}
SHAPE = re.compile("(?:Model|Generic|API|Api)?View(?:Set)?$|Resource$")
WIRING = frozenset((*VERBS, "use", "register", "addHook", "route"))
PLACED = frozenset(
    "include_router register_blueprint before_request before_app_request add_url_rule "
    "add_resource register add_router add_middleware".split()
)
WORD = re.compile(rb"[A-Za-z_]\w+")
USED = re.compile(rb"([A-Za-z_]\w+)(\s?\()?")
MODULE = re.compile(rb"@Module\s*\([^@]*?(?:@\w+\(\)[^@]*?)?\bclass\s+(\w+)")
HOOK_FILE = re.compile(r"(?:^|/)(?:hooks?/|use[-A-Z][^/]*$)")
IMPORTED = re.compile(rb"\bimport\s[^;'\"]*")
PAGE_FILE = re.compile(r"(?:^|/)(?:page|layout|template|default)\.[jt]sx?$")
FEW_STEPS = 4000  # nodes to find out what the names around a route stand for
MAX_ROUTES = 5000
MAX_SAID = 1000  # letters of a text in which words are looked for
MAX_DEPTH = 40
MAX_PARENTS = 3
COLLECTING = 28  # of these for finding the routes
SHARE = 20  # of these until calls are followed less deep
SECONDS = 45  # of CPU time for the routes of one project


@dataclass(slots=True)
class Source:
    """One file as it is kept until all files were read."""

    packed: bytes = b""
    routes: bool = False
    addressed: bool = False
    proxy: bool = False
    trusts_all: bool = False
    signs_in: bool = False
    owned: tuple = ()
    fields: tuple = ()
    may_sign_in: bool = False


@dataclass(slots=True, eq=False)
class Entry:
    """A route: the function that answers, with the names around it.

    handler: a Value whose made is the Function, or a node. guards: (node, names) or
    Values that run before. args: what the function gets.
    """

    framework: str
    method: str
    pattern: str
    unit: Unit
    node: Node
    names: Names
    handler: object = None
    guards: list = field(default_factory=list)
    args: list = field(default_factory=list)
    name: str = ""
    open: bool = False  # the code says that everybody may use it
    ignored: bool = False
    signed: bool = False
    role: bool = False
    unsure: bool = False
    owner: bool = False
    extra: list = field(default_factory=list)  # queries that a base class makes
    given: dict | None = None
    distant: bool = False
    loose: bool = False  # its router is in no app that the code shows
    marked: frozenset = frozenset()  # what decorators of NestJS say to the guards
    within: object = None  # the class that has this route
    ninja: bool = False  # Django Ninja, where auth= says who may come in


def pack(content):
    """What stays of one file: its text, packed, and which words are in it."""
    found, current = {}, None
    for line in content.split(b"\n") if b"class " in content else ():
        if start := PYTHON_CLASS.match(line):
            current = start[1]
            if PERSON.search(line):
                found.setdefault(current, []).append(b"password")
        elif current and (field := PYTHON_FIELD.match(line)):
            found.setdefault(current, []).append(field[1])
    listed = [(name, b"\n".join(fields)) for name, fields in found.items()]
    return Source(
        zlib.compress(content, 1),
        bool(ROUTE_WORDS.search(content)),
        bool(ADDRESSED.search(content)),
        bool(PROXY.search(content)),
        bool(TRUSTS_ALL.search(content)),
        bool(SIGNS_IN.search(content)),
        owners([*listed, *MADE.findall(content)]),
        tuple(objects(content)),
        bool(MAY_SIGN_IN.search(content)),
    )


def objects(content):
    """(name, what its fields hold) for the tables that a JavaScript program describes."""
    if (
        b"Schema" not in content
        and b"Table(" not in content
        and b"@Entity" not in content
    ):
        return
    known = {}
    for shape in OBJECTS:
        for start in shape.finditer(content):
            names, depth = set(), 0
            for part in IN_OBJECT.finditer(
                content, start.end(), start.end() + MAX_OBJECT
            ):
                if part[1]:
                    if depth == 1:
                        names.add(part[1].decode("ascii", "replace"))
                    continue
                depth += 1 if part[0] == b"{" else -1
                if depth == 0:
                    break
            known[start[1]] = held(names)
    for name, schema in SCHEMA_OF.findall(content):
        known[name] = known.get(schema, frozenset())
    for name, fields in known.items():
        if fields:
            yield model(name.decode("ascii", "replace")), fields


def tables(content):
    """The tables of a Prisma schema or of SQL."""
    return Source(owned=owners([*PRISMA.findall(content), *TABLE.findall(content)]))


def owners(found):
    """(name, words for an owner, whether it is a person who signs in, what its fields
    hold) for each table."""
    result = []
    for name, body in found:
        body = body.replace(b",", b"\n")
        words = {
            single(word.decode("ascii", "replace").lower())
            for word in OWNED.findall(body)
        }
        person = bool(PASSWORD.search(body))
        spelled = model(name.decode("ascii", "replace"))
        fields = held(n.decode("ascii", "replace") for n in FIELD_NAME.findall(body))
        result.append((spelled, tuple(sorted(words)), person, fields))
    return tuple(result)


def belongs(listed):
    """Which records belong to somebody who can sign in, and which to somebody else.

    A sale may have a customer who is only an entry in a list. A team counts if people
    are in it, by a list of members or by a field of the person who signs in.
    """
    known = {}
    for name, owned, person in listed:
        before = known.get(name, (set(), False))
        known[name] = before[0] | {*owned}, before[1] or person
    joined = {
        w for owned, person in known.values() if person or owned & DIRECT for w in owned
    }

    def counts(word, depth=0):
        word = "organization" if word in ("org", "organisation") else word
        if word in DIRECT or word not in known or word in joined or known[word][1]:
            return True
        return depth < 3 and any(counts(w, depth + 1) for w in known[word][0])

    mine = {name for name, (owned, _) in known.items() if any(map(counts, owned))}
    return mine, {name for name, (owned, _) in known.items() if owned} - mine


def last(node):
    """The last name of what is called: b for a.b(...) and for b."""
    while isinstance(node, Call):
        node = node.func
    return (getattr(node, "name", None) or "")[:MAX_NAME]


def text_of(node):
    return (
        node.value if isinstance(node, Const) and isinstance(node.value, str) else None
    )


def together(names, links):
    """names, and what is linked to one of them, however many links are between."""
    names, by_name = {*names}, {}
    for link in links:
        for name in link:
            by_name.setdefault(name, []).append(link)
    waiting = [*names]
    while waiting:
        for link in by_name.pop(waiting.pop(), ()):
            waiting += link - names
            names |= link
    return names


class App:
    """All files of one project, read again when they are needed."""

    def __init__(self, sources, locate):
        """sources: {path: Source}. locate(path, module) gives a path or None."""
        self.sources, self.locate = sources, locate
        self.units = {}
        self.flow = Flow(self)
        tables = [table for source in sources.values() for table in source.owned]
        listed = [table[:3] for table in tables]
        self.fields = {}
        described = [table for source in sources.values() for table in source.fields]
        for name, fields in [*((t[0], t[3]) for t in tables), *described]:
            self.fields[name] = self.fields.get(name, frozenset()) | fields
        mine, self.others = belongs(listed)
        self.flow.owned |= mine
        self.entries = []
        self.events, self.parents, self.shared = {}, {}, {}
        self.scopes, self.homes = {}, {}
        self.guarded, self.known, self.held = {}, {}, {}
        self.own_routers, self.fronts = set(), {}
        self.mounted = {}  # {router: the call that puts it into an api of Django Ninja}
        self.reflected, self.nest_applied = {}, []
        self.wide = set()  # what stands in front of a whole app or router
        self.partly = set()  # files that were not followed to the end
        self.start = time.process_time()
        self.flask_all, self.nest_all, self.fastapi_all = [], [], []

    def unit(self, path):
        if path not in self.units:
            source = self.sources.get(path)
            self.units[path] = None
            if source is not None and source.packed:
                try:
                    content = zlib.decompress(source.packed)
                    self.units[path] = access_reader.read(path, content)
                except RecursionError:
                    self.partly.add(path)
        return self.units[path]

    def text(self, unit):
        return zlib.decompress(self.sources[unit.path].packed)

    def find(self, unit, module):
        path = self.locate(unit.path, module)
        return self.unit(path) if path else None

    # Finding

    def collect(self):
        def order(path):
            # What is a route by its name comes first, in case the time ends.
            return not (APP_FILE.fullmatch(path) or path.endswith("urls.py")), path

        for path in sorted(self.sources, key=order):
            source = self.sources[path]
            named = APP_FILE.fullmatch(path) or PAGES_FILE.fullmatch(path)
            if not source.routes and not named:
                continue
            unit = self.unit(path)
            if unit is None:
                continue
            for finder in self.python if unit.python else self.script:
                try:
                    finder(self, unit)
                except Exception:
                    # One file that is not understood must not cost all others.
                    self.partly.add(path)
            if len(self.entries) > MAX_ROUTES or self.late(COLLECTING):
                self.partly.update(p for p, s in self.sources.items() if s.routes)
                del self.entries[MAX_ROUTES:]
                break
        self.connect()
        return self.entries

    def add(self, *args, **more):
        entry = Entry(*args, **more)
        self.entries.append(entry)
        return entry

    # Next.js

    def next(self, unit):
        module = self.flow.module(unit)
        found = APP_FILE.fullmatch(unit.path)
        client = any(
            isinstance(n, Const) and n.value == "use client" for n in unit.nodes[:40]
        )
        if client:
            return
        if found and found[3] == "route":
            for method in EXPORTED:
                if method in unit.exports:
                    self.next_entry(
                        unit,
                        method,
                        method,
                        self.address(found[2]),
                        found[1],
                        [request(), chosen("context")],
                    )
        elif found and found[3] == "page" and "default" in unit.exports:
            entry = self.next_entry(
                unit,
                "PAGE",
                "default",
                self.address(found[2]),
                found[1],
                [chosen("props")],
            )
            folder = found[1] + "app/" + found[2]
            while entry and folder.startswith(found[1] + "app/"):
                for ending in ("tsx", "jsx", "js", "ts"):
                    layout = self.unit(f"{folder}layout.{ending}")
                    if layout is not None and "default" in layout.exports:
                        entry.guards.append(self.flow.member(layout, "default"))
                folder = folder[:-1].rpartition("/")[0] + "/"
        elif found := PAGES_FILE.fullmatch(unit.path):
            pattern = "/" + self.address(found[2]).strip("/")
            if found[2].startswith("api/") and "default" in unit.exports:
                self.next_entry(
                    unit,
                    "ANY",
                    "default",
                    pattern,
                    found[1],
                    [request(), Value(path=("res",))],
                )
            elif "getServerSideProps" in unit.exports:
                self.next_entry(
                    unit, "PAGE", "getServerSideProps", pattern, found[1], [request()]
                )
        for name in unit.exports if unit.server and not found else ():
            value = self.flow.member(unit, name)
            if isinstance(value.made, Function):
                self.action(unit, value, name, value.unit)
        if not unit.server and b"use server" in self.text(unit):
            for node, around in self.functions(unit):
                if access_reader.directive(node.body):
                    names = self.scope(unit, around)
                    self.action(
                        unit,
                        Value(made=node, unit=unit, env=names, path=(node.name or "",)),
                        node.name or "",
                        unit,
                    )
        del module

    def action(self, unit, value, name, home):
        given = {key: chosen(key) for key, _ in value.made.parameters}
        value = Value(
            made=value.made,
            unit=value.unit,
            env=value.env,
            own=value.own,
            path=(name,),
            given=given,
        )
        self.add(
            "Next.js",
            "ACTION",
            "",
            home,
            value.made,
            self.flow.module(home),
            value,
            name=name,
        )

    @staticmethod
    def address(folders):
        kept = []
        for part in folders.strip("/").split("/"):
            if part.startswith(("(", "@")) or part in ("", "index"):
                continue
            if part.startswith("["):
                part = ":" + part.strip("[].")
            kept.append(part)
        return "/" + "/".join(kept)

    def next_entry(self, unit, method, exported, pattern, root, args):
        value = self.flow.member(unit, exported)
        node = value.made if isinstance(value.made, Function) else None
        inner = [v for v in value.inner if isinstance(v.made, Function)]
        if node is None and not inner:
            return None
        node = node or inner[0].made
        home = value.unit or inner[0].unit or unit
        if home is not unit:
            # A wrapper of another file: the route stands where it is exported.
            node = unit.exports[exported]
            node = unit.names.get(getattr(node, "name", ""), node) or node
            home = unit
        name = "" if exported in EXPORTED else getattr(node, "name", "") or ""
        entry = self.add(
            "Next.js",
            method,
            pattern,
            home,
            node,
            self.flow.module(unit),
            value,
            args=args,
            name=name,
        )
        self.front(entry, root, pattern)
        return entry

    def front(self, entry, root, pattern):
        """middleware.ts, if it runs for this address."""
        for folder in dict.fromkeys((root, root.removesuffix("src/"), root + "src/")):
            for name in ("middleware", "proxy"):
                for ending in ("ts", "js", "mjs"):
                    unit = self.unit(f"{folder}{name}.{ending}")
                    if unit is None:
                        continue
                    if self.runs_for(unit, pattern):
                        # What it checks is the same for every address.
                        self.middleware(entry, unit, name, pattern)
                        entry.distant = entry.signed
                    return

    def runs_for(self, unit, pattern):
        """Whether config.matcher takes this address. True also if that is not clear."""
        config = unit.names.get("config")
        if not isinstance(config, Table):
            return True
        for key, value in config.pairs:
            if isinstance(key, Const) and key.value == "matcher":
                items = value.items if isinstance(value, Group) else [value]
                texts = []
                for item in items:
                    if isinstance(item, Table):
                        item = next(
                            (
                                v
                                for k, v in item.pairs
                                if getattr(k, "value", "") == "source"
                            ),
                            None,
                        )
                    texts.append(text_of(item))
                return any(text is None or fits(text, pattern) for text in texts)
        return True

    def written(self, unit):
        """Addresses and names in middleware.ts, the same for every route."""
        opened, texts, calls = [], [], set()
        waiting = [(node, False) for node in unit.nodes]
        for module in sorted(
            {n.module for n in unit.names.values() if isinstance(n, From)}
        ):
            if (other := self.find(unit, module)) and "/api/" not in other.path:
                if re.search(b"nextUrl|pathname", self.text(other)):
                    waiting += [(node, False) for node in other.nodes]
        while waiting:
            node, inside = waiting.pop()
            text = text_of(node)
            if isinstance(node, Assign) and isinstance(node.target, Name):
                listed = isinstance(node.value, (Group, Call, Table))
                inside = inside or listed and bool(OPENED.search(node.target.name))
            if text and text.startswith("/"):
                (opened if inside else texts).append(text)
            elif isinstance(node, Call):
                calls.add(last(node))
            waiting += [(part, inside) for part in parts_of(node)]
        config = unit.names.get("config")
        if isinstance(config, Table):
            for text in [text_of(node) for node in self.every([config])]:
                if text in texts:
                    texts.remove(text)
        negated = any(isinstance(n, access_reader.Not) for n in self.every(unit.nodes))
        public = any(
            re.search("(?i)public|open|allowed|except|ignore|skip", w)
            for w in (*calls, *unit.names, *self.locals(unit))
        )
        return opened, texts, calls, negated, public

    def middleware(self, entry, unit, name, pattern):
        exported = next(
            (n for n in ("default", name, "middleware", "proxy") if n in unit.exports),
            None,
        )
        if exported is None:
            return
        value = self.flow.member(unit, exported)
        if unit.path not in self.fronts:
            self.fronts[unit.path] = self.written(unit)
        opened, texts, calls, negated, public = self.fronts[unit.path]

        def names_it(listed):
            return any(
                fits(text, pattern)
                or text != "/"
                and pattern.startswith(text.rstrip("/") + "/")
                for text in listed
            )

        if opened and unit.path not in self.known:
            self.known[unit.path] = self.checks(value)
        if opened and self.known[unit.path]:
            # A list of open addresses: everything else needs a sign-in.
            if names_it(texts):
                entry.unsure = True
            elif not names_it(opened):
                entry.signed = True
            return
        clerk = {"clerkMiddleware", "authMiddleware"} & calls
        if (
            "clerkMiddleware" in clerk
            and not {"protect", "auth", "redirectToSignIn"} & calls
        ):
            return  # Clerk alone lets everybody in
        if unit.path not in self.known:
            self.known[unit.path] = self.checks(value)
        if not self.known[unit.path]:
            return
        listed = [
            text
            for text in texts
            if fits(text, pattern)
            or text != "/"
            and pattern.startswith(text.rstrip("/") + "/")
        ]

        if clerk or texts:
            if (
                public
                or not listed
                and negated
                and not any("protect" in n.lower() for n in (*calls, *unit.names))
            ):
                # A list of open addresses, or one that was not understood.
                if public and listed:
                    return
                if public:
                    entry.signed = True
                else:
                    entry.unsure = True
                return
            if listed:
                entry.signed = True
            return
        entry.signed = True

    def locals(self, unit):
        for node in self.every(unit.nodes):
            if isinstance(node, Assign) and isinstance(node.target, Name):
                yield node.target.name

    def checks(self, value):
        """Whether this function checks a sign-in in any way."""
        flow, before = self.flow, self.flow.seen
        flow.seen, unit = Seen(), flow.unit
        try:
            self.invoke(value, [request(), Value(path=("event",))])
            seen = flow.seen
            return seen.signed or seen.identified or seen.secret or seen.unsure
        except (TooLong, RecursionError):
            return True
        finally:
            flow.seen, flow.unit = before, unit

    # Walking

    @staticmethod
    def every(nodes):
        waiting = [*nodes]
        while waiting:
            node = waiting.pop()
            yield node
            waiting += parts_of(node)

    def functions(self, unit):
        """Every function, with the functions around it."""
        for node, around, _ in self.walk(unit):
            if isinstance(node, Function):
                yield node, around

    def walk(self, unit):
        """Yield (node, functions around it, name it is assigned to)."""
        waiting = [(node, (), None) for node in reversed(unit.nodes)]
        while waiting:
            node, around, holder = waiting.pop()
            yield node, around, holder
            if isinstance(node, Function):
                around = (*around, node)
                if len(around) > 6:
                    continue
            holder = None
            if isinstance(node, Assign) and isinstance(node.target, Name):
                holder = node.target.name
            elif isinstance(node, (Block, access_reader.Other)):
                holder = None
            waiting += [(part, around, holder) for part in reversed([*parts_of(node)])]

    def scope(self, unit, around):
        if not around:
            return self.flow.module(unit)
        key = tuple(map(id, around))
        if key not in self.scopes:
            names = Names(unit, self.scope(unit, around[:-1]))
            self.scopes[key] = names
            function = around[-1]
            for name, default in function.parameters:
                kind = default.type if isinstance(default, Typed) else None
                names.known[name] = self.flow.typed(kind, name, unit)
            flow, seen, home = self.flow, self.flow.seen, self.flow.unit
            flow.seen, flow.unit = Seen(), unit
            flow.seen.steps = MAX_STEPS - FEW_STEPS
            try:
                for node in function.body:
                    if isinstance(node, (Assign, Function)):
                        flow.value(node, names)
            except (TooLong, RecursionError):
                pass
            finally:
                flow.seen, flow.unit = seen, home
        return self.scopes[key]

    # Express, Fastify and Hono

    def router(self, unit, node, around, holder, hops=0):
        """Which router a call belongs to, the same key in every file."""
        while isinstance(node, Call) and isinstance(node.func, Attr):
            if node.func.name == "Router" or last(node) in ("Hono", "Router"):
                break
            node = node.func.base
        if isinstance(node, Call):
            if last(node) == "require" and node.args:
                other = self.find(unit, text_of(node.args[0]) or "")
                return self.exported(other, "default") if other and hops < 8 else None
            return unit.path, 0, holder or "default"
        if isinstance(node, Attr):
            if isinstance(node.base, Name) and isinstance(
                unit.names.get(node.base.name), From
            ):
                home = unit.names[node.base.name]
                other = None
                if unit.python and home.member:
                    # from routers import notes, and then notes.router
                    below = self.flow.below(home.module, home.member)
                    other = self.find(unit, below)
                other = other or self.find(unit, home.module)
                return self.exported(other, node.name) if other else None
            return unit.path, 0, f"{last(node.base)}.{node.name}"
        if not isinstance(node, Name):
            return None
        for function in reversed(around):
            names = [name for name, _ in function.parameters]
            if node.name in names or any(
                isinstance(n, Assign) and node.name in access_reader.declared(n)
                for n in function.body
            ):
                return unit.path, id(function), node.name
        return self.origin(unit, node.name)

    def origin(self, unit, name, hops=0):
        node = unit.names.get(name)
        if isinstance(node, From) and hops < 8:
            other = self.find(unit, node.module)
            return (
                self.exported(other, node.member or "default", hops + 1)
                if other
                else None
            )
        if isinstance(node, Call) and last(node) == "require" and node.args:
            other = self.find(unit, text_of(node.args[0]) or "")
            return self.exported(other, "default", hops + 1) if other else None
        if (
            isinstance(node, Attr)
            and isinstance(node.base, Call)
            and last(node.base) == "require"
        ):
            other = (
                self.find(unit, text_of(node.base.args[0]) or "")
                if node.base.args
                else None
            )
            return self.exported(other, node.name, hops + 1) if other else None
        return unit.path, 0, name

    def exported(self, unit, name, hops=0):
        if unit.python:
            return self.origin(unit, name, hops + 1) if hops < 8 else None
        node = unit.exports.get(name)
        if node is None and name != "default" and hops < 8:
            for module in unit.stars:
                other = self.find(unit, module)
                found = other and self.exported(other, name, hops + 1)
                if found and self.shown(found):
                    return found
        if node is None and name == "default" and len(unit.exports) == 1:
            node = next(iter(unit.exports.values()))
        if isinstance(node, From) and hops < 8:
            other = self.find(unit, node.module)
            return (
                self.exported(other, node.member or "default", hops + 1)
                if other
                else None
            )
        if isinstance(node, Name):
            return self.origin(unit, node.name, hops + 1)
        return unit.path, 0, name

    def shown(self, key):
        """What a router was made with, if the project shows it."""
        unit = self.unit(key[0])
        return unit and (unit.names.get(key[2]) or unit.exports.get(key[2]))

    def express(self, unit):
        if unit.path.endswith(".d.ts") or APP_FILE.fullmatch(unit.path):
            return
        for node, around, holder in self.walk(unit):
            if not isinstance(node, Call) or not isinstance(node.func, Attr):
                continue
            verb, args = node.func.name, node.args
            if verb not in WIRING or not args:
                continue
            if not wires(node):
                continue
            names = self.scope(unit, around)
            if verb in VERBS and len(args) >= 1:
                self.verb(unit, node, names, around, holder)
            elif verb in ("use", "register", "addHook", "route", "decorate"):
                key = self.router(unit, node.func.base, around, holder)
                if key is None:
                    continue
                if verb == "route" and len(args) == 1 and isinstance(args[0], Table):
                    self.fastify_route(unit, node, names, key, args[0])
                elif verb in ("use", "register", "route"):
                    self.use(unit, node, names, around, key, verb)
                elif verb == "addHook" and len(args) > 1 and text_of(args[0]) in HOOKS:
                    self.events.setdefault(key, []).append(
                        ((0, 0), "", [(args[1], names)])
                    )

    def verb(self, unit, node, names, around, holder):
        func, args = node.func, [*node.args]
        pattern = text_of(args[0])
        if pattern is None and isinstance(args[0], Group) and args[0].items:
            pattern = text_of(args[0].items[0])
        base = func.base
        if pattern is None:
            # router.route("/x").get(handler)
            inner = base
            while (
                isinstance(inner, Call)
                and isinstance(inner.func, Attr)
                and inner.func.name in VERBS
            ):
                inner = inner.func.base
            if not (isinstance(inner, Call) and last(inner) == "route" and inner.args):
                return
            pattern = text_of(inner.args[0])
            if pattern is None:
                return
        else:
            args = args[1:]
        if not args or not (pattern == "" or pattern.startswith(("/", "*", ":"))):
            return
        *front, handler = args
        guards = []
        options = front[0] if len(front) == 1 and isinstance(front[0], Table) else None
        if options is not None:
            guards = [
                (v, names)
                for k, v in options.pairs
                if getattr(k, "value", None) in HOOKS
            ]
        else:
            guards = [(n, names) for n in front]
        if not self.answers(handler, unit, names):
            return
        key = self.router(unit, base, around, holder)
        guards = self.group(key) + guards
        self.script_entry(
            unit, node, names, key, VERBS[func.name], pattern, handler, guards
        )

    def group(self, key):
        """const adminRoutes = groups.group(adminOnly): what it was made with."""
        unit = self.unit(key[0]) if key and not key[1] else None
        node = unit.names.get(key[2]) or unit.exports.get(key[2]) if unit else None
        while isinstance(node, Typed):
            node = node.value
        if not isinstance(node, Call) or self.is_router(node):
            return []
        names = self.flow.module(unit)
        return [
            (arg, names)
            for arg in node.args
            if isinstance(arg, (Name, Attr, Call, Function, Group))
        ]

    def answers(self, node, unit, names):
        """Whether this can be the function that answers a request."""
        if isinstance(node, Function):
            return True
        if isinstance(node, Table) or isinstance(node, Const):
            return False
        value = self.quiet(node, names)
        if isinstance(value.made, Function) or value.inner:
            return True
        return isinstance(node, Group) and bool(value.inner)

    def quiet(self, node, names):
        flow, seen, unit = self.flow, self.flow.seen, self.flow.unit
        flow.seen, flow.unit = Seen(), names.unit
        try:
            return flow.value(node, names)
        except (TooLong, RecursionError):
            return EMPTY
        finally:
            flow.seen, flow.unit = seen, unit

    def script_entry(self, unit, node, names, key, method, pattern, handler, guards):
        framework = self.framework(unit, key)
        args = (
            [request()]
            if framework == "Hono"
            else [request(), Value(path=("res",)), Value(path=("next",))]
        )
        entry = self.add(
            framework, method, pattern, unit, node, names, handler, guards, args
        )
        entry.name = getattr(handler, "name", None) or ""
        self.homes[id(entry)] = key, (node.line, node.column)

    def framework(self, unit, key):
        text = b""
        for path in dict.fromkeys((key[0] if key else unit.path, unit.path)):
            source = self.sources.get(path)
            text += zlib.decompress(source.packed) if source else b""
        lower = text.lower()
        if b"hono" in lower:
            return "Hono"
        return (
            "Fastify" if b"fastify" in lower and b"express" not in lower else "Express"
        )

    def fastify_route(self, unit, node, names, key, table):
        found = {k.value: v for k, v in table.pairs if isinstance(k, Const)}
        if "handler" not in found:
            return
        method = found.get("method")
        method = text_of(method) if method is not None else None
        guards = [(v, names) for k, v in found.items() if k in HOOKS]
        pattern = text_of(found.get("url")) or text_of(found.get("path")) or ""
        self.script_entry(
            unit, node, names, key, method or "ANY", pattern, found["handler"], guards
        )

    def use(self, unit, node, names, around, key, verb):
        args, prefix = [*node.args], ""
        if args and text_of(args[0]) is not None:
            prefix = text_of(args.pop(0))
        elif (
            args
            and isinstance(args[0], Group)
            and args[0].items
            and text_of(args[0].items[0])
        ):
            args.pop(0)
            prefix = "?"
        if verb == "register":
            for option in args[1:]:
                if isinstance(option, Table):
                    for name, value in option.pairs:
                        if getattr(name, "value", None) == "prefix":
                            prefix = text_of(value) or ""
            args = args[:1]
        place, guards = (node.line, node.column), []
        for arg in args:
            child = self.child(unit, arg, names, around)
            if child is None:
                guards.append((arg, names))
                self.wide.add(id(arg))
                continue
            target, shared = child
            if target != key:
                self.parents.setdefault(target, []).append(
                    (key, place, prefix, [*guards])
                )
                if shared:
                    self.shared.setdefault(key, []).append((target, place))
        if guards and verb == "use" and prefix != "?":
            self.events.setdefault(key, []).append((place, prefix, guards))

    def child(self, unit, node, names, around):
        """The router or plugin that is put into another one, or None for a middleware."""
        shared = isinstance(node, Call) and last(node) in ("fp", "fastifyPlugin")
        if shared and node.args:
            node = node.args[0]
        if isinstance(node, Function) and 0 < len(node.parameters) < 3 and shared:
            return (unit.path, id(node), node.parameters[0][0]), shared
        if (
            isinstance(node, (Name, Attr))
            or isinstance(node, Call)
            and last(node) in ("require", "import")
        ):
            key = self.router(unit, node, around, None)
            if key is None:
                return None
            other = self.unit(key[0])
            made = (
                other.names.get(key[2], other.exports.get(key[2]))
                if other and not key[1]
                else None
            )
            if (
                isinstance(made, Call)
                and last(made) in ("fp", "fastifyPlugin")
                and made.args
            ):
                shared, made = True, made.args[0]
                if isinstance(made, Name):
                    made = other.names.get(made.name)
            if isinstance(made, Function):
                first = made.parameters[0][0] if made.parameters else ""
                if re.fullmatch(
                    "(?i)fastify|app|server|instance|router|api|f|parameter 0", first
                ) and not re.fullmatch("(?i)req.*", first):
                    return (other.path, id(made), first), shared
                return None
            if made is not None and self.is_router(made):
                return key, shared
            return (
                (key, shared)
                if key[1] and self.is_router(self.local(unit, key))
                else None
            )
        if isinstance(node, Call):
            value = self.quiet(node.func, names)
            if isinstance(value.made, Function):
                for item in value.made.body:
                    if isinstance(item, Return) and isinstance(item.value, Name):
                        key = value.unit.path, id(value.made), item.value.name
                        if self.is_router(self.local(value.unit, key)):
                            return key, False
        return None

    def local(self, unit, key):
        for function in (n for n in self.every(unit.nodes) if id(n) == key[1]):
            for node in function.body:
                if (
                    isinstance(node, Assign)
                    and getattr(node.target, "name", None) == key[2]
                ):
                    return node.value
        return None

    @staticmethod
    def is_router(node):
        while isinstance(node, Typed):
            node = node.value
        while (
            isinstance(node, Call)
            and isinstance(node.func, Attr)
            and last(node) not in ("Router", "Hono")
        ):
            node = node.func.base
        return isinstance(node, Call) and last(node) in (
            "Router",
            "Hono",
            "express",
            "fastify",
            "Fastify",
            "OpenAPIHono",
            "PromiseRouter",
        )

    def connect(self):
        """Put what stands in front of the routers in front of their routes."""
        for entry in self.entries:
            home = self.homes.get(id(entry))
            if home is None or home[0] is None:
                continue
            key, place = home
            python = entry.unit.python
            if python:
                self.own_router(key)
            guards, prefix = [], ""
            for _ in range(8):
                pattern = join(prefix, entry.pattern)
                found = self.in_front(key, place, pattern, python)
                guards = found + guards
                above = self.parents.get(key, ())
                if not above:
                    entry.loose = self.is_loose(key)
                    break
                if len(above) > 1:
                    # The way with the fewest checks counts.
                    above = sorted(
                        above,
                        key=lambda a: (
                            len(a[3]) + len(self.in_front(a[0], a[1], "", python))
                        ),
                    )
                key, place, more, front = above[0]
                guards = [*front, *guards]
                prefix = join(more, prefix)
            entry.pattern = join(prefix, entry.pattern)
            entry.guards = guards + entry.guards
        checked = any(
            MAY_CHECK.search(word)
            and AUTH.fullmatch(word)
            and not NO_CHECK.fullmatch(word)
            for events in self.events.values()
            for _, _, guards in events
            for guard in guards
            if isinstance(guard, tuple) and (word := last(guard[0]))
        )
        for entry in self.entries:
            # Something checks in front of an app, and this router is in none we know.
            entry.unsure |= entry.loose and checked and not entry.unit.python

    def is_loose(self, key):
        """Whether this is a router that nothing puts into an app."""
        unit = self.unit(key[0])
        made = unit and (self.local(unit, key) if key[1] else self.shown(key))
        while isinstance(made, Typed):
            made = made.value
        return isinstance(made, Call) and last(made) in (
            "Router",
            "PromiseRouter",
            "Blueprint",
            "APIRouter",
        )

    def own_router(self, key):
        """class Safe(Blueprint) that adds a check to itself when it is made."""
        if key in self.own_routers:
            return
        self.own_routers.add(key)
        unit = self.unit(key[0])
        node = unit and (self.local(unit, key) if key[1] else unit.names.get(key[2]))
        if not isinstance(node, Call) or last(node) in (
            "Blueprint",
            "Flask",
            "APIRouter",
        ):
            return
        value = self.quiet(node.func, self.flow.module(unit))
        if not isinstance(value.made, Class):
            return
        for part, home in self.line(value.made, value.unit):
            for item in self.every(part.body):
                if (
                    isinstance(item, Call)
                    and isinstance(item.func, Attr)
                    and item.func.name == "before_request"
                    and getattr(item.func.base, "name", "") == "self"
                    and item.args
                ):
                    guard = item.args[0], self.flow.module(home)
                    self.events.setdefault(key, []).append(((0, 0), "", [guard]))

    def in_front(self, key, place, pattern, python):
        found = []
        for at, prefix, guards in self.events.get(key, ()):
            if (python or at < place) and covers(prefix, pattern):
                found += guards
        for child, at in self.shared.get(key, ()):
            for _, prefix, guards in self.events.get(child, ()):
                if at < place and covers(prefix, pattern):
                    found += guards
        return found

    # NestJS

    def nest(self, unit):
        source = zlib.decompress(self.sources[unit.path].packed)
        if b"APP_GUARD" in source or b"useGlobalGuards" in source:
            for node, around, _ in self.walk(unit):
                if not isinstance(node, (Table, Call)):
                    continue
                names = self.scope(unit, around)
                if isinstance(node, Table):
                    pairs = {getattr(k, "value", None): v for k, v in node.pairs}
                    if last(pairs.get("provide")) == "APP_GUARD":
                        guard = pairs.get("useClass") or pairs.get("useExisting")
                        self.nest_all += [(guard, names)] if guard is not None else []
                elif isinstance(node, Call) and last(node) == "useGlobalGuards":
                    self.nest_all += [(a, names) for a in node.args]
        if b".forRoutes" in source:
            for node, around, _ in self.walk(unit):
                if isinstance(node, Call) and last(node) == "forRoutes":
                    self.nest_middleware(node, self.scope(unit, around))
        if b"@Controller" not in source:
            return
        module = self.flow.module(unit)
        for node in [*unit.names.values(), unit.exports.get("default")]:
            if not isinstance(node, Class):
                continue
            above = unit.decorators.get(id(node), ())
            root = next((d for d in above if last(d) == "Controller"), None)
            if root is None:
                continue
            prefix = (
                first_text(root.args[0]) if isinstance(root, Call) and root.args else ""
            )
            own = Value(made=node, unit=unit, kind="object", path=(node.name or "",))
            for method in node.body:
                marked = (
                    unit.decorators.get(id(method), ())
                    if isinstance(method, Function)
                    else ()
                )
                verb = next(
                    (
                        d
                        for d in marked
                        if last(d).lower() in VERBS
                        and last(d) != "all"
                        or last(d) == "All"
                    ),
                    None,
                )
                if verb is None:
                    continue
                pattern = (
                    first_text(verb.args[0])
                    if isinstance(verb, Call) and verb.args
                    else ""
                )
                guards = [
                    guard
                    for d in (*above, *marked)
                    for guard in self.nest_guards(d, module)
                ]
                value = Value(
                    made=method,
                    unit=unit,
                    env=module,
                    own=own,
                    path=(method.name or "",),
                    given=self.nest_given(unit, method, module),
                )
                entry = self.add(
                    "NestJS",
                    VERBS[last(verb).lower()],
                    join(prefix or "", pattern or ""),
                    unit,
                    method,
                    module,
                    value,
                    guards,
                    name=method.name or "",
                )
                entry.open = any(
                    OPEN_MARK.fullmatch(last(d)) for d in (*above, *marked)
                )
                entry.within = node
                entry.marked = frozenset().union(
                    *(self.nest_marks(d, module) for d in (*above, *marked))
                )

    def nest_guards(self, decorator, names):
        """The guards of a decorator, also of one that the project puts together."""
        if last(decorator) == "UseGuards":
            return [(arg, names) for arg in decorator.args]
        func = decorator.func if isinstance(decorator, Call) else decorator
        value = self.quiet(func, names)
        found = []
        if isinstance(value.made, Function):
            home = self.flow.module(value.unit)
            for node in self.every(value.made.body):
                if isinstance(node, Call) and last(node) == "UseGuards":
                    found += [(arg, home) for arg in node.args]
            if not found and self.nest_marks(decorator, names):
                return []  # it says something to a guard that stands elsewhere
        if last(decorator) in ("Auth", "Authenticated", "Roles", "Protected"):
            found = found or [(decorator, names)]
        return found

    def nest_middleware(self, node, names):
        """consumer.apply(A, B).forRoutes(NotesController, "files")"""
        guards, call = [], node.func
        while isinstance(call, Attr) and isinstance(call.base, Call):
            if last(call.base) == "apply":
                guards = [(arg, names) for arg in call.base.args]
            call = call.base.func
        classes, patterns = [], []
        waiting = [
            self.quiet(arg.base if isinstance(arg, Index) else arg, names)
            for arg in node.args
        ]
        while waiting:
            value = waiting.pop()
            if isinstance(value.made, Class):
                classes.append(value.made)
            elif value.table is not None:
                waiting += value.table.values()
            elif value.text is not None:
                patterns.append(value.text)
            else:
                patterns.append("*")  # not known, so it may be all of them
        self.nest_applied.append((guards, classes, patterns))

    def nest_marks(self, decorator, names, depth=0):
        """The keys that a decorator sets for the guards: SetMetadata("roles", ...)."""
        if last(decorator) == "SetMetadata" and isinstance(decorator, Call):
            key = self.quiet(decorator.args[0], names) if decorator.args else EMPTY
            return {key.text or ""}
        func = decorator.func if isinstance(decorator, Call) else decorator
        value = self.quiet(func, names)
        found = set()
        if isinstance(value.made, Function) and depth < 3:
            home = self.flow.module(value.unit)
            for node in self.every(value.made.body):
                if isinstance(node, Call):
                    found |= self.nest_marks(node, home, depth + 1)
        elif "createDecorator" in value.path:
            found.add("")
        return found

    def reflects(self, guard):
        """What a guard of NestJS reads from decorators, or None.

        The keys, and whether it lets a route on that has no such decorator.
        """
        value = self.quiet(*guard) if isinstance(guard, tuple) else EMPTY
        made = value.made
        if not isinstance(made, Class):
            return None
        if id(made) not in self.reflected:
            home = self.flow.module(value.unit)
            keys, holds, lets = set(), set(), False
            nodes = [*self.every(made.body)]
            for node in nodes:
                target = node.target if isinstance(node, Assign) else None
                for call in self.every([node.value]) if target is not None else [node]:
                    if (
                        isinstance(call, Call)
                        and isinstance(call.func, Attr)
                        and call.func.name in REFLECTS
                        and "reflector" in last(call.func.base).lower()
                    ):
                        key = self.quiet(call.args[0], home) if call.args else EMPTY
                        keys.add(key.text or "")
                        if isinstance(target, Name):
                            holds.add(target.name)
            for node in nodes:
                for test, path in (
                    zip(node.first, node.paths, strict=False)
                    if isinstance(node, Branch)
                    else ()
                ):
                    without = any(
                        isinstance(part, Not)
                        and any(
                            getattr(n, "name", "") in holds for n in self.every([part])
                        )
                        for part in self.every([test])
                    )
                    lets |= without and any(
                        isinstance(part, Return)
                        and isinstance(part.value, Const)
                        and part.value.value is True
                        for part in self.every([n for n in path if n is not None])
                    )
            self.reflected[id(made)] = made, (keys, lets) if keys else None
        return self.reflected[id(made)][1]

    def nest_front(self, entry):
        """The guards that do something for this route."""
        found, marked = [], {*entry.marked}
        for guards, classes, patterns in self.nest_applied:
            if any(node is entry.within for node in classes) or any(
                "*" in pattern or covers("/" + pattern.strip("/"), entry.pattern)
                for pattern in patterns
            ):
                found += guards
        for guard in (*self.nest_all, *entry.guards):
            known = self.reflects(guard)
            if known is None:
                found.append(guard)
                continue
            keys, lets = known
            same = keys & entry.marked or "" in keys | entry.marked and entry.marked
            marked -= keys if "" not in keys else marked
            if same or not lets:
                found.append(guard)
        if any(RIGHTS.search(key) for key in marked):
            entry.unsure = True  # nobody is seen who reads it
        return found

    def by_server(self, mark, names):
        """Whether a decorator of the project hands in what stands on the request."""
        value = self.quiet(Name(1, 1, mark), names)
        if "createParamDecorator" not in value.path or not value.inner:
            return False
        flow, seen = self.flow, self.flow.seen
        flow.seen = Seen()
        try:
            shown = flow.enter(value.inner[0], [EMPTY, request()], {}, None, "")
        except (TooLong, RecursionError):
            return False
        finally:
            flow.seen = seen
        known = everything(shown)
        return USER in known or bool(shown.path) and not known

    def nest_given(self, unit, method, names):
        given = {}
        found = unit.marks.get(id(method.parameters))
        marked = found[1] if found else {}
        for index, (name, _) in enumerate(method.parameters):
            for mark in marked.get(index, ()):
                if mark in ("Param", "Body", "Query", "UploadedFile", "UploadedFiles"):
                    given[name] = chosen(name)
                elif mark in ("Req", "Request"):
                    given[name] = request()
                elif mark in ("Headers", "Cookies"):
                    given[name] = Value(marks=frozenset((CRED,)), path=(name,))
                elif BY_USER.search(mark) or self.by_server(mark, names):
                    given[name] = Value(marks=frozenset((USER,)), path=(name,))
        return given

    # Flask and FastAPI

    def decorated(self, unit):
        module = self.flow.module(unit)
        for node, around, _ in self.walk(unit):
            if isinstance(node, Call):
                if isinstance(node.func, Attr) and node.func.name in PLACED:
                    self.python_call(unit, node, self.scope(unit, around), around)
                continue
            if not isinstance(node, (Function, Class)):
                continue
            decorators = unit.decorators.get(id(node), ())
            if not decorators:
                continue
            names = self.scope(unit, around)
            for index, decorator in enumerate(decorators):
                func = decorator.func if isinstance(decorator, Call) else decorator
                if not isinstance(func, Attr):
                    continue
                key = self.router(unit, func.base, around, None)
                if func.name in ("before_request", "before_app_request"):
                    value = Value(
                        made=node, unit=unit, env=names, path=(node.name or "",)
                    )
                    if (
                        func.name == "before_app_request"
                        or self.made_by(key) == "Flask"
                    ):
                        self.flask_all.append(value)
                    else:
                        self.events.setdefault(key, []).append(((0, 0), "", [value]))
                elif func.name == "middleware" and isinstance(decorator, Call):
                    self.fastapi_all.append(
                        Value(made=node, unit=unit, env=names, path=(node.name or "",))
                    )
                elif isinstance(decorator, Call) and func.name in (
                    *VERBS,
                    "route",
                    "api_route",
                ):
                    self.python_route(unit, node, names, decorators, index, key)
        del module

    def holders(self, unit):
        """{function: class around it}"""
        if unit.path not in self.held:
            self.held[unit.path] = {
                id(item): node
                for node in self.every(unit.nodes)
                if isinstance(node, Class)
                for item in node.body
                if isinstance(item, Function)
            }
        return self.held[unit.path]

    def made_by(self, key):
        """The class that a router variable was made from, such as Blueprint."""
        unit = self.unit(key[0]) if key else None
        if unit is None:
            return ""
        node = unit.names.get(key[2])
        if key[1]:
            node = self.local(unit, key)
        return last(node) if isinstance(node, Call) else ""

    def python_route(self, unit, node, names, decorators, index, key):
        decorator = decorators[index]
        first = (
            decorator.args[0]
            if decorator.args
            else decorator.named.get("path") or decorator.named.get("rule")
        )
        pattern = text_of(first)
        if (
            pattern is None
            and first is not None
            or pattern
            and not pattern.startswith("/")
        ):
            return
        made = self.made_by(key)
        name = decorator.func.name
        fast = (
            made in ("FastAPI", "APIRouter")
            or made not in ("Flask", "Blueprint", "Quart", "Namespace", "APIBlueprint")
            and (
                name != "route"
                and b"flask" not in zlib.decompress(self.sources[unit.path].packed)
            )
        )
        methods = decorator.named.get("methods")
        listed = (
            [text_of(m) for m in methods.items] if isinstance(methods, Group) else []
        )
        method = (
            VERBS.get(name)
            or next((m for m in listed if m and m.upper() != "GET"), "GET").upper()
        )
        routes = [d for d in decorators if last(d) in (*VERBS, "route", "api_route")]
        if isinstance(node, Class):
            self.python_class(unit, node, names, pattern or "", "Flask", key)
            return
        value = Value(made=node, unit=unit, env=names, path=(node.name or "",))
        if fast and made in ("NinjaAPI", "Router") and self.is_ninja(unit):
            value.given = {
                key: chosen(key) if i else request()
                for i, (key, _) in enumerate(node.parameters)
            }
            guards = [(d, names) for d in decorators if d not in routes]
            if "auth" in decorator.named:
                guards.append(("ninja", decorator.named["auth"], names))
            entry = self.add(
                "Django",
                method,
                pattern or "",
                unit,
                node,
                names,
                value,
                guards,
                name=node.name or "",
            )
            entry.ninja = True
        elif fast:
            value.given = self.fast_given(unit, node)
            guards = self.dependencies(decorator, names)
            holder = self.holders(unit).get(id(node))
            if holder is not None:
                value.own = Value(
                    made=holder, unit=unit, kind="object", path=(holder.name or "",)
                )
                for part, home in self.line(holder, unit):
                    around = self.flow.module(home)
                    for item in part.body:
                        if not isinstance(item, Assign):
                            continue
                        given = item.value
                        given = given.value if isinstance(given, Typed) else given
                        if last(given) in ("Depends", "Security"):
                            guards.append((given, around))
            guards += [(d, names) for d in decorators if d not in routes]
            entry = self.add(
                "FastAPI",
                method,
                pattern or "",
                unit,
                node,
                names,
                value,
                guards,
                name=node.name or "",
            )
        else:
            value.given = {key: chosen(key) for key, _ in node.parameters}
            below = [d for d in decorators[index + 1 :] if d not in routes]
            above = [d for d in decorators[:index] if d not in routes]
            entry = self.add(
                "Flask",
                method,
                pattern or "",
                unit,
                node,
                names,
                value,
                [(d, names) for d in below],
                name=node.name or "",
            )
            entry.ignored = any(
                AUTH.fullmatch(last(d)) and not NO_CHECK.fullmatch(last(d))
                for d in above
            )
            entry.open = any(OPEN_MARK.fullmatch(last(d)) for d in decorators)
        self.homes[id(entry)] = key, (node.line, node.column)

    def is_ninja(self, unit):
        return b"ninja" in self.text(unit)

    def ninja_front(self, entry):
        """The auth of the nearest router or api that has one. None there lets all in."""
        if any(isinstance(g, tuple) and g[0] == "ninja" for g in entry.guards):
            return []
        key = self.homes.get(id(entry), (None,))[0]
        for _ in range(6):
            unit = self.unit(key[0]) if key else None
            if unit is None:
                return []
            made = unit.names.get(key[2]) if not key[1] else self.local(unit, key)
            above = self.parents.get(key)
            for node, home in ((made, unit), self.mounted.get(key, (None, None))):
                if isinstance(node, Call) and "auth" in node.named:
                    names = self.flow.module(home)
                    return [("ninja", node.named["auth"], names)]
            key = above[0][0] if above else None
        return []

    @staticmethod
    def dependencies(call, names):
        listed = call.named.get("dependencies")
        return [(item, names) for item in getattr(listed, "items", ())]

    def fast_given(self, unit, node):
        given = {}
        kinds = unit.kinds.get(id(node), {})
        for name, default in node.parameters:
            if isinstance(default, Call) and last(default) in ("Depends", "Security"):
                continue
            kind = kinds.get(name)
            spelled = last(kind) if isinstance(kind, (Name, Attr)) else ""
            if isinstance(default, Call) and last(default) in ("Header", "Cookie"):
                address = "forwarded" in name or name == "x_real_ip"
                given[name] = Value(
                    marks=frozenset(("forwarded" if address else CRED,)), path=(name,)
                )
                continue
            if re.fullmatch(
                r"\w*(?:Request|Response|Session|BackgroundTasks|WebSocket|Connection|Database)",
                spelled,
            ):
                if spelled == "Request":
                    given[name] = request()
                continue
            if kind is not None and self.flow.injected(kind, unit) is not None:
                continue
            given[name] = chosen(name)
        return given

    def turns_away(self, function):
        """Whether it answers with 401 or 403, and not only when a request is too long."""
        return any(
            getattr(node, "value", 0) in (401, 403)
            if isinstance(node, Const)
            else re.search(
                "40[13]|(?i:unauth|forbid|denied)", getattr(node, "name", 0) or ""
            )
            for node in self.every([function])
        )

    def is_message(self, entry):
        """Whether a name on the way or something in the function speaks of a message."""
        file = entry.unit.path.rpartition("/")[2].partition(".")[0]
        if SENT_TO.intersection(words(f"{entry.pattern} {entry.name} {file}")):
            return True
        # Another service names the record in its message, a person in the address.
        handler = None if re.search("[:{<]", entry.pattern) else self.function(entry)
        for node in self.every([handler[0]] if handler else ()):
            said = text_of(node) or getattr(node, "name", None)
            if isinstance(said, str) and SENT.intersection(words(said[:MAX_SAID])):
                return True
        return False

    def python_call(self, unit, node, names, around):
        name, args = last(node), node.args
        base = node.func.base if isinstance(node.func, Attr) else None
        if name in ("APIRouter", "FastAPI", "Blueprint") and base is None:
            return
        if base is None:
            return
        if name == "add_router" and len(args) > 1 and self.is_ninja(unit):
            key = self.router(unit, base, around, None)
            spelled = text_of(args[1])
            if spelled:  # api.add_router("/notes/", "notes.api.router")
                module, _, member = spelled.rpartition(".")
                other = self.find(unit, module)
                child = self.exported(other, member) if other else None
            else:
                child = self.router(unit, args[1], around, None)
            if child and key and child != key:
                place = node.line, node.column
                prefix = "/" + (text_of(args[0]) or "").strip("/")
                self.parents.setdefault(child, []).append((key, place, prefix, []))
                self.mounted[child] = node, unit
        elif name in ("include_router", "register_blueprint") and args:
            key = self.router(unit, base, around, None)
            child = self.router(unit, args[0], around, None)
            if child and key and child != key:
                prefix = (
                    text_of(node.named.get("prefix") or node.named.get("url_prefix"))
                    or ""
                )
                self.parents.setdefault(child, []).append(
                    (
                        key,
                        (node.line, node.column),
                        prefix,
                        self.dependencies(node, names),
                    )
                )
        elif name in ("before_request", "before_app_request") and args:
            key = self.router(unit, base, around, None)
            value = self.quiet(args[0], names)
            if name == "before_app_request" or self.made_by(key) == "Flask":
                self.flask_all.append(value)
            else:
                self.events.setdefault(key, []).append(((0, 0), "", [value]))
        elif name == "add_middleware" and args:
            gate = self.quiet(args[0], names)
            for method in ("dispatch", "__call__"):
                if isinstance(gate.made, Class) and self.has(gate.made, method):
                    gate = self.flow.of_class(replace(gate, kind="object"), method)
                    if self.turns_away(gate.made):
                        self.fastapi_all.append(replace(gate, path=(last(args[0]),)))
                    break
        elif name == "add_url_rule":
            view = node.named.get("view_func") or (args[2] if len(args) > 2 else None)
            pattern = text_of(args[0]) if args else ""
            self.view(
                unit,
                view,
                names,
                pattern or "",
                "Flask",
                self.router(unit, base, around, None),
                node,
            )
        elif name == "add_resource" and args:
            pattern = text_of(args[1]) if len(args) > 1 else ""
            self.view(unit, args[0], names, pattern or "", "Flask", None, node)
        elif name == "register" and len(args) >= 2 and text_of(args[0]) is not None:
            value = self.quiet(args[1], names)
            if isinstance(value.made, Class) and value.kind != "object":
                self.python_class(
                    value.unit,
                    value.made,
                    self.flow.module(value.unit),
                    "/" + text_of(args[0]),
                    "Django",
                    None,
                )

    def prepared(self, key):
        """Dependencies that a router got when it was made: APIRouter(dependencies=[...])."""
        unit = self.unit(key[0]) if key else None
        node = unit.names.get(key[2]) if unit and not key[1] else None
        if isinstance(node, Call) and last(node) in ("APIRouter", "FastAPI"):
            return self.dependencies(node, self.flow.module(unit)), text_of(
                node.named.get("prefix")
            ) or ""
        if isinstance(node, Call) and last(node) == "Blueprint":
            return [], text_of(node.named.get("url_prefix")) or ""
        return [], ""

    # Django

    def django(self, unit):
        if "urlpatterns" not in unit.names:
            return
        module = self.flow.module(unit)
        for node in self.every(unit.nodes):
            if (
                not isinstance(node, Call)
                or last(node) not in ("path", "re_path", "url")
                or len(node.args) < 2
            ):
                continue
            if isinstance(node.args[1], Call) and last(node.args[1]) == "include":
                continue
            self.view(
                unit,
                node.args[1],
                module,
                "/" + (text_of(node.args[0]) or ""),
                "Django",
                None,
                node,
            )

    def view(self, unit, node, names, pattern, framework, key, place):
        """A view as a function, a class or either in a wrapper such as login_required."""
        if node is None:
            return
        inner, guards, actions = node, [], None
        while (
            isinstance(inner, Call)
            and last(inner) != "as_view"
            and len(inner.args) == 1
        ):
            guards.append((inner.func, names))
            inner = inner.args[0]
        if (
            isinstance(inner, Call)
            and last(inner) == "as_view"
            and isinstance(inner.func, Attr)
        ):
            shown = inner.args[0] if inner.args else None
            if isinstance(shown, Table):
                actions = {
                    text_of(item): VERBS.get(text_of(key) or "")
                    for key, item in shown.pairs
                }
            inner = inner.func.base
        value = self.quiet(inner, names)
        if isinstance(value.made, Class):
            self.python_class(
                value.unit,
                value.made,
                self.flow.module(value.unit),
                pattern,
                framework,
                key,
                guards,
                actions,
            )
        elif isinstance(value.made, Function):
            function, home = value.made, value.unit
            decorators = home.decorators.get(id(function), ())
            given = {name: chosen(name) for name, _ in function.parameters}
            if framework == "Django" and function.parameters:
                given[function.parameters[0][0]] = request()
            value = Value(
                made=function,
                unit=home,
                env=value.env,
                own=value.own,
                path=(function.name or "",),
                given=given,
            )
            around = self.flow.module(home)
            kept = [
                (d, around)
                for d in decorators
                if last(d)
                not in ("permission_classes", "authentication_classes", "api_view")
            ]
            entry = self.add(
                framework,
                "ANY",
                pattern,
                home,
                function,
                around,
                value,
                guards + kept,
                name=function.name or "",
            )
            entry.open = any(OPEN_MARK.fullmatch(last(d)) for d in decorators)
            for d in decorators:
                verb = {
                    "require_GET": "GET",
                    "require_safe": "GET",
                    "require_POST": "POST",
                }
                entry.method = verb.get(last(d), entry.method)
            rest = next((d for d in decorators if last(d) == "api_view"), None)
            if rest is not None:
                listed = (
                    [text_of(m) for m in getattr(rest.args[0], "items", ())]
                    if rest.args
                    else []
                )
                entry.method = next((m for m in listed if m and m != "GET"), "GET")
                own = next(
                    (
                        d
                        for d in decorators
                        if last(d) == "permission_classes" and d.args
                    ),
                    None,
                )
                self.permissions(
                    entry, own.args[0] if own is not None else None, around
                )
            if key is not None:
                self.homes[id(entry)] = key, (function.line, function.column)

    def permissions(self, entry, node, names, view=None):
        """permission_classes of Django REST framework, or what the settings say."""
        if node is None:
            found = self.settings("DEFAULT_PERMISSION_CLASSES")
            entry.signed |= bool(
                re.search("IsAuthenticated|IsAdmin|Permission", found)
            ) and ("OrReadOnly" not in found or entry.method not in ("GET", "ANY"))
            entry.role |= "IsAdmin" in found
            # A class of the project, or of a library: nobody sees here what it asks.
            entry.unsure |= any(
                re.search("Permission|^Is|Has", word.rpartition(".")[2])
                and not word.startswith("rest_framework.")
                for word in found.split()
            )
            return
        for item in getattr(node, "items", ()):
            # (IsMember | IsOwner) & HasToken: each of them can decide.
            for part in self.every([item]):
                if isinstance(part, (Name, Attr)) and part.name:
                    self.permission(entry, part, names, view, part is item)

    def permission(self, entry, node, names, view, alone):
        """One class in permission_classes."""
        name = node.name
        if name == "IsAuthenticatedOrReadOnly":
            entry.signed |= entry.method != "GET"
            return
        if re.search("IsAdmin", name):
            entry.role = True
        elif re.search("IsAuthenticated|HasAPIKey|TokenHas", name):
            entry.signed = True
        elif "AllowAny" in name:
            entry.open |= alone
            return
        value = self.quiet(node, names)
        shown = value.made if isinstance(value.made, Class) else None
        if shown is None:
            entry.unsure |= alone and not (entry.signed or entry.role)
            return
        methods = {
            part.name
            for above, _ in self.line(shown, value.unit)
            for part in above.body
            if isinstance(part, Function)
        }
        entry.owner |= "has_object_permission" in methods
        entry.unsure |= not methods
        if "has_permission" in methods:
            guard = self.flow.of_class(
                Value(made=shown, unit=value.unit, kind="object"), "has_permission"
            )
            given = {"request": request(), "view": view or EMPTY}
            entry.guards.append(replace(guard, given=given))

    def settings(self, name):
        """The words in a setting of Django, wherever the project has it."""
        found = []
        for path in self.sources:
            if "settings" not in path:
                continue
            unit = self.unit(path)
            for node in (
                (unit.names.get("REST_FRAMEWORK"), unit.names.get(name)) if unit else ()
            ):
                for part in self.every([node]) if node is not None else ():
                    if isinstance(part, Table):
                        for key, value in part.pairs:
                            if text_of(key) == name:
                                found += [text_of(n) or "" for n in self.every([value])]
                    elif part is node:
                        found += [text_of(n) or "" for n in self.every([node])]
        return " ".join(found)

    def line(self, node, unit):
        """A class and those it is built on, each with its file."""
        found = []
        while len(found) < 6 and all(node is not known for known, _ in found):
            found.append((node, unit))
            above = self.flow.parent(node, unit)
            if above is None:
                break
            node, unit = above.made, above.unit
        return found

    def python_class(
        self, unit, node, names, pattern, framework, key, guards=(), actions=None
    ):
        """The routes of a class of views. actions: {method of the class: verb}, if the
        address says which of them it takes."""
        flow = self.flow
        own = Value(made=node, unit=unit, kind="object", path=(node.name or "",))
        bases = flow.bases(node, unit)
        fields = {
            item.target.name: item.value
            for item in node.body
            if isinstance(item, Assign) and isinstance(item.target, Name)
        }
        methods = {item.name: item for item in node.body if isinstance(item, Function)}
        rest = any(re.search("APIView|ViewSet", base) for base in bases)
        decorators = unit.decorators.get(id(node), ())
        front = [*guards]
        for part, home in self.line(node, unit):
            for item in part.body:
                if isinstance(item, Assign) and getattr(item.target, "name", "") in (
                    "decorators",
                    "method_decorators",
                ):
                    around = flow.module(home)
                    front += [(n, around) for n in getattr(item.value, "items", ())]
        for d in decorators:
            if last(d) == "method_decorator" and isinstance(d, Call) and d.args:
                front.append((d.args[0], names))
        mixed = [
            b
            for b in bases
            if re.search(
                "(?i)login_?required|permission_?required|user_?passes_?test|access_?mixin|staff|superuser",
                b,
            )
        ]
        kinds = dict.fromkeys(kind for b in bases for kind in GENERIC.get(b, ()))
        verbs = {name: CLASS_METHODS[name] for name in methods if name in CLASS_METHODS}
        named = fields.get("model") or fields.get("queryset")
        spelled = ""
        if named is not None:
            value = self.quiet(named, names)
            spelled = (
                value.query.model
                if value.query
                else model(
                    getattr(value.made, "name", "")
                    or (value.path[-1] if value.path else "")
                )
            )
        line = self.line(node, unit)
        inherited = {}
        for part, home in reversed(line):
            for item in part.body:
                if isinstance(item, Function):
                    inherited[item.name] = item, home
        looks = inherited.get("get_queryset") or inherited.get("get_object")
        made = {
            READ: "retrieve",
            UPDATE: "update",
            DELETE: "destroy",
            CREATE: "create",
            "list": "list",
        }
        places = {name: (method, methods[name]) for name, method in verbs.items()}
        for kind in sorted(kinds, key=[DELETE, UPDATE, CREATE, "list", READ].index):
            if made[kind] not in places:
                places[made[kind]] = CLASS_METHODS[made[kind]], None
        if actions is not None:
            places = {
                name: (verb or "ANY", methods.get(name))
                for name, verb in actions.items()
                if name in methods or name in places
            }
        for name, (method, function) in places.items():
            entry = self.add(
                framework,
                method,
                pattern,
                unit,
                function or node,
                names,
                None,
                [*front],
                name=f"{SHAPE.sub('', node.name or '')} {name}",
            )
            if function is not None:
                given = {key: chosen(key) for key, _ in function.parameters}
                if framework == "Django":
                    given |= {
                        key: request()
                        for key, _ in function.parameters
                        if key == "request"
                    }
                entry.handler = Value(
                    made=function,
                    unit=unit,
                    env=names,
                    own=own,
                    path=(name,),
                    given=given,
                )
                entry.guards += [
                    (d, names)
                    for d in unit.decorators.get(id(function), ())
                    if last(d) not in ("action",)
                ]
            elif spelled or looks:
                kind = next(k for k in kinds if made[k] == name)
                query = Query(
                    spelled,
                    Place(unit.path, node.line or 1, node.column or 1),
                    READ if kind == "list" else kind,
                )
                query.by_request = kind not in ("list", CREATE)
                entry.extra.append(query)
                for given in (
                    "get_queryset",
                    "get_object",
                    "perform_create",
                    "perform_update",
                    "perform_destroy",
                ):
                    if given in inherited:
                        value = Value(
                            made=inherited[given][0],
                            unit=inherited[given][1],
                            env=flow.module(inherited[given][1]),
                            own=own,
                            path=(given,),
                            given={"request": request()},
                        )
                        entry.guards.append(("result", value, query))
            entry.signed = bool(mixed)
            # A base class that is not shown may check, as its name says.
            entry.unsure |= not mixed and any(
                b in flow.unread
                or AUTH.fullmatch(b)
                and not NO_CHECK.fullmatch(b)
                and not isinstance(flow.classes.get(b), Class)
                for b in bases
            )
            entry.role = any(
                re.search("(?i)permission|staff|superuser|passes", b) for b in mixed
            )

            for part, _ in line:
                for item in part.body:
                    if isinstance(item, Assign) and not empty(item.value):
                        given = getattr(item.target, "name", "")
                        entry.signed |= given == "login_required"
                        entry.role |= given == "permission_required"
            for given in ("dispatch", "setup", "initial", "test_func"):
                if name != given and given in inherited:
                    made_in, home = inherited[given]
                    entry.guards.append(
                        Value(
                            made=made_in,
                            unit=home,
                            env=flow.module(home),
                            own=own,
                            path=(given,),
                            given={"request": request()},
                        )
                    )
            if rest:
                listed, home = next(
                    (
                        (item.value, home)
                        for part, home in line
                        for item in part.body
                        if isinstance(item, Assign)
                        and getattr(item.target, "name", "") == "permission_classes"
                    ),
                    (None, unit),
                )
                self.permissions(entry, listed, flow.module(home), own)
                entry.unsure |= "get_permissions" in methods
            if key is not None:
                self.homes[id(entry)] = key, (node.line, node.column)

    # Following one route

    def invoke(self, value, args):
        """Call what answers a request, or stands in front of it."""
        flow = self.flow
        name = next((p for p in reversed(value.path) if p != "()"), "")
        if isinstance(value.made, Function):
            return flow.enter(value, args, {}, value.made, name)
        if isinstance(value.made, Class):
            return self.invoke_class(value)
        if value.table is not None and not value.path:
            for item in value.table.values():
                self.invoke(item, args)
            return EMPTY
        checks = Flow.is_check(value, name)
        called = "()" in value.path[-1:]
        if checks:
            flow.seen.identified = True
            if name not in ("auth", "getAuth", "withSession") or not value.inner:
                flow.signed(self.at)
            if re.search("(?i)role|admin|permission", name):
                flow.seen.role = True
        elif re.fullmatch("(?i)jwt|express_?jwt|session_?auth", name) and called:
            flow.signed(self.at)
        elif RIGHTS.search(name) and not HARMLESS.fullmatch(name):
            # adminOnly, builderOrAdmin: a library checks, and its name says what.
            flow.signed(self.at)
            flow.seen.identified = flow.seen.role = True
        elif (
            name
            and not HARMLESS.fullmatch(name)
            and not NO_CHECK.fullmatch(name)
            and value.path[:1] != ("res",)
        ):
            # Nothing shows what this does. Routes beside it that lack it still count.
            # In front of the whole app it is no check of its own, unless it says so.
            if id(self.at) not in self.wide or value.inner or MAY_CHECK.search(name):
                flow.seen.unsure = True
        result = EMPTY
        for inner in value.inner:
            result = flow.enter(inner, args, {}, inner.made, "")
        return result

    def invoke_class(self, value):
        """A guard of NestJS, or a dependency that is a class."""
        flow, before = self.flow, (self.flow.seen.signed, self.flow.seen.role)
        own = Value(made=value.made, unit=value.unit, kind="object", path=value.path)
        method = next(
            (
                flow.of_class(own, n)
                for n in ("canActivate", "use", "__call__")
                if self.has(value.made, n)
            ),
            None,
        )
        if method is not None:
            flow.enter(method, [request()], {}, value.made, "")
        if (flow.seen.signed, flow.seen.role) == before and not flow.seen.secret:
            bases = " ".join(flow.bases(value.made, value.unit))
            parent = value.made.body[0] if value.made.body else None
            if (
                isinstance(parent, Assign)
                and getattr(parent.target, "name", "") == "super"
            ):
                bases += " " + last(parent.value)
            if any(
                (AUTH.fullmatch(base) or re.search("(?i)auth", base))
                and not NO_CHECK.fullmatch(base)
                for base in bases.split()
            ):
                flow.signed(value.made)
            elif (
                method is None
                and not any(map(NO_CHECK.fullmatch, bases.split()))
                or re.search(
                    "(?i)role|permission|admin|owner|policy", value.made.name or ""
                )
            ):
                flow.seen.unsure = True
        return EMPTY

    @staticmethod
    def has(node, name):
        return any(isinstance(n, Function) and n.name == name for n in node.body)

    def guard(self, guard, args):
        """The same middleware stands in front of many routes and is followed once."""
        key = tuple(map(id, guard)) if isinstance(guard, tuple) else id(guard)
        flow, seen = self.flow, self.flow.seen
        if key not in self.guarded:
            flow.seen = Seen()
            try:
                self.in_guard(guard, args)
            except (TooLong, RecursionError):
                flow.seen.unsure = True
            # A token out of a table, and nobody is told whose it is: a key for servers.
            people = any(map(names_a_person, flow.seen.placed))
            flow.seen.secret |= not people and any(
                query.kind == READ
                and CRED in query.marks
                and KEYS
                & {
                    *query.model.split("_"),
                    *(w for k in query.keys if flow.seen.placed for w in words(k)),
                }
                for query in flow.seen.queries
            )
            # A look-up of the user together with an id decides who belongs there.
            flow.seen.scopes += [
                query
                for query in flow.seen.queries
                if query.kind == READ and {USER, REQ} <= query.marks
            ]
            self.guarded[key], flow.seen = (flow.seen, guard), seen
        seen.take(self.guarded[key][0])

    def in_guard(self, guard, args):
        flow = self.flow
        seen = flow.seen
        if isinstance(guard, tuple) and guard[0] == "ninja":
            _, node, names = guard
            shown = flow.value(node, names)
            listed = node.items if isinstance(node, Group) else [node]
            if not listed or any(
                isinstance(n, (Const, Name)) and getattr(n, "value", 0) is None
                for n in listed
            ):
                return  # auth=None: everybody
            for one in [*shown.table.values()] if shown.table else [shown]:
                check = one if isinstance(one.made, Function) else None
                if isinstance(one.made, Class):
                    check = flow.of_class(one, "authenticate")
                if check is not None and isinstance(check.made, Function):
                    token = Value(marks=frozenset((CRED,)), path=("token",))
                    flow.enter(check, [request(), token], {}, check.made, "")
            flow.signed(node)
            return
        if isinstance(guard, tuple) and guard[0] == "result":
            _, value, query = guard
            result = self.invoke(value, args)
            query.marks |= everything(result) & {USER}
            for other in seen.queries:
                if other.model == query.model:  # self.queryset = self.queryset.filter()
                    query.marks |= other.marks & {USER}
            if result.query is not None:
                query.model = query.model or result.query.model
            return
        value = guard
        if isinstance(guard, tuple):
            node, names = guard
            flow.unit, self.at = names.unit, node
            name = last(node)
            if isinstance(node, Call) and name in ("Depends", "Security"):
                flow.value(node, names)
                return
            value = flow.value(node, names)
        if value is not None:
            if names_a_decorator(value, isinstance(guard, tuple)):
                # A decorator gets the route and returns what runs instead of it.
                inner = Value(
                    made=Function(1, 1, "route", []),
                    unit=value.unit,
                    env=value.env,
                    path=("route",),
                )
                made = self.flow.enter(
                    value, [inner], {}, value.made, value.path[-1] if value.path else ""
                )
                runs = isinstance(made.made, Function) and made.made is not inner.made
                if runs:
                    given = {"kwargs": chosen("kwargs"), "request": request()}
                    flow.enter(
                        replace(made, given=given),
                        args,
                        {},
                        made.made,
                        value.path[-1] if value.path else "",
                    )
                lost = not runs and made.made is not inner.made
                name = value.path[-1] if value.path else ""
                if (
                    not any(getattr(seen, flag) for flag in FLAGS)
                    and not HARMLESS.fullmatch(name)
                    and (lost or seen.cut or seen.refused and seen.reads)
                ):
                    # It may refuse the request, and nothing shows why.
                    seen.unsure = True
                return
            made = value.made
            asks = value.path[-1:] == ("has_permission",)
            before = [getattr(seen, name) for name in FLAGS]
            result = self.invoke(value, args)
            if asks:
                flow.tested(result, made)
                if before == [getattr(seen, name) for name in FLAGS]:
                    seen.unsure = True
            if (
                isinstance(made, Function)
                and not value.unit.python
                and not seen.refused
            ):
                # It only looks and always lets the request on.
                for name in FLAGS:
                    if name != "proved":
                        setattr(seen, name, False)

    def follow(self, entry):
        """Go through one route and write down what was seen."""
        flow = self.flow
        seen = flow.seen = Seen()
        flow.left = LEFT
        flow.cursors = {}
        flow.unit, self.at = entry.unit, entry.node
        facts = Facts(
            entry.framework,
            entry.method,
            Place(entry.unit.path, entry.node.line or 1, entry.node.column or 1),
            entry.pattern,
            entry.name + (" public" if entry.open else ""),
            entry.unit.language,
        )
        guards = [*entry.guards]
        if entry.framework == "NestJS" and not entry.open:
            guards = self.nest_front(entry)
        elif entry.framework == "Flask":
            guards = [*self.flask_all, *guards]
        elif entry.framework == "FastAPI":
            key = self.homes.get(id(entry), (None,))[0]
            guards = [*self.fastapi_all, *self.above(key), *guards]
        elif entry.framework == "Django" and not entry.open:
            facts.signed = "LoginRequiredMiddleware" in self.settings("MIDDLEWARE")
            if entry.ninja:
                guards = [*self.ninja_front(entry), *guards]
        args = entry.args or (
            [request()]
            if entry.unit.python
            else [request(), Value(path=("res",)), Value(path=("next",))]
        )
        try:
            for guard in guards:
                self.guard(guard, args)
            flow.unit = entry.unit
            handler = entry.handler
            if isinstance(handler, Node):
                self.at = handler
                handler = flow.value(handler, entry.names)
            if handler is not None:
                self.at = entry.node
                shown = self.invoke(handler, entry.args)
                if entry.method == "PAGE" and REC not in everything(shown):
                    # The page only looks whether the record is there.
                    seen.queries = [q for q in seen.queries if q.kind != READ]
        except (TooLong, RecursionError):
            seen.unsure = True
            self.partly.add(entry.unit.path)
        noted, scoped = [], [*seen.scopes]
        # Whoever is a member of the team in the address may see what belongs to it.
        teams = {
            q.model
            for q in seen.queries
            if q.kind == READ and q.by_request and {USER, CRED} & q.marks
        }
        for query in (*entry.extra, *seen.queries):
            if any(
                model(key.removesuffix("_id")) in teams
                or model(SHORT.sub("", key)) in teams
                for key in query.keys
                if len(key) > 2
            ):
                query.marks |= {USER}
            if query.memory and query.kind == READ and not query.by_request:
                continue  # a list in memory is read all the time
            if query.kind == FILE and entry.method == "GET":
                continue  # keeps what it made, such as a small picture
            if query.kind in KEPT_KINDS and query.model:
                operation = Operation(
                    query.kind,
                    query.model,
                    query.place,
                    query.by_request,
                    query.own or bool({USER, CRED} & query.marks),
                    query.governed,
                    query.asked,
                    query.model.rpartition("_")[2] in PEOPLE
                    and any(HANDLES.fullmatch(k.split("__")[0]) for k in query.keys),
                    query.shown
                    and query.kind == READ
                    or any(CODES.fullmatch(k.split("__")[0]) for k in query.keys),
                )
                operation.idle = (
                    query.kind == READ
                    and entry.method != "PAGE"
                    and query.place not in seen.given | seen.joined
                    and all(query is not known for known in entry.extra)
                )
                operation.joined = query.place not in seen.given and (
                    query.place in seen.joined
                )
                names = {name for place, name in seen.held if place == query.place}
                operation.holds = held(names)
                if query.kind == READ and "" not in names:
                    operation.holds |= self.fields.get(query.model, frozenset())
                noted.append((query, operation))
                facts.operations.append(operation)
                if query.marks & {USER, CRED}:
                    # Looking up who has this cookie is a sign-in. Changing what belongs
                    # to a cookie, such as the cart of a guest, is none.
                    seen.signed |= USER in query.marks or query.kind == READ
                    # The user and the id together: whoever does not belong there gets
                    # nothing. That says something about this id only. A job that gets
                    # both looks nothing up.
                    if REQ in query.marks and query.kind != JOB:
                        scoped.append(query)
        # An id that was looked up together with one that the visitor may use is his too.
        # If nothing depends on that look-up, the rest is a question.
        reads = [q for q in seen.queries if q.kind == READ]
        first = {name for query in scoped for name in query.asked}
        allowed = together(
            first, (*(q.asked for q in reads if q.place in seen.decided), *seen.links)
        )
        likely = together(allowed, [q.asked for q in reads])
        named = all(query.asked for query in scoped)
        for query, operation in noted:
            for other in scoped:
                if operation.tied or not operation.by_request:
                    continue
                if (
                    query.asked & allowed
                    or query.model == other.model
                    and not (query.asked and other.asked)
                    # The records of a class of views are chosen by its address.
                    or any(query is one for one in entry.extra)
                    # Reading is often how the other look-up gets what it needs.
                    or query.kind == READ
                    and not (query.asked and other.asked)
                ):
                    operation.tied = True
            named &= bool(
                operation.tied
                or not operation.by_request
                or query.asked
                and not query.asked & likely
            )
        # Something on the way may check, and was not followed to its end.
        facts.partial = bool(scoped) and not named or seen.maybe or seen.deep
        facts.loose, facts.cut = entry.loose, seen.deep
        facts.handed, facts.matched = seen.handed, bool(seen.links)
        facts.signed |= seen.signed or entry.signed
        facts.role |= seen.role or entry.role
        facts.secret, facts.owner = seen.secret, seen.owner or entry.owner
        facts.unsure = seen.unsure or entry.unsure
        facts.unsure |= seen.maybe and not facts.signed
        facts.verified, facts.ignored = seen.verified, entry.ignored
        facts.distant = entry.distant and not seen.signed
        facts.before = tuple(last(g[0]) for g in guards if isinstance(g, tuple))
        facts.message = entry.method in ("POST", "ANY") and self.is_message(entry)
        if not (facts.signed or facts.role or facts.secret):
            # Its name says that it checks, but what it does was not understood.
            facts.unsure |= any(SAYS_SO.fullmatch(name) for name in facts.before)
        facts.tokens = [
            (place, word)
            for place, word in seen.tokens.items()
            if not (seen.proved and word in (UNSIGNED, OFF))
            # The session was checked, but this token came with the form.
            or place in seen.sent
            and not seen.proof
        ]
        facts.tokens = [
            token
            for token in facts.tokens
            if not flow.peeked.get(token[0], {""}) <= PEEKS
        ]
        facts.addresses = [*seen.addresses.items()]
        facts.guards = [*seen.guards]
        home = self.homes.get(id(entry), (None,))[0]
        facts.group = repr(home) if home else entry.unit.path
        self.identified = self.identified or seen.identified
        return facts

    identified = False
    at = None

    def above(self, key):
        """What FastAPI routers got when they were made, up to the app."""
        found = []
        for _ in range(6):
            if key is None:
                break
            found += self.prepared(key)[0]
            above = self.parents.get(key)
            key = above[0][0] if above else None
        return found

    def sweep(self):
        """Limits by address outside of routes, such as the settings of a limiter."""
        flow, found = self.flow, {}
        for path, source in self.sources.items():
            wanted = source.addressed and not self.late()
            unit = self.unit(path) if wanted else None
            if unit is None:
                continue
            flow.seen, flow.unit = Seen(), unit
            module = flow.module(unit)
            for node in access_reader.flat(unit.nodes):
                flow.seen.steps = 0
                try:
                    if isinstance(node, Function):
                        given = [
                            request()
                            if re.fullmatch("(?i)req|request|c|ctx|context", n)
                            else Value(path=(n,))
                            for n, _ in node.parameters
                        ]
                        flow.enter(
                            Value(
                                made=node,
                                unit=unit,
                                env=module,
                                path=(node.name or "",),
                            ),
                            given,
                            {},
                            node,
                            "",
                        )
                    else:
                        flow.value(node, Names(unit, module))
                except (TooLong, RecursionError):
                    continue
            found.update(flow.seen.addresses)
        return found

    def facts(self, is_test=lambda path: False):
        """The Facts of every route, and at the end one for what stands outside."""
        self.start = time.process_time()
        self.collect()
        found = []
        for entry in self.entries:
            if self.flow.most > FEW_CALLS and self.late(SHARE):
                self.flow.most = FEW_CALLS
            self.flow.deep = set()
            try:
                facts = self.follow(entry)
                if not (facts.unsure or facts.role or facts.secret):
                    # Otherwise nothing down there changes what is said about it.
                    self.partly |= self.flow.deep
            except Exception:
                self.partly.add(entry.unit.path)
                facts = Facts(
                    entry.framework,
                    entry.method,
                    Place(
                        entry.unit.path, entry.node.line or 1, entry.node.column or 1
                    ),
                    unsure=True,
                )
            facts.test = is_test(facts.place.path)
            found.append(facts)
            if self.late():
                rest = self.entries[len(found) :]
                self.partly.update(e.unit.path for e in rest)
                break
        known = {place for facts in found for place, _ in facts.addresses}
        outside = [(p, w) for p, w in self.sweep().items() if p not in known]
        for place, word in outside:
            found.append(
                Facts(
                    "",
                    "",
                    place,
                    language=self.unit(place.path).language,
                    test=is_test(place.path),
                    addresses=[(place, word)],
                )
            )
        self.addresses(found)
        self.apart(found, is_test)
        return found

    def apart(self, found, is_test):
        """Actions that no page uses, and controllers that are in no module of the app."""
        actions, controllers = {}, {}
        for entry, facts in zip(self.entries, found, strict=False):
            if not facts.operations or facts.unsure:
                continue
            if entry.framework == "NestJS":
                controllers.setdefault(entry.within.name, []).append(facts)
            elif entry.method == "ACTION" and entry.unit.server:
                actions.setdefault(entry.name, []).append(facts)
        actions.pop("default", None)
        modules, outside = {}, set()
        for path, source in self.sources.items() if actions or controllers else ():
            if not source.packed or path.endswith(".py") or is_test(path):
                continue
            text = zlib.decompress(source.packed)
            if actions:
                for name in actions.keys() & used_by_pages(path, text):
                    del actions[name]
            if not controllers:
                continue
            words = collections.Counter(WORD.findall(text))
            several = {word for word, count in words.items() if count > 1}
            if made := MODULE.findall(text):
                modules[path] = {*made}, several
            else:
                outside |= several
        files = {}
        for path, (made, _) in modules.items():
            for name in made:
                files.setdefault(name, []).append(path)
        names = {*files}
        waiting = [n for n in names if n in outside] or [
            n for n in names if n == b"AppModule"
        ]
        reached, listed = {*waiting}, outside
        while waiting:
            name = waiting.pop()
            for path in files.pop(name, ()):
                several = modules.pop(path, ((), set()))[1]
                listed |= several
                more = names.intersection(several) - reached
                reached |= more
                waiting += more
        if reached:
            controllers = {
                n: f for n, f in controllers.items() if n and n.encode() not in listed
            }
        else:
            controllers = {}
        for facts in (
            f
            for listed in (actions, controllers)
            for group in listed.values()
            for f in group
        ):
            facts.loose = True

    def late(self, limit=SECONDS):
        return time.process_time() - self.start > limit

    def addresses(self, found):
        """What the settings of the whole app say about proxies."""
        proxy = any(source.proxy for source in self.sources.values())
        every = any(source.trusts_all for source in self.sources.values())
        for facts in found:
            facts.addresses = [
                (place, FORWARDED if every else word)
                for place, word in facts.addresses
                if every or word == FORWARDED or word == SHARED and not proxy
            ]

    def library(self, result):
        """The library of a token or webhook, for the fix that fits."""
        if result.rule != UNVERIFIED:
            return ""
        unit = self.unit(result.place.path)
        text = self.text(unit) if unit else b""
        for name, word in LIBRARIES:
            if word in text and not (name == "jsonwebtoken" and unit.python):
                return name + "."
        return "pyjwt." if unit and unit.python and b"jwt" in text else ""

    def judge(self, found):
        signs_in = self.identified or any(
            source.signs_in for source in self.sources.values()
        )
        signs_in = signs_in or any(f.signed or f.role or f.unsure for f in found)
        if any(source.may_sign_in for source in self.sources.values()):
            signs_in |= any(f.secret or f.ignored or f.tokens for f in found)
        owned = self.flow.owned - self.others
        return judge(found, owned, signs_in, self.partly, self.others)

    def function(self, entry):
        """The function that answers, inside its wrappers, and the file it is in."""
        value = entry.handler
        if isinstance(value, Node):
            value = self.quiet(value, entry.names)
        while (
            value is not None and not isinstance(value.made, Function) and value.inner
        ):
            value = value.inner[0]
        if value is None or not isinstance(value.made, Function):
            return None
        return value.made, value.unit

    script = (next, express, nest)
    python = (decorated, django)


def used_by_pages(path, text):
    """The names in a file that works in the browser, or that a page passes on."""
    client = b"use client" in text[:400]
    if not client and (
        b"use server" in text[:200]
        or path.endswith(".ts")
        and not HOOK_FILE.search(path)
    ):
        return set()
    # A page on the server that only calls the function does not make it an address.
    page = PAGE_FILE.search(path) and not client and b"use server" not in text
    return {
        found[1].decode("ascii", "replace")
        for found in USED.finditer(IMPORTED.sub(b"", text) if page else text)
        if not (page and found[2])
    }


def first_text(node):
    """An address, or the first one of a list of addresses."""
    while isinstance(node, Group) and node.items:
        node = node.items[0]
    return text_of(node)


def empty(node):
    """Whether a field of a class is not set: None, False or an empty text."""
    node = node.value if isinstance(node, Typed) else node
    return node is None or isinstance(node, Const) and not node.value


def wires(node):
    """Whether a call can add a route or something in front of it, by its form alone."""
    verb, args = node.func.name, node.args
    first = args[0]
    if isinstance(first, Group) and first.items:
        first = first.items[0]
    text = text_of(first)
    if verb in VERBS:
        if text is not None and len(args) > 1:
            return not text or text[0] in "/*:"
        base = node.func.base
        while isinstance(base, Call) and isinstance(base.func, Attr):
            if base.func.name == "route":
                return True
            base = base.func.base
        return False
    if verb == "addHook":
        return text in HOOKS
    if verb == "route":
        return isinstance(first, Table)
    return text is None or not text or text[0] in "/*:"


def names_a_person(name):
    """Whether what a guard puts on the request under this name is who is signed in."""
    return bool(USERS.fullmatch(name) or PEOPLE.intersection(words(name)))


def names_a_decorator(value, above):
    """Whether a Python function takes a function and gives back another one. above: it
    stands as a decorator, also if it only hands the function to another decorator."""
    made = value.made
    if not isinstance(made, Function) or value.unit is None or not value.unit.python:
        return False
    return len(made.parameters) == 1 and (
        above or any(isinstance(n, Function) for n in made.body)
    )


def join(prefix, pattern):
    if not prefix or prefix in ("/", "*"):
        return pattern
    return prefix.rstrip("/") + (
        "/" + pattern.lstrip("/") if pattern.strip("/") else ""
    )


def covers(prefix, pattern):
    prefix = prefix.rstrip("*").rstrip("/")
    if not prefix:
        return True
    wanted, given = prefix.strip("/").split("/"), pattern.strip("/").split("/")
    return len(given) >= len(wanted) and all(
        a == b or a.startswith(":") for a, b in zip(wanted, given, strict=False)
    )


def fits(text, pattern):
    """Whether an address of Next.js middleware takes a route. The text is never used as
    a regular expression. What is not understood counts as yes."""
    if text.startswith("/((?!") and ")" in text:
        inside = text[5 : text.index(")")]
        first = pattern.lstrip("/")
        for part in inside.split("|"):
            part = part.replace("\\", "").removesuffix("$").removesuffix("(").strip("/")
            if part and re.fullmatch(r"[\w./-]+", part) and first.startswith(part):
                return False
        return True
    start = re.split(r"[:(*\[?]", text, maxsplit=1)[0]
    if start == text:
        return pattern.rstrip("/") == text.rstrip("/")
    return (pattern.rstrip("/") + "/").startswith(start) or pattern.startswith(start)
