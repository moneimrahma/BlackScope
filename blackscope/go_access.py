"""What each route of a Go web application checks, and which records it touches.

Every function that a request passes is read with a few labels on its values: "asked"
came from the request, "user" says who is signed in, "address" is an address that a
visitor can write into a header, "failed" is an error that the function was given. The
result is one Facts for each route. access judges them, the same way for every language.
"""

import re
from dataclasses import dataclass, field, replace

from . import go_doubts, go_routes
from . import go_syntax as go
from .access import (
    CHECK,
    ENTRY,
    FOUND,
    MEDIUM,
    MESSAGES,
    OWNER,
    ROLE,
    SIGN_IN,
    Facts,
    Operation,
    Place,
    Result,
    is_public,
    model,
    private,
    words,
)
from .go_rules import SOURCES
from .go_types import Func, Global, strip

ASKED, USER, ADDRESS, FAILED = "asked", "user", "address", "failed"
# What a visitor shows to say who it is. Whatever the app knows about it is the user.
SHOWN = "shown"
# Part of the address that a route names, such as the id of a record.
NAMED = "named"
# A parameter that is always true or false in this call.
ON, OFF = "on", "off"
SWITCH = {"true": frozenset((ON,)), "false": frozenset((OFF,))}
NOTHING = frozenset()
MAX_DEPTH = 20
MAX_LOOKS = 60_000
MAX_PLACES = 60
WHO = (
    r"user|users|account|member|identity|principal|claims|uid|subject|auth|username|"
    r"userid|viewer|actor|operator|session|token|login|admin"
)
# A key under which a middleware leaves who is signed in.
IDENTITY = re.compile(rf"(?i)(?:^|[^a-z])(?:{WHO})(?:$|[^a-z])|user|claims|identity")
GETS_USER = re.compile(
    r"(?i)^(?:must_?)?(?:get|load|read|fetch|extract|require|check|find|the|my)?_?"
    r"(?:(?:current|auth(?:enticated|ed|orized)?|logged_?in|signed_?in|session|request|"
    r"ctx|context|jwt|token|login|active)_?"
    r"(?:user|account|member|identity|principal|uid|claims|subject|username|person)\w{0,20}"
    r"|(?:user|account|member|uid|claims|identity|principal|session)(?:_?(?:id|name|info))?"
    r"_?(?:from|by|of|for|in)?_?(?:ctx|context|request|req|session|token|jwt|cookie|header)?)$"
)
OWNERS = re.compile(
    r"(?i)^(?:(?:user|owner|author|creator|created_?by|account|customer|member|tenant|org|"
    r"organi[sz]ation|workspace|team|patient|uploaded_?by|profile)_?(?:id|uid|uuid|name)?|"
    r"uid|belongs_?to)$"
)
ROLES = frozenset(
    "admin administrator admins role roles permission permissions perm perms privilege "
    "privileges scope scopes superuser root staff moderator policy casbin enforce "
    "enforcer rbac acl capability grant grants".split()
)
CHECKS = frozenset(
    "auth authenticate authenticated authentication authenticator authorize authorized "
    "authorization authorizer authz authn jwt session login logged protect protected "
    "protector guard require required requires restrict restricted permission bearer "
    "credential credentials apikey verify verified verifier access allowed signin token "
    "oidc oauth identity admin role".split()
)
STRONG = ROLES | {"owner", "manager", "editor", "operator", "super", "internal", "can"}
WEAK = frozenset("user users auth authenticated login session token jwt signed".split())
WRITES_LOG = frozenset(
    "log logger logging slog zap logrus print printf println".split()
)
ADDRESS_TYPES = frozenset(("", "string", "net.IP", "net/netip.Addr"))
LEAVES = frozenset("abort panic fatal fatalf exit goexit".split())
REFUSES = frozenset(
    "unauthorized forbidden unauthenticated unauthorised notauthorized accessdenied "
    "permissiondenied notloggedin".split()
)
REFUSED = re.compile(
    r"(?i)unauthori[sz]ed|forbidden|unauthenticated|not_?auth|access_?denied|"
    r"permission_?denied|not_?logged|login_?required|auth_?required|not_?allowed_?user"
)
SIGN_IN_PAGE = re.compile(
    r"(?i)(?:^|/)(?:log-?in|sign-?in|auth|session/new)(?:$|[/?#])"
)
# Library middleware that refuses a request without a sign-in.
SIGNS = re.compile(
    r"gin-gonic/gin\.BasicAuth|echo/middleware\.(?:JWT|BasicAuth|KeyAuth)|echo-jwt\.|"
    r"jwtauth\.Authenticator|chi/middleware\.BasicAuth|fiber/middleware/(?:basicauth|"
    r"keyauth)\.New|(?:contrib|fiber)/jwt\.New|gin-jwt\.\S*MiddlewareFunc|"
    r"jwt-middleware\.\S*(?:CheckJWT|Handler)|go-http-auth\.|csrf_never"
)
PROVES = (
    *("crypto/hmac.Equal", "github.com/stripe/stripe-go/webhook.ConstructEvent"),
    *("github.com/google/go-github/github.ValidatePayload", "crypto/hmac.New"),
    *("github.com/google/go-github/github.ValidateSignature", "crypto/ed25519.Verify"),
    *("crypto/rsa.VerifyPKCS1v15", "crypto/ecdsa.VerifyASN1"),
    "github.com/stripe/stripe-go/webhook.ConstructEventWithOptions",
    "github.com/svix/svix-webhooks/go.Webhook.Verify",
)
MAY = frozenset(
    "can may allowed access owns owner belongs permission permissions".split()
)
SURE = frozenset("permission permissions owns belongs".split())
PARAMS = frozenset(
    "Param Params PathValue Vars URLParam ByName URLParamFromCtx".split()
)
OWNS = frozenset("own owns owner member access permission match belongs self".split())
SHOWS = frozenset(("authorization", "x-api-key", "x-auth-token", "x-access-token"))
COOKIES = re.compile(r"\.Cookies?\(\)$")
PARSES = re.compile(r"/(?:jwt|jwt-go)\.(?:Parser\.)?Parse(?:WithClaims)?$")
FORWARDED = frozenset(
    "x-forwarded-for x-real-ip x-client-ip true-client-ip x-forwarded forwarded".split()
)
# gin and echo believe the header of every visitor until the app names its proxies.
ADDRESSES = (
    "github.com/gin-gonic/gin.Context.ClientIP",
    "github.com/labstack/echo.Context.RealIP",
)
NAMES_PROXIES = frozenset(("SetTrustedProxies", "TrustedPlatform", "IPExtractor"))
LIMITS = frozenset(
    "limit limiter ratelimit throttle attempt attempts brute lockout ban banned block "
    "blocked bucket fail2ban failed allowlist".split()
)
SQL = re.compile(
    r"(?is)\s*(?:with\s.*?\)\s*)?(select|insert|update|delete)\b"
    r"(?:.*?\b(?:from|into)\s+|\s+(?:only\s+)?)[\x60\"\[]?([\w.]{1,80})"
)
CHECKING = re.compile(
    r"(?i)(?:is|has|must|check|verify|validate|ensure|require|need|authenticate|authori[sz]e)"
)
# Written down for the records only, not to decide who may do something.
MADE_BY = re.compile(r"(?i)(?:created|uploaded)_?by$|^(?:author|creator)_?name$")
COUNTS = re.compile(r"(?i)\s*select\s+(?:1|true|count\s*\(|exists\s*\()")
SECRETS = frozenset("token tokens secret code hash nonce otp apikey".split())
WHERE = re.compile(r"(?is)\bwhere\b(.*)")
COLUMN = re.compile(r"(?i)([a-z_][\w]*)[\x60\"\]]?\s*(?:=|\bin\b|<=>)")
VERBS = {"select": "read", "insert": "create", "update": "update", "delete": "delete"}
TEXTS = {
    **dict.fromkeys(
        ("Query", "QueryRow", "Exec", "Queryx", "QueryRowx", "MustExec"), 0
    ),
    **dict.fromkeys(
        ("NamedExec", "NamedQuery", "Raw", "SQL", "Prepare", "Preparex"), 0
    ),
    **dict.fromkeys(("QueryContext", "QueryRowContext", "ExecContext", "Get"), 1),
    **dict.fromkeys(("Select", "QueryxContext", "QueryRowxContext", "NewRaw"), 1),
    **dict.fromkeys(("NamedExecContext", "PrepareContext", "PreparexContext"), 1),
    **dict.fromkeys(("GetContext", "SelectContext"), 2),
}
DATABASES = ("database/sql.", "github.com/jmoiron/sqlx.", "github.com/jackc/pgx")
ORMS = re.compile(r"(?:gorm|xorm)\.(?:DB|Session|Engine|EngineGroup)\.(\w+)$")
ENDS = {
    **dict.fromkeys(
        "First Last Take Find Scan Rows Row Get Iterate FindInBatches".split(), "read"
    ),
    **dict.fromkeys(("Create", "CreateInBatches", "Insert", "InsertOne"), "create"),
    **dict.fromkeys(
        ("Save", "Updates", "Update", "UpdateColumn", "UpdateColumns"), "update"
    ),
    **dict.fromkeys(("FirstOrCreate",), "create"),
    "Delete": "delete",
}
MONGO = re.compile(r"mongo\.Collection\.(\w+)$")
MONGOS = {
    **dict.fromkeys(("Find", "FindOne", "Aggregate"), "read"),
    **dict.fromkeys(("InsertOne", "InsertMany"), "create"),
    **dict.fromkeys(("UpdateOne", "UpdateMany", "ReplaceOne", "UpdateByID"), "update"),
    **dict.fromkeys(("FindOneAndUpdate", "FindOneAndReplace"), "update"),
    **dict.fromkeys(("DeleteOne", "DeleteMany", "FindOneAndDelete"), "delete"),
}


@dataclass(slots=True)
class Seen:
    """What one function does, with everything it calls."""

    operations: list = field(default_factory=list)
    signed: bool = False
    role: bool = False
    owner: bool = False
    unsure: bool = False
    maybe: bool = False  # as unsure, but only about the sign-in
    verified: bool = False
    named: bool = False  # it asks who is signed in
    matched: bool = False  # as owner, for something that the address names
    tokens: list = field(default_factory=list)
    addresses: list = field(default_factory=list)
    guards: list = field(default_factory=list)
    gives: frozenset = NOTHING
    # {place of an operation: where this function calls what does it}
    through: dict = field(default_factory=dict)

    def join(self, other, all_of_it=True):
        for name in FLAGS:
            setattr(self, name, getattr(self, name) or getattr(other, name))
        self.guards += [g for g in other.guards if g not in self.guards][:MAX_PLACES]
        if all_of_it:
            for name in ("operations", "tokens", "addresses"):
                known = getattr(self, name)
                known += [o for o in getattr(other, name) if o not in known]
                del known[MAX_PLACES:]


FLAGS = "signed role owner unsure maybe verified named matched".split()


def tokens(name):
    """The words of a name, and the name without spaces between them."""
    parts = words(name)
    return {*parts, "".join(parts)}


def written(node, depth=0):
    """The fixed text of an expression, also behind a constant or a format."""
    if isinstance(node, go.Text):
        return node.value or ""
    if isinstance(node, go.Binary):
        return "".join(written(item, depth) or " ? " for item in node.items)
    if isinstance(node, (go.Ident, go.Select)) and isinstance(node.aim, Global):
        entry = node.aim
        values = entry.node.values
        if depth < 3 and entry.index < len(values):
            return written(values[entry.index], depth + 1)
    if isinstance(node, go.Call) and node.aim == ("fmt.Sprintf",) and node.args:
        return written(node.args[0], depth)
    return ""


def switch(node):
    if isinstance(node, go.Ident) and not node.aim:
        return SWITCH.get(node.name, NOTHING)
    return NOTHING


def skipped(found, item):
    """JWTWithConfig(JWTConfig{Skipper: ...}) lets some requests pass, in echo and fiber."""
    if found.signed and any(
        isinstance(key, go.Ident) and key.name in ("Skipper", "Next")
        for node in go_routes.walk(getattr(item, "args", ()))
        if isinstance(node, go.Composite)
        for key, _ in node.rows
    ):
        found.signed, found.maybe = False, True


class Reader:
    def __init__(self, world):
        self.world, self.known, self.active = world, {}, set()
        self.looks, self.named = 0, None

    def trusts(self):
        """Whether the app says which proxies may name the address of a visitor."""
        if self.named is None:
            self.named = any(
                isinstance(node, go.Select) and node.name in NAMES_PROXIES
                for function in self.world.functions
                for node in go_routes.walk(function.node.body or ())
            )
        return self.named

    # One function

    def look(self, function, given=(), depth=0):
        """Seen for a function whose parameters have these labels."""
        key = function, tuple(given)
        if key in self.known:
            return self.known[key]
        self.looks += 1
        if function in self.active:
            return Seen()
        if depth > MAX_DEPTH or self.looks > MAX_LOOKS:
            self.world.cut.add(function.path)
            return Seen()
        self.active.add(function)
        body = Body(self, function, depth)
        try:
            body.read(given)
        except RecursionError:
            self.world.cut.add(function.path)
        self.active.discard(function)
        if depth == 0 or not self.active:
            self.known[key] = body.seen
        elif self.looks < MAX_LOOKS:
            self.known[key] = body.seen
        return body.seen

    def layer(self, item, last=False):
        """Seen for one thing that a request passes. last: it is the handler."""
        if isinstance(item, str):
            return self.outside(item)
        if isinstance(item[0], Func):
            found = Seen()
            args = getattr(item, "args", ())
            given = tuple(switch(arg) for arg in args)
            for function in [*item][:4]:
                own = (NOTHING, *given) if function.node.receiver else given
                seen = self.look(function, own if any(given) else ())
                found.join(seen)
                found.through = {**seen.through, **found.through}
            skipped(found, item)
            if not last and not self.tells(item[0]) and self.elsewhere(found, item[0]):
                found.signed = found.role = found.owner = False
            if not last and found.owner and not found.matched:
                found.owner = bool(OWNS & tokens(item[0].name))
            weak = WEAK & named(item) and not STRONG & named(item)
            if found.role and weak and not last:
                found.role = False  # "at least an ordinary user" is only a sign-in
            if not last and self.tells(item[0]):
                # Authenticate("ROLE_ADMIN", settings)
                for arg in args:
                    asked = (
                        tokens(arg.value or "") if isinstance(arg, go.Text) else set()
                    )
                    if asked & STRONG and not asked & WEAK:
                        found.signed = found.role = True
            if not (found.signed or found.role):
                if not last or CHECKING.match(item[0].name.rpartition(".")[2]):
                    said = tokens(item[0].name)
                    for node in () if last else go_routes.walk(args):
                        # bind(middlewares.TokenAuthorization(config))
                        if isinstance(node.aim, tuple) and isinstance(
                            node.aim[0], Func
                        ):
                            said |= tokens(node.aim[0].name.rpartition(".")[2])
                    self.doubt(found, said)
            return found
        closure, function = item
        body = Body(self, function, 0)
        body.closure(closure)
        return body.seen

    @staticmethod
    def tells(function):
        """Whether the name of a middleware, or of its package, speaks of a check."""
        said = tokens(function.name) | tokens(function.package.rpartition("/")[2])
        return bool(said & (CHECKS | STRONG | WEAK | {"permission", "member"}))

    @staticmethod
    def elsewhere(found, function):
        """Whether somebody is refused only deep in what a middleware calls."""
        return not any(guard.path == function.path for guard in found.guards)

    @staticmethod
    def doubt(found, said):
        """A name says that something is checked, but the code does not show it."""
        if said & (ROLES | {"permission", "access", "allowed", "restrict", "owner"}):
            found.unsure = True
        elif CHECKS & said:
            found.maybe = True

    @staticmethod
    def outside(name):
        found = Seen()
        last = tokens(name.rpartition("/")[2])
        if SIGNS.search(name):
            found.signed = True
            skipped(found, name)
        elif name == "?":
            found.unsure = True
        elif not last & {"csrf", "cors"}:
            Reader.doubt(found, last)
        return found


class Body:
    """Read the statements of one function with labels on its values."""

    def __init__(self, reader, function, depth):
        self.reader, self.function, self.depth = reader, function, depth
        self.world = reader.world
        self.names, self.seen = {}, Seen()
        self.models = {}
        self.tests, self.behind = [], ()
        # The record that was asked for has been looked up as one of this user.
        self.looked = False

    def place(self, node):
        return Place(self.function.path if self.function else "", max(1, node.line))

    def read(self, given):
        function, number = self.function, 1
        node = function.node
        parameters = [n for n, _ in node.shape.parameters]
        kinds = [*function.signature[1]]
        if node.receiver:
            parameters.insert(0, node.receiver[0])
            kinds.insert(0, None)
            if not given:
                given = ()
        for index, name in enumerate(parameters):
            labels = given[index] if index < len(given) else NOTHING
            if index < len(kinds) and kinds[index] == ("basic", "error"):
                labels |= {FAILED}
            if name in (None, "_"):
                continue
            self.names[number] = labels
            number += 1
        self.block(node.body or ())

    def closure(self, node):
        self.block(node.body)

    # Statements

    def block(self, nodes):
        for number, node in enumerate(nodes):
            self.behind = nodes[number + 1 :]
            self.statement(node)

    def statement(self, node):
        if isinstance(node, go.Assign):
            self.assign(node)
        elif isinstance(node, go.Declare):
            values = [self.labels(value) for value in node.values]
            for index, number in enumerate(node.aim or ()):
                if values:
                    self.put(number, values[min(index, len(values) - 1)])
        elif isinstance(node, go.If):
            self.condition(node)
        elif isinstance(node, go.Range):
            base = self.labels(node.base)
            for target in node.targets:
                if isinstance(target.aim, int):
                    self.put(target.aim, base)
            self.block(node.body)
        elif isinstance(node, go.Return):
            for value in node.values:
                self.seen.gives |= self.labels(value)
            if node.values and any(self.refusal(v) for v in node.values):
                self.refused(node, 401)
        elif isinstance(node, go.Switch):
            self.block(node.first)
            subject = self.labels(node.subject)
            for values, body in node.cases:
                for value in values or ():
                    subject |= self.labels(value)
                self.tests.append((subject, self.said([node.subject, values])))
                self.block(body)
                self.tests.pop()
        elif isinstance(node, go.TypeSwitch):
            self.block(node.first)
            labels = self.labels(node.subject)
            for (_, body), number in zip(node.cases, node.aim or (), strict=False):
                if number:
                    self.put(number, labels)
                self.tests.append((labels, set()))
                self.block(body)
                self.tests.pop()
        elif isinstance(node, (go.Body, go.For)):
            for name in ("first", "test", "body", "last"):
                for item in go_routes.flat(getattr(node, name, None)):
                    self.statement(item)
        elif isinstance(node, go.Choose):
            for entry, body in node.cases:
                if entry is not None:
                    self.statement(entry)
                self.block(body)
        elif isinstance(node, go.Later):
            self.labels(node.call)
        elif isinstance(node, go.Send):
            self.labels(node.value)
        elif not isinstance(node, (go.Jump, go.Type)):
            self.labels(node)

    def put(self, number, labels):
        if isinstance(number, int):
            self.names[number] = self.names.get(number, NOTHING) | labels

    def assign(self, node):
        values = [self.labels(value) for value in node.values]
        for index, target in enumerate(node.targets):
            labels = values[min(index, len(values) - 1)] if values else NOTHING
            if isinstance(target, go.Ident):
                kind = strip(target.type)
                if kind == ("basic", "error") and labels:
                    labels = labels - {ASKED}
                self.put(target.aim, labels)
                if node.values and len(node.values) == len(node.targets):
                    self.models[target.aim] = self.table_of(node.values[index])
            else:
                self.labels(target)
                root = target
                while isinstance(root, (go.Select, go.Index)):
                    root = root.base
                if isinstance(root, go.Ident) and USER in labels:
                    self.put(root.aim, labels)

    def condition(self, node):
        behind = self.behind
        self.block(node.first)
        labels = self.labels(node.test)
        said = self.said([*node.first, node.test])
        self.compared(node.test, node, behind)
        self.tests.append((labels, said))
        fixed = self.fixed(node.test)
        if fixed is not False:
            self.block(node.body)
        if fixed is not True:
            self.block(node.orelse)
        self.tests.pop()

    def matters(self, node, same, behind):
        """Whether a test keeps others away. same: whether the body is for the case that
        both sides are the same. behind: what comes after the test for all who are not
        sent away in it."""
        own, others = (node.body, node.orelse) if same else (node.orelse, node.body)
        if any(isinstance(i, (go.Return, go.Jump)) for i in go_routes.walk(others)):
            return True
        if any(isinstance(item, (go.Return, go.Jump)) for item in go_routes.walk(own)):
            # if own { return nil }; return errForbidden
            return bool(behind) and (
                all(isinstance(item, (go.If, go.Return)) for item in behind)
                or any(map(self.refusal, behind))
            )
        for item in go_routes.walk([node.body, node.orelse]):
            if isinstance(item, go.Assign):
                kinds = [strip(target.type) for target in item.targets]
                none = any(getattr(v, "name", "") == "nil" for v in item.values)
                if none or {("basic", "bool"), ("basic", "error")} & set(kinds):
                    return True  # it is remembered for later
            if isinstance(item, go.Call):
                if tokens(getattr(item.func, "name", "") or "") & LEAVES:
                    return True
        for item in go_routes.walk(own):
            if isinstance(item, go.Assign):
                return True
            if isinstance(item, go.Call):
                base = getattr(getattr(item.func, "base", None), "name", "")
                said = tokens(getattr(item.func, "name", "") or "") | tokens(base)
                if not said & WRITES_LOG:
                    return True
        return False

    def fixed(self, test):
        """True or False if the caller has decided a test, else None."""
        if isinstance(test, go.Unary) and test.operator == "!":
            found = self.fixed(test.value)
            return None if found is None else not found
        if isinstance(test, go.Binary) and test.operator in ("&&", "||"):
            ends = test.operator == "||"
            found = [self.fixed(item) for item in test.items]
            return ends if ends in found else None
        if isinstance(test, go.Ident) and isinstance(test.aim, int):
            labels = self.names.get(test.aim, NOTHING)
            if (ON in labels) != (OFF in labels):
                return ON in labels
        return None

    @staticmethod
    def said(nodes):
        """All words of the names in a test."""
        found = set()
        for node in go_routes.walk(nodes):
            name = getattr(node, "name", None)
            if name:
                found |= tokens(name)
            elif isinstance(node, go.Text) and node.value and len(node.value) < 60:
                found |= tokens(node.value)
        return found

    def compared(self, test, node, behind):
        """The signed-in user is compared with a record or with what was asked for."""
        turned = isinstance(test, go.Unary) and test.operator == "!"
        for item in go_routes.walk([test]):
            if isinstance(item, go.Binary) and item.operator in ("==", "!="):
                if not self.matters(node, (item.operator == "==") != turned, behind):
                    continue
                left, right = (self.labels(i) for i in item.items[:2])
                for one, other, there in (
                    (left, right, item.items[1]),
                    (right, left, item.items[0]),
                ):
                    if USER not in one:
                        continue
                    asked = ASKED in other and USER not in other
                    if asked or OWNERS.match(getattr(there, "name", "") or ""):
                        self.seen.owner = True
                        self.seen.matched |= NAMED in other
                        self.seen.guards.append(self.place(node))

    # Refusals

    def refusal(self, node):
        """Whether an expression says that somebody may not do this."""
        for item in go_routes.walk([node]):
            name = getattr(item, "name", None)
            if name and REFUSED.search(name):
                return True
            if isinstance(item, go.Number) and item.value in (401, 403):
                return True
        return False

    def optional(self):
        """Whether an app only asks if its owner has closed it to the public."""
        return any(
            not labels - {ON, OFF}
            and words_ & {"private", "public", "guest", "anonymous"}
            for labels, words_ in self.tests
        )

    def refused(self, node, status):
        """A refusal. The tests around it say what it depends on."""
        tests = self.tests
        if not tests and self.function and not self.reader.active:
            return
        said = {word for _, words_ in tests for word in words_}
        labels = frozenset().union(*(some for some, _ in tests)) if tests else NOTHING
        if FAILED in labels and USER not in labels:
            return  # it only puts an error into words
        if said & {"csrf", "xsrf", "origin", "captcha"} or not tests:
            return
        if self.optional():
            self.seen.maybe = True
            return
        name = tokens(self.function.name if self.function else "")
        self.seen.guards.append(self.place(node))
        if ROLES & said or status == 403 and ROLES & name:
            self.seen.role = True
        self.seen.signed = True
        if status == 403 and USER in labels and ASKED in labels:
            self.seen.owner = True
            self.seen.matched |= NAMED in labels

    # Expressions

    def labels(self, node):
        if node is None:
            return NOTHING
        if isinstance(node, go.Ident):
            if isinstance(node.aim, int):
                return self.names.get(node.aim, NOTHING)
            return NOTHING
        if isinstance(node, go.Call):
            return self.call(node)
        if isinstance(node, go.Select):
            return self.select(node)
        if isinstance(node, go.Closure):
            self.block(node.body)
            return NOTHING
        if isinstance(node, go.Index):
            found = self.labels(node.base)
            for key in node.keys:
                found |= self.labels(key)
                text = written(key) or getattr(key, "name", "")
                kind = strip(node.base.type)
                if IDENTITY.search(text) and self.holds(node.base, kind, found):
                    found = frozenset((USER,))
                elif isinstance(node.keys[0], go.Text) and FORWARDED & {text.lower()}:
                    found |= {ADDRESS}
            return found
        if isinstance(node, go.Composite):
            found = NOTHING
            for key, value in node.rows:
                if not isinstance(key, go.Ident):
                    found |= self.labels(key)
                found |= self.labels(value)
            return found
        found = NOTHING
        for child in go_routes.children(node):
            found |= self.labels(child)
        return found

    @staticmethod
    def holds(base, kind, labels):
        """A session, or the claims of a token that was checked."""
        name = getattr(base, "name", "")
        if USER in labels or name == "Values" and kind and kind[0] == "map":
            return True
        return bool(kind) and "jwt" in str(kind[1])

    def select(self, node):
        aim = node.aim
        base = self.labels(node.base)
        if isinstance(aim, tuple) and isinstance(aim[0], str) and aim[0] != "field":
            name = aim[0]
            if name + "()" in SOURCES:
                return base | {ASKED}
            if name == "net/http.Request.RemoteAddr":
                return NOTHING
            if name in ("net/http.StatusUnauthorized", "net/http.StatusForbidden"):
                return NOTHING
            if name.startswith("net/http.Request."):
                return NOTHING
        return base

    def call(self, node):
        aim, func = node.aim, node.func
        base = NOTHING
        if isinstance(func, go.Select):
            base = self.labels(func.base)
        elif not isinstance(func, go.Ident):
            base = self.labels(func)
        args = [self.labels(arg) for arg in node.args]
        given = frozenset().union(*args) - {ON, OFF} if args else NOTHING
        self.status(node, func)
        name = getattr(func, "name", "")
        if name.startswith("Abort") and self.function:
            # A middleware that says what it checks and stops some requests.
            asked = self.tests[-1][1] if self.tests else set()
            hints = tokens(self.function.name) | asked & (ROLES | WEAK)
            if hints & (CHECKS | ROLES | WEAK) and not hints & {
                "csrf",
                "cors",
                "limit",
            }:
                self.seen.signed = True
                self.seen.role = self.seen.role or bool(ROLES & hints)
                self.seen.guards.append(self.place(node))
        if not isinstance(aim, tuple) or not aim:
            if name and CHECKS & tokens(name) and aim != "convert":
                self.seen.unsure = self.seen.unsure or bool(self.tests) or not given
            return base | given
        if isinstance(aim[0], Func):
            return self.own(node, aim, base, args, given, name)
        return self.library(node, aim[0], base, args, given, name)

    def status(self, node, func):
        """c.JSON(401, ...), http.Error(w, "...", http.StatusForbidden) and the like."""
        for arg in node.args:
            value = None
            if isinstance(arg, go.Number):
                value = arg.value
            elif isinstance(arg, (go.Select, go.Ident)) and isinstance(arg.aim, tuple):
                value = STATUS.get(arg.aim[0])
            if value in (401, 403):
                self.refused(node, value)
                return
        name = getattr(func, "name", "") or ""
        if REFUSED.search(name) and not name.startswith("Is"):
            self.refused(node, 403 if "orbidden" in name else 401)
        elif "edirect" in name and any(
            SIGN_IN_PAGE.search(written(a)) for a in node.args
        ):
            self.refused(node, 401)

    def own(self, node, aim, base, args, given, name):
        first = aim[0]
        method = first.owner is not None and isinstance(node.func, go.Select)
        args = [found | switch(a) for found, a in zip(args, node.args, strict=True)]
        labels = [base, *args] if method else args
        shape = first.node.shape
        if shape.variadic and len(args) > len(shape.parameters):
            fixed = len(shape.parameters) - 1 + method
            rest = frozenset().union(*labels[fixed:])
            labels = [*labels[:fixed], rest]
        gives = NOTHING
        for function in aim[:4]:
            found = self.reader.look(function, tuple(labels), self.depth + 1)
            if found.signed and self.optional():
                found = replace(found, signed=False, maybe=True)
            if self.looked and any(not o.tied for o in found.operations):
                operations = [replace(o, tied=True) for o in found.operations]
                found = replace(found, operations=operations)
            self.seen.join(found)
            if any(map(self.confirms, found.operations)):
                self.looked = True
            for operation in found.operations:
                self.seen.through.setdefault(operation.place, self.place(node))
            gives |= found.gives
        text = " ".join(written(arg) for arg in node.args)
        if (
            GETS_USER.match(name)
            and ASKED not in given
            or SHOWN in given
            and IDENTITY.search(name)
            or (IDENTITY.search(text) and USER in gives)
        ):
            self.seen.named = True
            return frozenset((USER,))
        near = tokens(name) | tokens(first.owner or "")
        if self.function and not tokens(name) & {"log", "error", "warn", "info"}:
            near |= tokens(self.function.name)
        if isinstance(node.func, go.Select):
            near |= tokens(getattr(node.func.base, "name", "") or "")
        # A context or a whole request may hold the address as well, and much else.
        addressed = any(
            ADDRESS in labels and (strip(arg.type) or ("", ""))[1] in ADDRESS_TYPES
            for arg, labels in zip(node.args, args, strict=False)
        )
        if addressed and LIMITS & near:
            self.seen.addresses.append((self.place(node), "forwarded"))
        if CHECKS & tokens(name) and any(
            ROLES & tokens(getattr(arg, "name", "") or "") for arg in node.args
        ):
            self.seen.role = True  # require(ScopeWrite, handler)
        if ROLES & tokens(name) and USER in base | given:
            self.seen.role = self.seen.role or self.seen.signed
        if CHECKING.match(name) and CHECKS & tokens(name) and not self.seen.signed:
            self.seen.maybe = True
        said = tokens(name)
        if MAY & said and given & {USER, ASKED} or SURE & said and len(args) > 1:
            self.seen.owner = True
            self.seen.matched |= NAMED in given
        return gives

    def library(self, node, name, base, args, given, called):
        both = base | given
        if name.startswith("builtin."):
            return given
        if name + "()" in SOURCES:
            if called == "Get" and node.args or called in ("GetHeader", "Header"):
                header = written(node.args[0]).lower()
                if header in FORWARDED:
                    return frozenset((ASKED, ADDRESS))
                if header in SHOWS:
                    return frozenset((SHOWN,))
            if COOKIES.search(name + "()"):
                return frozenset((SHOWN,))
            if called in PARAMS:
                return both | {ASKED, NAMED}
            return both | {ASKED}
        if name in ADDRESSES and not self.reader.trusts():
            return frozenset((ASKED, ADDRESS))
        text = written(node.args[0]) if node.args else ""
        key = text or (getattr(node.args[-1], "name", "") if node.args else "")
        if name == "net/http.Header.Get" and text.lower() in FORWARDED:
            return frozenset((ASKED, ADDRESS))
        if name == "net/http.Header.Get" and text.lower() in SHOWS:
            return frozenset((SHOWN,))
        if called in ("Scan", "StructScan", "Decode", "All") and USER in base:
            self.fill(node.args)
        if (
            called in KEEPERS
            and self.keeps(name)
            and (
                IDENTITY.search(key or "")
                or IDENTITY.search(" ".join(words(key)))  # sessionContextKey
                or key.lower() == "id"
            )
        ):
            self.seen.named = True
            return frozenset((USER,))
        if name in PROVES or called.startswith("Verify"):
            self.seen.verified = True
        if name.endswith(".ParseUnverified"):
            self.seen.tokens.append((self.place(node), "not-verified"))
            return both
        if PARSES.search(name) or name.startswith("github.com/coreos/go-oidc"):
            self.seen.named = True
            return frozenset((USER,))
        if "session" in name.rpartition("/")[2].lower() and IDENTITY.search(
            " ".join(written(arg) for arg in node.args)
        ):
            self.seen.named = True
            return frozenset((USER,))
        if ROLES & tokens(called) and self.tests or "casbin" in name:
            self.seen.role = True
        operation = self.operation(node, name, base, args, both)
        if operation:
            operation.tied = operation.tied or self.looked
            self.seen.operations.append(operation)
            if self.confirms(operation):
                self.looked = True
            if operation.tied or SHOWN in both:
                self.fill(node.args)
                return both - {ASKED} | {USER}
            return both - {ASKED}
        return both | {USER} if SHOWN in both and SQL.match(text) else both

    @staticmethod
    def confirms(operation):
        """Whether it looks up what was asked for as something of the user."""
        return operation.kind == "read" and operation.by_request and operation.tied

    def fill(self, nodes):
        """A record of the user is written into these variables."""
        for node in nodes:
            if isinstance(node, go.Unary) and node.operator == "&":
                node = node.value
                while isinstance(node, (go.Select, go.Index)):
                    node = node.base
                if isinstance(node, go.Ident):
                    self.put(node.aim, frozenset((USER,)))

    @staticmethod
    def keeps(name):
        return name.startswith(
            ("github.com/gin-gonic/gin.", "github.com/labstack/echo.", "context.")
        ) or name.startswith(
            ("github.com/gofiber/fiber.", "github.com/gorilla/context.")
        )

    # Stored records

    def operation(self, node, name, base, args, both):
        called = name.rpartition(".")[2]
        if name.startswith(DATABASES) or called in ("Raw", "SQL") and ORMS.search(name):
            position = TEXTS.get(called)
            if name.startswith(DATABASES[2]) and position == 0:
                position = 1
            if position is None or position >= len(node.args):
                return None
            return self.sql(node, written(node.args[position]), args[position + 1 :])
        if (found := ORMS.search(name)) and found[1] in ENDS:
            return self.orm(node, ENDS[found[1]], both)
        if (found := MONGO.search(name)) and found[1] in MONGOS:
            table = getattr(node.func.base, "name", "") if node.func else ""
            return self.made(node, MONGOS[found[1]], table, both, NOTHING)
        return None

    def sql(self, node, text, rest):
        found = SQL.match(text)
        if not found:
            return None
        both = frozenset().union(*rest) if rest else NOTHING
        where = WHERE.search(text)
        columns = COLUMN.findall(where[1]) if where else []
        if any(SECRETS & tokens(column) for column in columns):
            return None  # who knows the secret may use the record
        if COUNTS.match(text):
            return None
        if any(OWNERS.match(column) for column in columns):
            # A record is tied to an owner, unless all of it is what was asked for.
            both |= {USER} if not rest or any(ASKED not in r for r in rest) else NOTHING
        kind = VERBS[found[1].lower()]
        table = found[2].rpartition(".")[2]
        return self.made(node, kind, table, both if where else both - {ASKED}, columns)

    def orm(self, node, kind, both):
        table = ""
        for part in self.parts(node):
            if isinstance(part, go.Call) and part.args:
                last = getattr(part.func, "name", "")
                if last == "Table":
                    table = written(part.args[0]) or table
                elif last == "Model" or not table and part is node:
                    table = self.table_of(part.args[0]) or table
                if last in ("Where", "Not", "Or"):
                    columns = COLUMN.findall(written(part.args[0]))
                    named = any(OWNERS.match(column) for column in columns)
                    if named and any(
                        ASKED not in self.labels(a) for a in part.args[1:]
                    ):
                        both |= {USER}
        return self.made(node, kind, table, both, NOTHING)

    def parts(self, node):
        """The calls of a chain, from the end."""
        for _ in range(40):
            yield node
            func = getattr(node, "func", None)
            node = func.base if isinstance(func, go.Select) else None
            if node is None:
                return

    def table_of(self, node):
        """The name of the type of records that an expression holds."""
        kind = strip(node.type)
        for _ in range(4):
            if kind and kind[0] in ("list", "pointer"):
                kind = strip(kind[1])
            elif kind and kind[0] == "map":
                return ""
        if kind and kind[0] == "named" and kind[1] in self.world.types:
            return kind[1].rpartition(".")[2]
        return ""

    def made(self, node, kind, table, labels, _):
        return Operation(
            kind,
            model(table),
            self.place(node),
            by_request=ASKED in labels,
            tied=USER in labels,
        )


KEEPERS = frozenset(
    "Get MustGet GetString GetInt GetInt64 GetUint GetUint64 Value Locals GetOk".split()
)
STATUS = {
    "net/http.StatusUnauthorized": 401,
    "net/http.StatusForbidden": 403,
    "github.com/gofiber/fiber.StatusUnauthorized": 401,
    "github.com/gofiber/fiber.StatusForbidden": 403,
}


def owned(world):
    """Names of records that have a field for their owner."""
    found = set()
    for entry in world.types.values():
        shape = entry.node.shape
        if isinstance(shape, go.StructOf):
            names = [name for name, *_ in shape.fields if name]
            if any(OWNERS.match(n) and not MADE_BY.match(n) for n in names) and any(
                name.lower() in ("id", "uid", "uuid", "slug") or name.endswith("ID")
                for name in names
            ):
                found.add(model(entry.node.name))
    found.discard("")
    return found


@dataclass(slots=True)
class Asked:
    """What one route has of its own, besides what stands before its whole group."""

    facts: Facts
    group: object
    role: bool = False
    unsure: bool = False
    owner: bool = False
    through: dict = field(default_factory=dict)


def named(item):
    """The words in the name of something that a request passes."""
    if isinstance(item, str):
        return tokens(item.rpartition("/")[2])
    function = item[0] if isinstance(item[0], Func) else item[1]
    return tokens(function.name.rpartition(".")[2]) if function else set()


ADMINS = frozenset(
    "admin admins administrator administrators superuser superadmin".split()
)


def for_admins(world):
    """Functions of which every route has a check that names administrators. Others may
    be let in by it as well."""
    found = {}
    for route in go_routes.routes(world):
        *front, handler = route.layers or ["?"]
        if isinstance(handler, str) or not isinstance(handler[0], Func):
            continue
        passed = [*go_routes.chain(route)[0], *front]
        said = {word for item in passed for word in named(item)}
        for item in passed:
            for arg in getattr(item, "args", ()):  # also of what is imported
                if isinstance(arg, go.Text):
                    said |= tokens(arg.value or "")
        only = bool(said & ADMINS or any(ADMINS & {*words(w)} for w in said))
        found[handler[0]] = found.get(handler[0], True) and only
    return {function for function, only in found.items() if only}


def refuses_others(handler):
    """GET if a handler begins with a refusal of every other method."""
    node = handler[0].node if isinstance(handler[0], Func) else handler[0]
    for item in (node.body or ())[:3]:
        if isinstance(item, go.If) and isinstance(item.test, go.Binary):
            first, last = item.test.items[0], item.test.items[-1]
            said = getattr(last, "name", "") or getattr(last, "value", "") or ""
            if item.test.operator == "!=" and getattr(first, "name", "") == "Method":
                return "GET" if str(said).upper() in ("GET", "METHODGET") else None
    return None


def facts(world, found=None):
    """One Asked for each route of the project."""
    reader, result = Reader(world), []
    for route in found if found is not None else go_routes.routes(world):
        before, address, known = go_routes.chain(route)
        whole, own = Seen(), Seen()
        for item in before:
            whole.join(reader.layer(item), False)
        *front, handler = route.layers or ["?"]
        role, router = False, route.router.real() if route.router else None
        while router is not None and router.beside:
            of_one = [item for layers, *_ in router.before for item in layers.items]
            before = [item for item in before if all(item is not i for i in of_one)]
            front, router = [*of_one, *front], router.parent.real()
        for item in front:
            own.join(reader.layer(item), False)
            role = role or bool(ROLES & named(item))
            for arg in () if isinstance(item, str) else getattr(item, "args", ()):
                if isinstance(arg, go.Text):  # it says which role, also "ROLE_USER"
                    role = role or bool(ROLES & tokens(arg.value or ""))
        role = role or own.role
        answer = reader.layer(handler, True)
        own.join(answer)
        whole.join(own)
        if route.method in ("POST", "PUT", "PATCH", "DELETE"):
            # Such a route looks a record up to change something, not to show it.
            whole.operations = [
                replace(o, by_request=False) if o.kind == "read" else o
                for o in whole.operations
            ]
        name, method = "", route.method
        if not isinstance(handler, str) and isinstance(handler[0], Func):
            name = handler[0].name
        if method == "ANY" and not isinstance(handler, str):
            method = refuses_others(handler) or method
        one = Facts(
            framework=route.framework,
            method=method,
            place=Place(route.path or "?", max(1, route.line)),
            pattern=address,
            name=name,
            language="go",
            operations=whole.operations,
            signed=whole.signed,
            role=whole.role,
            owner=whole.owner,
            unsure=whole.unsure or not known or whole.maybe and not whole.signed,
            verified=whole.verified,
            tokens=whole.tokens,
            addresses=whole.addresses,
            guards=whole.guards,
            group=str(top(router)),
        )
        result.append(
            Asked(
                one,
                router,
                # Checks inside the functions count where the group itself has none.
                role or own.role and not any(reader.layer(i).role for i in before),
                own.unsure or own.maybe and not whole.signed,
                own.owner,
                answer.through,
            )
        )
    return result


def checks_tokens(world):
    """Whether an app also reads tokens in a way that looks at their signature."""
    return any(
        isinstance(node, go.Call)
        and isinstance(node.aim, tuple)
        and node.aim
        and isinstance(node.aim[0], str)
        and (PARSES.search(node.aim[0]) or node.aim[0].endswith(".Verify"))
        for function in world.functions
        for node in go_routes.walk(function.node.body or ())
    )


def certain(every, results, checked=False):
    """Nothing about who may do what was right nine times in ten on projects that were
    never seen before, so all of it is asked. Many routes are open on purpose, and a check
    can stand in a wrapper. checked: whether the app checks tokens somewhere."""
    places = {one.facts.place: one for one in every}
    for result in results:
        one = places.get(result.steps[0][0]) if result.steps else None
        if result.reason == "token-not-verified" and checked:
            question = "Is this token checked before something believes it?"
            result = replace(result, certainty=CHECK, question=question)
        if result.rule == SIGN_IN and one is not None and one.facts.verified:
            continue  # a message of another server with a signature
        if result.rule == OWNER and result.certainty == FOUND:
            question = "May everybody who is signed in use the records of the others?"
            if one is not None:
                if PROFILES & {*words(one.facts.pattern), *words(one.facts.name)}:
                    question = "Is this what everybody may see of the others?"
            result = replace(result, certainty=CHECK, question=question)
        if result.rule == SIGN_IN and result.certainty == FOUND:
            question = "Is this meant to work for people who are not signed in?"
            result = replace(result, certainty=CHECK, question=question)
        if result.reason == "webhook-not-verified" and result.certainty == FOUND:
            question = "What makes sure that the right server sent this?"
            result = replace(result, certainty=CHECK, question=question)
        if result.reason == "token-not-verified" and result.certainty == FOUND:
            question = "Who hands this token over, and who checked its signature?"
            result = replace(result, certainty=CHECK, question=question)
        yield result


MOST = 3
HELD = frozenset(
    "accessible owned own mine access permission permissions allowed authorize authorized "
    "can may ensure require".split()
)


def worth(world, every, results):
    """Leave out questions that the names around them answer: about owners for routes of
    administrators, lists that name no record, and functions such as loadOwnedOrder, and
    about a sign-in where the route is added together with something like LoginRequired or
    its whole server is wrapped. Of many, the first few stand for the others."""
    routes, functions, guarded = {}, {}, wrapped(world)
    for one in every:
        routes.setdefault(one.facts.place, one)
    for function in world.functions:
        functions.setdefault(function.path, []).append(function)

    def said(place):
        found = set()
        for function in functions.get(place.path, ()):
            if function.node.line <= place.line <= function.node.end:
                found |= {*words(function.name)}
                for node in go_routes.walk(function.node.body or ()):
                    if isinstance(node, go.Call) and node.line == place.line:
                        found |= {*words(getattr(node.func, "name", "") or "")}
        return found

    kept, asked = [], {OWNER: [], SIGN_IN: []}
    for result in results:
        one = routes.get(result.steps[0][0]) if result.steps else None
        if result.rule not in asked or result.certainty != CHECK or one is None:
            kept.append(result)
            continue
        if result.rule == SIGN_IN:
            place = one.facts.place
            if one.facts.framework != "net/http" or not (
                beside(functions.get(place.path, ()), place.line, guarded)
            ):
                asked[SIGN_IN].append(result)
            continue
        changes = result.reason.startswith("changes")
        if not changes and not SEGMENT.search(one.facts.pattern):
            continue
        name = {*words(one.facts.pattern), *words(one.facts.name)}
        for place, _ in result.steps[1:]:
            name |= said(place) | said(one.through.get(place, place))
            name |= {*words(place.path)}
        if name & (ROLES | HELD):
            continue
        asked[OWNER].append(result)
    for some in asked.values():
        some.sort(key=lambda r: not r.reason.startswith("changes"))
        if len(some) > MOST:
            more = f" {len(some) - MOST} more routes raise the same question."
            some[:] = [
                replace(one, question=one.question + more) for one in some[:MOST]
            ]
        kept += some
    return kept


def beside(functions, line, guarded):
    """Whether the call that adds a route also names a check, such as LoginRequired, or
    adds it to a server with a check around it."""
    for function in functions:
        for call in go_routes.walk(function.node.body or ()):
            if not isinstance(call, go.Call) or call.line != line:
                continue
            if servers(function, getattr(call.func, "base", None)) & guarded:
                return True
            waiting, said = [*call.args], []
            while waiting:
                node = waiting.pop()
                if isinstance(node, go.Closure):
                    continue
                if isinstance(node, go.Call):
                    said.append(node.func)
                elif isinstance(node, go.Composite):
                    said += [value for _, value in node.rows]
                waiting += go_routes.children(node)
            if any(GUARDS.search(getattr(n, "name", "") or "") for n in said):
                return True
    return False


SERVERS = ("named", "net/http.ServeMux"), ("named", "net/http.Handler")


def wrapped(world):
    """The servers that a check is put around as a whole, as in auth(settings, mux)."""
    found = set()
    for function in world.functions:
        for call in go_routes.walk(function.node.body or ()):
            if isinstance(call, go.Call) and GUARDS.search(
                getattr(call.func, "name", "") or ""
            ):
                for arg in call.args:
                    known = getattr(arg, "name", "") == "DefaultServeMux"
                    if known or (strip(arg.type) or ())[:2] in SERVERS:
                        found |= servers(function, arg)
    return found


def servers(function, node):
    """Names for the servers that an expression can stand for: a field, a variable of the
    package, or a variable of this function and what was put into it."""
    found, waiting = set(), [node]
    while waiting:
        node = waiting.pop()
        if isinstance(node, go.Select):
            found.add((node.name, (strip(node.base.type) or ())[:2]))
        elif isinstance(node, go.Ident) and not isinstance(node.aim, int):
            key = node.name, function.package
            if node.name == "http":  # http.HandleFunc adds to the server of the library
                key = "DefaultServeMux", ("package", "net/http")
            found.add(key)
        elif isinstance(node, go.Ident) and (id(function), node.aim) not in found:
            found.add((id(function), node.aim))
            for one in go_routes.walk(function.node.body or ()):
                if isinstance(one, (go.Assign, go.Declare)):
                    aims = go_doubts.targets(one, True)
                    if node.aim in aims and len(aims) == len(one.values):
                        waiting.append(one.values[aims.index(node.aim)])
    return found


GUARDS = re.compile(
    r"(?i)auth(?!or(?!i[sz]))|log(?:ged)?_?in_?(?:required|only)|protect|signed_?in|"
    r"require_?(?:log|sign|session|user|admin|owner|member|role|perm|key|token|access|api)|"
    r"admin_?(?:only|required)|session_?(?:check|required)"
)


def top(router):
    """The server that a group of routes belongs to."""
    for _ in range(30):
        if router is None or router.real().parent is None:
            break
        router = router.real().parent
    return id(router.real()) if router else None


PROFILES = frozenset("profile profiles public feed".split())
LOOKS = frozenset("list get search find query fetch show count".split())
READS = frozenset(("GET", "HEAD", "OPTIONS"))
# Routes about the person who asks. They need no role.
SERVES = ROLES | {"manage", "management", "system", "settings", "config", "policy"}
OWN = frozenset("me self my own mine current logout profile preferences".split())


def above(router):
    """The group around a group, if it is one of its kind and not the whole server."""
    parent = router.parent.real() if router is not None and router.parent else None
    return parent if parent is not None and parent.parent is not None else router


def only_reads(facts_):
    """Some apps ask with POST for a list. The name of the function says so."""
    named_ = [w for w in words(facts_.name) if w not in ("admin", "handle", "api")]
    return facts_.method in READS or bool(named_) and named_[0] in LOOKS


def roles(every):
    """Routes that ask for no role although most others of their group do."""
    groups, wider = {}, {}
    for one in every:
        groups.setdefault(id(one.group), []).append(one)
        for router in {id(one.group), id(above(one.group))}:
            wider.setdefault(router, []).append(one)
    for group in groups.values():
        for one in group:
            facts_ = one.facts
            if one.role or one.unsure or one.owner or facts_.secret:
                continue
            if not (facts_.signed or facts_.unsure or facts_.role):
                continue
            if is_public(facts_) and not facts_.role:
                continue
            if OWN & {*words(facts_.pattern), *words(facts_.name)}:
                continue
            reads = only_reads(facts_)
            if not facts_.operations and not SERVES & {
                *words(facts_.pattern),
                *words(facts_.name),
            }:
                continue  # nothing says that it does more than others may do
            asked = []
            for others in (group, wider[id(above(one.group))]):
                near = [
                    o for o in others if o is not one and only_reads(o.facts) == reads
                ]
                asked = [other for other in near if other.role]
                if len(near) > 1:
                    break
            if len(asked) < 2 or len(asked) * 3 < len(near) * 2:
                continue
            if not SEGMENT.search(facts_.pattern) and all(
                SEGMENT.search(other.facts.pattern) for other in asked
            ):
                continue  # those are asked about one record, and this one names none
            kept = [o for o in facts_.operations if not o.tied and not o.governed]
            if facts_.operations and not kept:
                continue
            writes = [o for o in kept if o.kind != "read"]
            private_ = [o for o in kept if private(o.model) == 2]
            if reads and not private_:
                continue
            steps = [(facts_.place, ENTRY), (asked[0].facts.place, NEIGHBOUR)]
            steps += [(o.place, MESSAGES[o.kind]) for o in (writes or private_)[:1]]
            yield Result(
                ROLE,
                CHECK,
                MEDIUM,
                facts_.place,
                "role-neighbours-check",
                facts_.framework,
                facts_.method,
                "go",
                False,
                tuple(steps),
                "May everybody who is signed in use this route?",
            )


NEIGHBOUR = "A route next to it asks for a role or right"
SEGMENT = re.compile(r"[:{*]")
