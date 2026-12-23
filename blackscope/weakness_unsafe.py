"""Find secrets and unsafe settings in the code of one project.

read looks at the tree of a Python, JavaScript or TypeScript file and follows names that
get one value in it. Other text files are only searched for secrets. connect then adds
the signing keys that one file takes from another. No part of a secret leaves read.
"""

import posixpath
import re
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field, replace
from itertools import islice

from . import weakness_secrets as secrets
from .crypto_flow import (
    Adjust,
    Assign,
    Attr,
    Branch,
    Call,
    Class,
    Const,
    Either,
    Function,
    Group,
    Import,
    Index,
    Join,
    Name,
    Other,
    Return,
    Table,
    Typed,
)
from .crypto_walk import LANGUAGES
from .weakness import CHECK, FOUND, MAX_STEPS, Step, Weakness
from .weakness_code import (
    PYTHON,
    Choice,
    Compare,
    Decorated,
    Element,
    Export,
    Logic,
    Not,
    Spread,
    children,
    dotted,
    walk,
)
from .weakness_spots import mark_of

NAME = "unsafe"
SECRET_RULES = frozenset(("secret-value", "secret-fallback", "signing-key-in-code"))
MAX_FOLLOWED = 12
MAX_DEPTH = 50
MAX_IGNORED = 20_000
MAX_DRAWS = 8  # A file with more of them makes samples or a game.
MAX_RULES = 5_000  # in all .gitignore files. Without a rule a result stays certain.
# These also make fingerprints, where the key is only a label.
HASHERS = frozenset(("crypto.createHmac", "hmac.new", "hmac.digest"))
CONNECTS = re.compile(
    r"(?i)(?:create)?(?:connect|connection|pool|pool_?cluster|login|sequelize|auth|authenticate)(?:_?async)?"
)
HERE = ("localhost", "127.0.0.1", "::1")
THIS_COMPUTER = re.compile(
    r"(?i)(?:https?)?://(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/]|$)"
)
EVERYWHERE = ("0.0.0.0", "::")  # noqa: S104
STAR = "Browsers refuse this combination. Does a library send the visitor's own origin back instead?"
LEFT_OUT = (
    "Git leaves this file out by its .gitignore. Was it ever committed or shared?"
)
OPTIONAL = "Is this choice off by default, and which servers get it?"
OPTIONAL_ORIGIN = "Who chooses this setting, and is it off by default?"
SHOWN = "Does this code also run for real, or is it only a sample?"
LIVE_SETTING = "Is the setting always there when the program runs for real?"
DEBUGGER = "The debugger can run code and listens on every address."
STARTED = "Is this file started directly on the live server?"
SAMPLE = "Is this value used, or is it only a sample?"
NEVER_MADE = "Does the program use this class? Nothing outside tests seems to."
NOT_NAMED = "Is this value in use anywhere? Apart from tests, no code that was read has its name."
ELSEWHERE = "Does the live server run with this value, or does something else set it?"
MAIL_HOST = (
    "Does the mail server run on the same computer, or is the way to it encrypted?"
)
CHANGED = (
    "The file also sets this in another line. Which one counts on the live server?"
)
COOKIE_OPTIONS = {"HttpOnly": "httpOnly", "Secure": "secure"}
MAX_LINKED = 20  # names that are followed to find out what an object is part of
IN_BROWSER = (
    "Does code for the browser read this variable? The build puts it only there."
)
SET_BY_NAME = (
    "session-cookie",
    "no-cross-site-protection",
    "any-origin-with-credentials",
    "signing-key-in-code",
    "debug-on",
)
NEVER_READ = "Does a connection of this project really use this setting?"
READ_ONLY = "Is the answer trusted, for example as code or settings?"
NEARBY = "Is this server always on the same computer?"
SCANNED = "Does this only look at how a server answers?"
GUESSED = "Does anything trust that nobody can guess this value?"
CROSS = "Does this branch also run on the live server?"
COOKIE_API = {
    "HttpOnly": "cookie.httpOnly",
    "Secure": "cookie.secure",
    "SameSite": "cookie.sameSite",
}
# rule: (class, CWE, api, what was seen)
RULES = {
    "secret-value": ("secret-in-code", 798, "secret.value", "A password, key or token is written in the file."),
    "secret-fallback": ("secret-in-code", 798, "secret.fallback", "A fixed text takes the place of a secret when a setting is missing."),
    "signing-key-in-code": ("secret-in-code", 798, "secret.signing-key", "The key that signs or encrypts is written in the code."),
    "secret-sent-to-browser": ("secret-in-code", 200, "secret.public-variable", "The name of this variable makes the build put a server secret into the browser."),
    "server-key-in-browser": ("secret-in-code", 200, "secret.browser-client", "A client that needs a secret key is allowed to run in the browser."),
    "certificate-check-off": ("unsafe-transport", 295, "tls.certificate-check", "The check of the server certificate is switched off."),
    "host-key-check-off": ("unsafe-transport", 295, "ssh.host-key-check", "An unknown SSH server is trusted without a check."),
    "password-over-plain-connection": ("unsafe-transport", 319, "http.credentials", "A password or token can be sent over a connection without encryption."),
    "plain-address-accepted": (
        "unsafe-transport",
        319,
        "http.accepted-address",
        "The code accepts an address without encryption for a system that gets a password or token.",
    ),
    "session-cookie": ("unsafe-cookie-or-cors", None, "cookie", "A cookie for signing in lacks protection."),
    "no-cross-site-protection": ("unsafe-cookie-or-cors", 352, "csrf", "Protection against requests from other sites is missing or switched off."),
    "any-origin-with-credentials": ("unsafe-cookie-or-cors", 942, "cors.any-origin", "Every site may send requests with the visitor's cookies and read the answer."),
    "star-with-credentials": ("unsafe-cookie-or-cors", 942, "cors.star", "Any origin is allowed together with cookies."),
    "weak-random": ("weak-random", 338, "random", "A value that must be hard to guess comes from predictable random numbers."),
    "debug-on": ("debug-in-production", 489, "debug", "Debug mode is switched on."),
    "error-details-shown": ("debug-in-production", 209, "error.stack", "The answer to the visitor contains a stack trace."),
}  # fmt: skip
# Names that say nothing about which address is meant.
ANY_ADDRESS = frozenset(
    "url uri value v s x address addr link href input parsed u protocol scheme".split()
)
MAX_APART = 30  # lines
MANY = "(many)"
MAX_PASSED = 500
MAX_KINDS = 4
MANY_KEYS = "Is this a real key, or an example? Keys of many services stand here."
ADDRESS_LIKE = frozenset(
    "url uri host endpoint server address base origin site link".split()
)
REFINES = ("refine", "superRefine", "transform", "custom", "validate", "pipe")
FILLS = ("fill", "type", "sendKeys", "send_keys", "setValue", "pressSequentially")
# https:// is put in front of an address that has none.
COMPLETED = re.compile(r"[\"'`]https://(?:\$?\{|[\"'`]\s*(?:\+|\.concat))")
BOTH = re.compile(r"/?\(?\^?\(?(?:\?:)?https?(?:\?|\(s\)\?|\|https):")
COOKIE_CWE = {"cookie.httpOnly": 1004, "cookie.secure": 614, "cookie.sameSite": 352}
LIVE = re.compile(
    r"(?i)(?:is_?|__)?(?:node_env|app_env|flask_env|django_env|vercel_env|environment|debug|dev|"
    r"development|prod|production|testing|test|local|__dev__)(?:_?mode)?"
)
DEVELOPMENT_FILE = re.compile(
    r"(?i)(?:^|.*/)(?:[^/]*[._-])?(?:dev|develop|development|devstack|local|test|tests|testing|ci|e2e)"
    r"(?:[._-][^/]*)?\.[a-z]+"
)
# A description of an interface, full of examples.
INTERFACE = re.compile(r"[\s{]*(?:#[^\n]*\n\s*)*[\"']?(?:openapi|swagger)[\"']?\s*:")
# Every .env.name but those of a server that runs for real.
DEVELOPMENT_ENV = re.compile(
    r"(?i)(?:.*/)?\.env\.(?!prod|production|live|staging|sandbox)[^/]*"
)
DEVELOPMENT_FOLDER = re.compile(
    r"(?i)(?:^|/)(?:(?:dev|development|local|emulators?)(?:-\w+)?|\.oss-scanner)/"
)
TEST_FILE = re.compile(
    r"(?i)(?:^|.*/)(?:_*(?:[a-z0-9]+[-_])*tests?(?:[-_][a-z0-9]+)*|__\w+__|testing|testing[-_]support|factories|[\w-]*fixtures?(?:__)?|integration|[\w-]*test[-_]?utils?|__tests__|__mocks__|mocks?|spec|specs|testdata|fixtures|(?:[a-z0-9]+[-_])*e2e(?:[-_][a-z0-9]+)*|"
    r"cypress|playwright)/.*|(?:.*/)?(?:test[-_][^/]*|[^/]*_test\.py|tests?\.py|(?-i:test[A-Z])\w*\.[cm]?[jt]sx?|conftest\.py|"
    r"[^/]*[._-][a-z]{0,10}(?:test|spec|story|stories|mock|bench|smoke)\.[a-z]{1,5}|[^/]*[a-z0-9](?-i:Tests?)\.[a-z]{1,5}|mocks?\.[^/]*|testing\.[^/]*|[\w-]*test[-_]?utils?\.[^/]*|[\w.-]*fixtures?\.[^/]*|"
    r"(?:vitest|jest|playwright|cypress)(?:[._-]?setup)?\.[^/]*)"
)
# Code that shows how something works, or fills an empty database.
SHOWN_FILE = re.compile(
    r"(?i)(?:^|.*/)(?:[\w-]*examples?(?:[-_]\w+)?|samples?|demos?|docs?|tutorials?|[^/]*(?:lecture|assignment|exercise|homework)[^/]*|(?:aulas?|cursos?)(?:[-_ ]?\d+|[-_ ]\w+)?|courses?|(?:lessons?|chapters?|week|day|part)[-_ ]?\d+[^/]*|[0-9]{1,2}[-_][^/]*/(?:.*/)?[0-9]{1,2}[-_][^/]*|lessons?|seeds?|seeders?|playgrounds?|benchmarks?|sandbox|\.devcontainer|\.ci|\.agents)/.*"
    r"|(?:.*/)?demo\.[^/]*|(?:.*/)?[^/]*(?:seed|populate|example|sample|placeholders|swagger|openapi|postman)[^/]*|.*\.mdx?"
)
# A tool that a person starts, which has its own copy of a key for local use.
BUILD_FILE = re.compile(
    r"(?i)(?:.*/)?[^/]*(?:webpack|rollup|esbuild|codegen|gulpfile|gruntfile|vite\.config)[^/]*"
)
# A setting whose name says that it loosens a check.
UNCHECKED = frozenset(
    "insecure unverified unsafe untrusted no non noverify verifying".split()
)
# These words next to that of a certificate name an option that says what it does. One
# that switches encryption off altogether, such as SSL_DISABLED, is about something else.
OPTED = frozenset(
    "bypass skip ignore strict unsafe check verify validate verification validation".split()
)
NOT_VERIFIED = frozenset(
    "bypass skip ignore strict no not non disable disabled unsafe".split()
)
CERTIFICATES = frozenset("ssl tls cert certs certificate certificates".split())
# A function that only looks at how a server answers.
PROBES = frozenset(
    "test scan probe ping detect reachable alive health cipher ciphers".split()
)
CARRIES = frozenset("auth headers data json cookies cert files".split())
STRONG = re.compile(
    r"(?:.*\.)?(?:getRandomValues|randomBytes|randomInt|randomUUID|SystemRandom)|secrets\.\w+"
)
# What a token must be about, so that its name alone shows that it opens something.
OPENS = frozenset(
    "access auth session reset refresh api login bearer verification verify invite "
    "invitation password secret".split()
)
PROOFS = frozenset(
    "password passwd otp mfa 2fa twofactor verification verify verified reset login "
    "activation activate confirmation".split()
)
PINNED = frozenset("fingerprint thumbprint pinned pinning".split())
OBSCURES = frozenset("obscure obscured obfuscate obfuscation xor".split())
ABOUT_LOGIN = frozenset("auth oauth oauth2 oidc login sso csp saml".split())
PEOPLE = frozenset("authentication authenticate permission middleware".split())
TRACES = re.compile(r"(?i)stack_?trace|traceback|debug")
LOOSENS = frozenset(
    "insecure unauthorized bypass skip ignore allow untrusted signed verify strict "
    "validation validate loopback localhost local no auto".split()
)
SHOWS = frozenset("sample samples example examples preview mock dummy fixture".split())
ANSWERS = re.compile(
    r"(?i)(?:\w*(?:res|resp|response|reply)|rep|ctx|c|h|context)(?:$|[.(])"
)
TOOL_FILE = re.compile(r"(?i)(?:.*/)?(?:scripts?|tools?|install|installer)/.*")
# Other settings files come on top of this one.
DEFAULTS_FILE = re.compile(r"(?i)(?:.*/)?defaults?\.py")
# The passwords of services that only this file starts.
COMPOSE_FILE = re.compile(r"(?i)(?:.*/)?[^/]*compose[^/]*\.ya?ml")
# Something in the pipeline is owned by the check of workflows.
PIPELINE = re.compile(
    r"(?i)(?:.*/)?(?:\.github|\.circleci|\.gitlab)/.*|(?:.*/)?\.gitlab-ci\.yml"
)
CODE = frozenset("py pyw js mjs cjs jsx ts mts cts tsx java go".split())
SESSION = frozenset(
    "session sess sid auth jwt token refresh access login remember".split()
)
# A cookie about signing in that opens nothing.
NO_SESSION = frozenset(
    "captcha recaptcha hcaptcha turnstile csrf xsrf theme redirect method last status state hint return visitor public".split()
)
REQUESTS = frozenset(
    "get post put patch delete head options request stream client asyncclient session "
    "send urlopen poolmanager clientsession tcpconnector".split()
)
MAKES = frozenset(
    "generate gen create make new random get build issue mint produce unique".split()
)
DRAWN = {("token",), ("secret",), ("password",), ("passwd",), ("otp",), ("passcode",),
    ("nonce",), ("salt",), ("apikey",), ("pin",), ("csrf",), ("api", "key"), ("secret", "key"),
    ("session", "id"), ("verification", "code"), ("verify", "code"), ("reset", "code"),
    ("auth", "code"), ("login", "code"), ("recovery", "code"), ("backup", "code"),
    ("invite", "code"), ("access", "code"), ("otp", "code"), ("security", "code"),
    ("confirmation", "code"), ("activation", "code"), ("activation", "key")}  # fmt: skip
WEAK_DRAW = re.compile(
    r"random\.(?:random|randint|randrange|choice|choices|sample|getrandbits|uniform|shuffle|randbytes)"
    r"|numpy\.random\.\w+|Math\.random"
)
CONVERTS = frozenset(
    "str String int Number parseInt floor ceil round trunc join format from f hex".split()
)
LOOKS_UP = frozenset(
    "includes has test match indexOf some find endsWith startsWith exec every get search "
    "fullmatch endswith startswith".split()
)
SIGNERS = {
    "jsonwebtoken.sign": 1, "jsonwebtoken.verify": 1, "cookie-parser": 0, "crypto.createHmac": 1,
    "crypto.createCipheriv": 1, "crypto.createDecipheriv": 1, "jwt.encode": 1, "jwt.decode": 1,
    "jose.jwt.encode": 1, "jose.jwt.decode": 1, "hmac.new": 0, "hmac.digest": 0,
    "cryptography.fernet.Fernet": 0, "itsdangerous.URLSafeTimedSerializer": 0,
    "itsdangerous.URLSafeSerializer": 0, "itsdangerous.TimestampSigner": 0,
    "itsdangerous.Signer": 0, "jwt-simple.encode": 1, "jwt-simple.decode": 1,
    "hono/jwt.sign": 1, "hono/jwt.verify": 1,
}  # fmt: skip
SIGNER_OPTIONS = ("secret", "secretOrKey", "secret_key", "jwtSecret")
SIGNER_MORE = {
    "cookie-session": ("keys", "secret"),
    "@fastify/secure-session": ("key", "secret"),
    "iron-session": ("password",),
}
BROWSER_PARTS = ("next-auth/", "better-auth/react", "better-auth/client")
COOKIE_NAMES = frozenset("SessionMiddleware login_user set_cookie setCookie".split())
COUNTS = frozenset(
    "Math.random crypto.randomUUID uuidv4 uuid.v4 nanoid.nanoid uuid nanoid".split()
)
TOKENS = frozenset("token tokens jwt".split())
ASKED_AGAIN = ("secret.address-with-password", "debug")
NO_COOKIE = "Does this server know its visitors by a cookie? None was seen here."
VISITS = frozenset("req request res response resp reply ctx headers".split())
COOKIE_MODULES = (
    "express-session", "cookie-parser", "cookie-session", "next-auth", "better-auth",
    "iron-session", "koa-session", "flask_login", "@fastify/cookie", "@fastify/session",
    "@auth/", "@clerk/", "next/headers", "@supabase/ssr", "django.contrib.auth", "passport", "lucia",
)  # fmt: skip
SIGNER_MODULES = (
    "express-session", "cookie-session", "@fastify/jwt", "@fastify/session", "@fastify/cookie",
    "@fastify/secure-session", "@nestjs/jwt", "passport-jwt", "next-auth", "hono/jwt",
    "express-jwt", "koa-session", "koa-jwt", "iron-session", "better-auth",
    "starlette.middleware.sessions", "fastapi_users", "@auth/core",
)  # fmt: skip


@dataclass(slots=True, frozen=True)
class Seen:
    """rule: a key of RULES. text: the question of a check, or a note, in our words.
    name: that of a variable in a Compose file. made: the class that the place is in.
    more: other lines of the file that this one result stands for. setting: the mark of
    the name of a variable in an .env file. option: the setting of Flask or Django."""

    rule: str
    line: int
    column: int
    certainty: str = FOUND
    text: str = ""
    api: str | None = None
    name: str | None = None
    made: str | None = None
    more: tuple = ()
    setting: bytes = b""
    option: str | None = None


@dataclass(slots=True)
class Facts:
    """offered: {name of the module: Seen} for fixed texts that another file may use as
    a key. wanted: (name, line, column) of keys that come from another file. ignored:
    rules of a .gitignore. accepted: (name, line, column, function) of addresses that
    may start with http, and sent: (name, line, whether it is a
    password) of those that get a password or token.
    passed: (function, name, line) of addresses that a function gets, where the caller
    also has a password. cookies: the program knows a visitor by a cookie. started:
    files of Python that a Dockerfile or the like runs. used: names of classes that the
    file takes from others or uses itself, and "*" with a file of which it passes all on.
    named: marks of all names in the file that could be those of a secret, three bytes
    each. code: this is a program and not a settings file. given: settings of Flask and
    Django that get a value here."""

    seen: list = field(default_factory=list)
    offered: dict = field(default_factory=dict)
    wanted: list = field(default_factory=list)
    ignored: str = ""
    accepted: list = field(default_factory=list)
    sent: list = field(default_factory=list)
    passed: list = field(default_factory=list)
    cookies: bool = False
    started: list = field(default_factory=list)
    used: frozenset = frozenset()
    named: bytes = b""
    code: bool = False
    given: set = field(default_factory=set)


CHOSEN = Other()
ONLY_HERE = (
    "Does code for the browser read this variable too? This file stays on the server."
)
NEXT_SERVER_FILE = re.compile(
    r"(?:.*/)?(?:app/(?:.*/)?route|pages/api/.*|middleware|instrumentation)\.[cm]?[jt]sx?"
)
PAIR = ("check_hostname", "verify_mode")  # Together they are one result.
CLASS_NAME = re.compile(r"(?:[\w./-]*[./])?([A-Z]\w*)")
MAX_OFFERED = 2000


class Look:
    def __init__(self, nodes, language, path, text=""):
        self.nodes, self.python = nodes, language == PYTHON
        self.path = path
        self.test = bool(TEST_FILE.fullmatch(path))
        self.found = {}
        self.values, self.modules = {}, {}
        self.reached, self.tables, self.facts = {}, {}, {}
        self.wanted, self.exempt = {}, False
        self.inside = None  # the function that is looked at
        self.made = None  # the class that is looked at, if others have to name it
        self.outermost = None  # the one around all others
        self.inside_name = ""  # its own name, or that of the variable it is put into
        self.lines, self.accepted, self.sent = text.split("\n"), {}, {}
        self.passed, self.drew = {}, {}
        self.around, self.guarded = [], False
        self.loosened, self.optional, self.held = False, False, {}
        self.opted = False
        self.shown = bool(SHOWN_FILE.fullmatch(path))
        self.debugs = "debug" in secrets.words(path.rpartition("/")[2])
        self.apart = self.shown or bool(
            DEVELOPMENT_FILE.fullmatch(path) or DEVELOPMENT_FOLDER.search(path)
        )
        self.upgraded = {}  # (connection, function): the branches around starttls
        self.path_of_branches = ()
        self.collect()

    # Names

    def collect(self):
        """Which values each name gets. A name with two values has none that counts."""
        self.called, self.fields = set(), {}
        self.grown = {}  # what += and x = x + y add to each name
        nodes = [*walk(self.nodes)]
        for node in nodes:
            if isinstance(node, Import) and node.name:
                self.modules[node.name] = node.target.replace(".default", "")
            elif isinstance(node, Assign):
                self.assigned(node.target, node.value)
            elif isinstance(node, Adjust) and isinstance(node.target, Name):
                self.values.setdefault(node.target.name, []).append(None)
                self.grown.setdefault(node.target.name, []).append(node.value)
            elif isinstance(node, Function):
                for name, default in node.parameters:
                    self.values.setdefault(name, []).append(None)
                if node.name:
                    self.values.setdefault(node.name, []).append(node)
        self.all = nodes
        for node in nodes:
            if isinstance(node, Call):
                self.called.add(self.dotted(node.func))
            elif isinstance(node, Assign) and isinstance(node.target, (Attr, Index)):
                # app.config["KEY"] = "x" is read again as app.config["KEY"].
                name = self.dotted(node.target)
                self.fields.setdefault(name, []).append(node.value)

    def assigned(self, target, value):
        if isinstance(target, Name):
            while isinstance(value, Assign):
                value = value.value
            self.values.setdefault(target.name, []).append(value)
            if isinstance(value, Join) and any(
                isinstance(i, Name) and i.name == target.name for i in value.items[:4]
            ):
                self.grown.setdefault(target.name, []).append(value)
        elif isinstance(target, Table):
            for key, item in target.pairs:
                if not isinstance(key, Const) or not isinstance(key.value, str):
                    continue
                if item is None:
                    continue
                field = Attr(item.line, item.column, value, key.value)
                if isinstance(item, Assign):
                    # const { SECRET = "x" } = process.env
                    self.assigned(
                        item.target, Logic(items=[field, item.value], operator="??")
                    )
                else:
                    self.assigned(item, field)
        elif isinstance(target, Group):
            for item in target.items:
                self.assigned(item, None)

    def single(self, name):
        known = self.values.get(name, ())
        return known[0] if len(known) == 1 else None

    def dotted(self, node, depth=0):
        """The full name of what an expression reaches, such as jsonwebtoken.sign."""
        parts = []
        while node is not None and depth < MAX_FOLLOWED * 4:
            depth += 1
            if isinstance(node, Attr):
                if node.name != "default":
                    parts.append("." + node.name)
                node = node.base
            elif isinstance(node, Call):
                if isinstance(node.func, Name) and node.func.name in (
                    "require",
                    "import",
                ):
                    module = node.args[0] if node.args else None
                    if isinstance(module, Const) and isinstance(module.value, str):
                        return module.value.removeprefix("node:") + "".join(
                            reversed(parts)
                        )
                parts.append("()")
                node = node.func
            elif isinstance(node, Index) and isinstance(node.key, Const):
                parts.append(f".{str(node.key.value)[:100]}")
                node = node.base
            elif isinstance(node, Name):
                if node.name in self.modules:
                    module = self.modules[node.name].removeprefix("node:")
                    return module + "".join(reversed(parts))
                value = self.single(node.name)
                if value is None or not isinstance(
                    value, (Attr, Call, Index, Name, Typed, Either, Logic)
                ):
                    return node.name + "".join(reversed(parts))
                node = value
            elif isinstance(node, Typed):
                node = node.value or node.type
            elif isinstance(node, (Either, Logic)) and node.items:
                node = node.items[0]
            else:
                break
        return "".join(reversed(parts))

    def possible(self, node, depth=0):
        """The nodes that a value can be, after names and small conversions."""
        known = self.reached.get(id(node))
        if known is None or known[1] is not node:
            known = self._possible(node, depth), node
            self.reached[id(node)] = known
        return known[0]

    def _possible(self, node, depth):
        if node is None or depth > MAX_FOLLOWED:
            return [node]
        if isinstance(node, Name):
            if node.name in self.modules:
                return [node]
            value = self.single(node.name)
            return self.possible(value, depth + 1) if value is not None else [node]
        if isinstance(node, Typed) and node.value is not None:
            return self.possible(node.value, depth + 1)
        if isinstance(node, Choice):
            # One of two on purpose, and not a value that stands in for another.
            return [
                CHOSEN,
                *self.possible(node.yes, depth + 1)[:8],
                *self.possible(node.no, depth + 1)[:8],
            ]
        if isinstance(node, Logic) and node.operator == "and":
            return [CHOSEN, *self.possible(node.items[-1], depth + 1)]
        if isinstance(node, (Either, Logic)):
            found = [o for i in node.items[:8] for o in self.possible(i, depth + 1)]
            return found[:16] or [node]
        if isinstance(node, Attr):
            for base in self.possible(node.base, depth + 1):
                if isinstance(base, Table):
                    rows, _ = self.rows(base)
                    if node.name in rows:
                        return self.possible(rows[node.name], depth + 1)
        if isinstance(node, (Attr, Index)):
            known = self.fields.get(self.dotted(node), ())
            if len(known) == 1:
                return self.possible(known[0], depth + 1)
            return [node]
        if isinstance(node, Join) and len(node.items) == 1:
            return self.possible(node.items[0], depth + 1)
        if isinstance(node, Call):
            fallback = self.fallback(node)
            if fallback is not None:
                return [
                    Attr(node.line, node.column, None, "env"),
                    *self.possible(fallback, depth + 1),
                ]
            last = getattr(node.func, "name", "")
            if last == "encode" and not node.args and isinstance(node.func, Attr):
                return self.possible(node.func.base, depth + 1)
            if (
                last
                in (
                    "encode",
                    "from",
                    "bytes",
                    "str",
                    "String",
                    "SecretStr",
                    "createSecretKey",
                )
                and node.args
            ):
                if last != "encode" or "TextEncoder" in self.dotted(node.func):
                    return self.possible(node.args[0], depth + 1)
        return [node]

    def fallback(self, node):
        """The second value of os.environ.get(name, value) and what works like it."""
        name = self.dotted(node.func)
        if (
            re.fullmatch(r"(?:env|environs?\.Env\(\))(?:\.\w+)?", name)
            and "default" in node.named
        ):
            return node.named["default"]
        if name in (
            "os.environ.get",
            "os.getenv",
            "decouple.config",
            "environ.get",
            "getenv",
        ):
            if len(node.args) > 1:
                return node.args[1]
            return node.named.get("default")
        return None

    def rows(self, table):
        """The fields of an object, and whether others can be there."""
        known = self.tables.get(id(table))
        if known:
            return known
        found, more = {}, False
        for key, value in table.pairs:
            if isinstance(key, Const) and isinstance(key.value, str):
                found[key.value] = value
            else:
                more = True
        self.tables[id(table)] = found, more
        return found, more

    def table(self, node):
        found = [o for o in self.possible(node) if isinstance(o, Table)]
        return self.rows(found[0]) if len(found) == 1 else (None, True)

    def fixed(self, node):
        """The one constant that a value is, or None."""
        found = self.possible(node)
        if len(found) == 1 and isinstance(found[0], Const):
            return found[0].value
        return None

    def written(self, node):
        """(text, whether it only stands in for a setting) or (None, False)."""
        found = self.possible(node)
        texts = [
            o.value
            for o in found
            if isinstance(o, Const) and isinstance(o.value, (str, bytes))
        ]
        if not texts or not texts[-1]:
            return None, False
        if CHOSEN in found:
            return None, False
        text = texts[-1]
        if isinstance(text, bytes):
            text = text.decode("latin-1")
        return text, len(found) > 1

    # Results

    def add(self, rule, node, certainty=FOUND, text="", api=None, options=()):
        """options: those that are missing or off. All of them are needed."""
        line, column = place(node)
        if line is None or self.test:
            return
        if (self.guarded or self.debugs) and certainty == FOUND:
            certainty, text = CHECK, CROSS
        if rule == "certificate-check-off" and isinstance(node, Attr):
            values = self.fields.get(self.dotted(node), ())
            if len({str(self.fixed(v) or self.dotted(v)) for v in values}) > 1:
                certainty, text = CHECK, CHANGED
        if certainty == FOUND and options and self.set_later(node, options):
            certainty, text = CHECK, CHANGED
        if rule in ("certificate-check-off", "host-key-check-off"):
            together = isinstance(node, Attr) and node.name in PAIR
            if together and (rule, line - 1) in self.found:
                return
            if self.opted:
                return
            named = [n for n in (getattr(self.inside, "name", ""), *self.around) if n]
            loosened = self.loosened or any(
                UNCHECKED & set(secrets.words(n)) for n in named
            )
            if certainty == FOUND:
                if loosened:
                    certainty, text = CHECK, OPTIONAL
                elif rule == "certificate-check-off" and any(
                    PROBES & set(secrets.words(getattr(f, "name", "") or ""))
                    for f in (self.inside, self.outermost)
                ):
                    certainty, text = CHECK, SCANNED
                elif self.once(("nearby", id(self.inside)), self.nearby):
                    certainty, text = CHECK, NEARBY
        # What only shows how something works is not worth a question.
        if self.shown or rule in SECRET_RULES and self.apart:
            return
        if rule == "signing-key-in-code" and TOOL_FILE.fullmatch(self.path):
            certainty, text = CHECK, SAMPLE
        elif rule not in SECRET_RULES and BUILD_FILE.fullmatch(self.path):
            return
        elif (
            certainty == FOUND
            and rule not in SECRET_RULES
            and TOOL_FILE.fullmatch(self.path)
        ):
            certainty, text = CHECK, SHOWN
        key = rule, line
        old = self.found.get(key)
        if old is None or old.certainty == CHECK and certainty == FOUND:
            made = self.made if RULES[rule][0] == "unsafe-transport" else None
            self.found[key] = Seen(rule, line, column, certainty, text, api, made=made)

    def set_later(self, node, options):
        """Whether lines of their own, as in options.secure = true, set all of these
        options for the object that the node is part of, or that a call is given."""
        given = self.once("switched on", self.switched_on)
        if not all(name in given for name in options):
            return False
        parts = node.args if isinstance(node, Call) else ()
        mine = set().union(*(names for names, _ in self.linked(parts)))
        for name in options:
            for target in given[name]:
                some = self.once(
                    ("linked", id(target)), lambda t=target: self.linked([t.base])
                )
                if any(id(node) in inside or mine & names for names, inside in some):
                    break
            else:
                return False
        return True

    def switched_on(self):
        """{option: the places that a line of their own sets}"""
        given = {}
        for node in self.all:
            if isinstance(node, Assign) and isinstance(node.target, Attr):
                if self.fixed(node.value) is not False:
                    some = given.setdefault(node.target.name, [])
                    if len(some) < MAX_FOLLOWED:
                        some.append(node.target)
        return given

    def linked(self, parts):
        """[(names, numbers)] of the objects in these parts, each also through other
        names. The numbers are those of all nodes that it is written with."""
        found = {}
        for name, values in self.objects(parts):
            if name not in found and len(found) < MAX_LINKED:
                found[name] = self.once(
                    ("object", name), lambda n=name, v=values: self.object(n, v)
                )
        return [*found.values()]

    def object(self, name, values):
        names, inside, waiting = {name}, set(), [*values]
        while waiting:
            part = [waiting.pop()]
            inside.update(id(n) for n in walk(part, functions=False))
            for other, more in self.objects(part):
                if other not in names and len(names) < MAX_LINKED:
                    names.add(other)
                    waiting += more
        return names, inside

    def objects(self, parts):
        """Yield (name, values) for each object that is named in these parts."""
        for node in walk([*parts], functions=False):
            name, values = None, ()
            if isinstance(node, Name):
                name, values = node.name, self.values.get(node.name, ())
            elif isinstance(node, Attr) and isinstance(node.base, Name):
                if node.base.name == "this":
                    name = f"this.{node.name}"
                    values = self.fields.get(self.dotted(node), ())
            known = [value for value in values if value is not None]
            if known and not any(isinstance(value, Function) for value in known):
                yield name, known

    def nearby(self):
        """Whether the function itself chooses this computer as the address."""
        return self.inside is not None and any(
            isinstance(n, Const)
            and isinstance(n.value, str)
            and THIS_COMPUTER.match(n.value)
            or isinstance(n, Choice)
            and any(isinstance(i, Const) and i.value in HERE for i in (n.yes, n.no))
            for n in walk(self.inside.body)
        )

    def plain_class(self, node):
        """The name of a class that others have to use by this name, or None."""
        return (
            node.name if id(node) not in self.once("named", self.named_apart) else None
        )

    def named_apart(self):
        """Classes that a framework or their base can make, or with another name."""
        found = set()
        renamed = {
            getattr(n.value, "name", None) or n.local
            for n in self.all
            if isinstance(n, Export) and not n.target and n.name != n.local
        }
        for node in self.all:
            if isinstance(node, Decorated):
                found |= {id(n) for n in walk([node.item]) if isinstance(n, Class)}
            elif isinstance(node, (Assign, Export)):
                found.add(id(node.value))
            elif isinstance(node, Class) and (
                node.name in renamed
                or node.bases
                or any(isinstance(n, Assign) for n in node.body[:1])
            ):
                found.add(id(node))
        return found

    def taken(self):
        """The names of classes that this file takes from others or uses itself."""
        found = set()
        for node in self.all:
            if isinstance(node, Import):
                found.add(node.target.rpartition(".")[2])
            elif isinstance(node, Export) and node.target:
                name = node.local or node.name
                end = node.target.rpartition("/")[2].partition(".")[0]
                found.add(f"*{end}" if name == "*" else name)
            elif isinstance(node, (Name, Attr)) and node.name[:1].isupper():
                found.add(node.name)
            elif isinstance(node, Const) and isinstance(node.value, str):
                # Some programs load a class by a text such as "shop.mail.Sender".
                # A text can be a secret, so only a mark of it is kept.
                if match := CLASS_NAME.fullmatch(node.value[:200]):
                    found.add(mark_of(match[1]))
        return frozenset(found)

    def unread(self):
        """Tables of settings that are only given to other files, under a name."""
        given = {n.local for n in self.all if isinstance(n, Export) and not n.target}
        names = Counter(n.name for n in self.all if isinstance(n, Name))
        found, waiting = set(), []
        for node in self.all:
            if isinstance(node, Assign) and isinstance(node.target, Name):
                if node.target.name in given and names[node.target.name] == 1:
                    waiting.append(node.value)
        while waiting:
            node = waiting.pop()
            if isinstance(node, Table):
                found.add(id(node))
                waiting += [value for _, value in node.pairs]
            elif isinstance(node, Group):
                waiting += node.items
            elif isinstance(node, Choice):
                waiting += node.yes, node.no
        return found

    def once(self, name, work):
        """What holds for the whole file is looked up one time."""
        if name not in self.facts:
            self.facts[name] = work()
        return self.facts[name]

    # The walk

    def run(self):
        for node in self.nodes:
            self.visit(node)
        self.settings()
        for name, lines in self.held.items():
            # The same field three times is a list. One result is enough, and without
            # passwords it is mostly a list of samples.
            known = [n for n in sorted(lines) if ("secret-value", n) in self.found]
            if len(known) > 2:
                for line in known[1:]:
                    del self.found["secret-value", line]
                key = "secret-value", known[0]
                self.found[key] = replace(self.found[key], more=tuple(known[1:]))
                if secrets.meaning(name) != "login":
                    self.found[key] = replace(
                        self.found[key], certainty=CHECK, text=SAMPLE
                    )
        return [*self.found.values()]

    def visit(self, node):
        if isinstance(node, (Logic, Compare, Call)):
            self.accepts(node)
        if isinstance(node, Assign):
            self.assign(node.target, node.value)
            self.named(name_of(node.target), node.value)
            self.visit(node.target)
        elif isinstance(node, Adjust):
            self.named(name_of(node.target), node.value)
        elif isinstance(node, Call):
            self.passes(node)
            self.call(node)
            self.visit(node.func)
            # Among many arguments the name of a function says nothing about one.
            called = name_of(node.func) if len(node.args) < 3 else MANY
            for value in node.args:
                self.named(called, value)
            self.around.append(name_of(node.func) or "")
            for name, value in node.named.items():
                self.hold(name, value)
                self.named(name, value)
            self.around.pop()
        elif isinstance(node, Table):
            self.options(node)
            public = self.rows(node)[0].keys() & {"authDomain", "indexName"}
            for key, value in node.pairs:
                name = key.value if isinstance(key, Const) else None
                if name in ("example", "examples", "placeholder"):
                    continue
                if isinstance(name, str) and not public:
                    self.hold(name, value)
                self.named(name, value)
        elif isinstance(node, Function):
            self.function(node)
        elif isinstance(node, Class):
            around, self.made = self.made, self.made or self.plain_class(node)
            bases = " ".join(self.dotted(base) for base in node.bases)
            for item in node.body:
                if "Settings" in bases and isinstance(item, Assign):
                    # The environment comes before this value.
                    self.hold(name_of(item.target), item.value, fallback=True)
                self.visit(item)
            self.made = around
        elif isinstance(node, Branch):
            self.branch(node)
        elif isinstance(node, (Choice, Logic)):
            self.either(node)
        elif isinstance(node, Decorated):
            self.decorated(node)
        elif isinstance(node, Element):
            for name, value in node.pairs:
                self.hold(name, value)
                self.named(name, value)
        elif isinstance(node, Return):
            self.returned(node)
            self.given_back(node)
            self.children(node)
        elif isinstance(node, Attr):
            self.attribute(node)
            self.children(node)
        elif isinstance(node, Name):
            self.drawn_name(node)
        elif isinstance(node, Compare) and node.operators in (["=="], ["!="]):
            self.compared(*node.items)
            self.children(node)
        else:
            self.children(node)

    def children(self, node):
        for item in children(node):
            self.visit(item)

    def named(self, name, value):
        """Visit a value with the name of what it becomes."""
        if value is None:
            return
        self.around.append(name if isinstance(name, str) else "")
        self.visit(value)
        self.around.pop()

    def function(self, node):
        for name, default in node.parameters:
            if default is not None:
                # token = "item" is about a kind of token, not about a secret one.
                text = self.fixed(default)
                if (
                    isinstance(text, str)
                    and secrets.meaning(name) in ("login", "key")
                    and secrets.chosen(text)
                ):
                    self.hold(name, default)
                elif (
                    secrets.meaning(name) != "key"
                    or isinstance(text, str)
                    and secrets.real(text, "key")
                ):
                    self.hold(name, default, fallback=True)
                self.visit(default)
        around, self.around = self.around, []
        names = [name for name in (node.name, around[-1] if around else "") if name]
        maker = next(
            (name for name in names if set(secrets.words(name)[:2]) & MAKES), None
        )
        self.around = [maker] if maker else []
        outer, self.inside = self.inside, node
        self.outermost = self.outermost or node
        outer_name, self.inside_name = self.inside_name, names[0] if names else ""
        for item in node.body:
            self.visit(item)
        self.around, self.inside = around, outer
        self.outermost = self.outermost if outer else None
        self.inside_name = outer_name

    def live(self, nodes):
        """Whether a condition asks where the program runs."""
        for node in walk(nodes):
            if isinstance(node, (Name, Attr)) and (
                LIVE.fullmatch(node.name) or "debug" in secrets.words(node.name)
            ):
                return True
            if isinstance(node, Const) and isinstance(node.value, str):
                if node.value in ("production", "development") or TRACES.search(
                    node.value
                ):
                    return True
        return False

    def choice_of_live(self, test):
        """True if a condition holds on the live server, False if it holds elsewhere,
        and None if it is about something else."""
        if isinstance(test, Other) and len(test.items) == 1:
            test = test.items[0]
        if isinstance(test, Not):
            inner = self.choice_of_live(test.item)
            return None if inner is None else not inner
        if isinstance(test, Logic) and test.operator == "and":
            found = [self.choice_of_live(item) for item in test.items]
            return True if True in found and False not in found else None
        if isinstance(test, Compare) and test.operators in (["=="], ["!="]):
            for one, other in (test.items, test.items[::-1]):
                if isinstance(other, Const) and LIVE.fullmatch(name_of(one) or ""):
                    if other.value in ("production", "prod"):
                        return test.operators == ["=="]
            return None
        name = name_of(test) if isinstance(test, (Name, Attr, Call)) else None
        words = secrets.words(name or "")
        return True if words in (["is", "production"], ["is", "prod"]) else None

    @staticmethod
    def opts(nodes):
        """Whether a condition names the option that switches this very check off."""
        for node in walk(nodes):
            name = node.value if isinstance(node, Const) else name_of(node)
            found = set(secrets.words(name)) if isinstance(name, str) else set()
            if (
                found & {"insecure", "unverified", "untrusted"}
                or found in ({"verify"}, {"strict"})
                or {"self", "signed"} <= found
                or "unauthorized" in found
                and found & {"allow", "accept", "reject"}
                or found & CERTIFICATES
                and found & OPTED
                or "verify" in found
                and found & NOT_VERIFIED
            ):
                return True
        return False

    @staticmethod
    def loosens(nodes):
        """Whether a condition asks for a setting that says it loosens a check."""
        for node in walk(nodes):
            if isinstance(node, Compare) and any(
                isinstance(i, Const) and i.value is False for i in node.items
            ):
                return True
            name = node.value if isinstance(node, Const) else name_of(node)
            if isinstance(name, str) and LOOSENS & set(secrets.words(name)):
                return True
        return False

    def branch(self, node):
        for item in node.first:
            self.visit(item)
        guarded, loosened, opted = self.guarded, self.loosened, self.opted
        asked = self.live(node.first)
        live = self.choice_of_live(node.first[-1]) if node.first else None
        self.loosened = loosened or self.loosens(node.first)
        self.opted = opted or self.opts(node.first)
        around = self.path_of_branches
        for number, path in enumerate(node.paths):
            self.path_of_branches = (*around[-MAX_DEPTH:], (id(node), number))
            self.guarded = guarded or asked and live is not (number == 0)
            for item in path if isinstance(path, list) else [path]:
                self.visit(item)
        self.path_of_branches = around
        self.guarded, self.loosened, self.opted = guarded, loosened, opted

    def either(self, node):
        guarded, loosened, optional = self.guarded, self.loosened, self.optional
        opted = self.opted
        choice = isinstance(node, Choice)
        *first, last = (
            [node.test, Group(items=[node.yes, node.no])] if choice else node.items
        )
        self.guarded = guarded or self.live(first)
        self.optional = optional or choice
        self.loosened = loosened or self.loosens(first)
        self.opted = opted or self.opts(first)
        for item in first:
            self.visit(item)
        around = self.path_of_branches
        self.path_of_branches = (*around[-MAX_DEPTH:], (id(node), 0))
        live = self.choice_of_live(node.test) if choice else None
        if live is None or guarded:
            self.visit(last)
        else:
            for item, holds in ((node.yes, True), (node.no, False)):
                self.guarded = live is not holds
                self.visit(item)
        self.path_of_branches = around
        self.guarded, self.loosened, self.optional = guarded, loosened, optional
        self.opted = opted

    def decorated(self, node):
        for mark in node.decorators:
            if self.exempt or DEVELOPMENT_FOLDER.search(self.path):
                break  # One question for each file is enough.
            if self.python and self.dotted(mark).endswith("csrf_exempt"):
                name = set(secrets.words(getattr(node.item, "name", None) or ""))
                if not name & {
                    "webhook",
                    "webhooks",
                    "hook",
                    "callback",
                    "ipn",
                } and self.about_visitor(node):
                    self.exempt = True
                    self.add(
                        "no-cross-site-protection",
                        mark,
                        CHECK,
                        "Does an address in this file with csrf_exempt change something for a visitor who is signed in by a cookie?",
                    )
        self.children(node)

    @staticmethod
    def about_visitor(node):
        """Whether a function looks at who is signed in by a cookie."""
        for inner in walk([*node.decorators, node.item]):
            name = name_of(inner) if isinstance(inner, (Name, Attr)) else ""
            if name in ("login_required", "permission_required"):
                return True
            if name in ("user", "session") and isinstance(inner, Attr):
                if name_of(inner.base) == "request":
                    return True
        return False

    # Secrets

    def hold(self, name, value, fallback=False):
        """A name gets a value. Is that a secret as fixed text?"""
        if not isinstance(name, str) or self.test:
            return
        if isinstance(value, (Function, Table, Group)) or value is None:
            return
        if isinstance(value, (Name, Attr)):
            return  # It is looked at where the text stands.
        kind = secrets.meaning(name)
        text, stands_in = self.written(value)
        if text is None or any(SHOWS & set(secrets.words(n)) for n in self.around):
            return
        line = place(value)[0] or 0
        if 0 < line <= len(self.lines) and len(self.lines[line - 1]) > 1500:
            return  # Nobody writes such a line. It comes out of a build.
        if stands_in and kind != "signing":
            # Without a setting it is an option that the caller leaves out.
            name = self.asked(value)
            kind = secrets.meaning(name) if name else None
        if kind is None or secrets.echoes(name, text):
            return
        if fallback or stands_in:
            if (
                not secrets.trusted(name, kind)
                or re.search(r"\s", text)
                or len(text) < 3
                or secrets.NOTHING.fullmatch(text)
            ):
                return
            self.add(
                "secret-fallback",
                value,
                CHECK,
                LIVE_SETTING,
            )
        elif secrets.real(text, kind if kind == "login" else "key"):
            # The name alone does not show that a program uses the value.
            used = any(CONNECTS.fullmatch(n) for n in self.around)
            self.held.setdefault(name, set()).add(line)
            if used and secrets.sure(text, kind):
                self.add("secret-value", value, FOUND)
            else:
                self.add("secret-value", value, CHECK, SAMPLE)
        elif kind == "signing" and len(text) > 7 and not re.search(r"\s", text):
            if (
                re.search(r"[-_0-9]", text)
                and not re.search(r"[/:]", text)
                and not secrets.FILLED.search(text)
                and not secrets.sample(text)
                and not text.isupper()
                and not (name.isupper() and not self.python and secrets.spelled(text))
            ):
                self.add(
                    "secret-value",
                    value,
                    CHECK,
                    SAMPLE,
                )

    def asked(self, value):
        """The name of the setting that the environment is asked for."""
        for node in walk([value]):
            if isinstance(node, Attr) and self.dotted(node.base).endswith("env"):
                return node.name
            if isinstance(node, Call) and self.fallback(node) is not None and node.args:
                name = self.fixed(node.args[0])
                return name if isinstance(name, str) else None
        return None

    def compared(self, left, right):
        for one, other in ((left, right), (right, left)):
            if (
                isinstance(other, Const)
                and isinstance(other.value, str)
                and not self.test
            ):
                kind = secrets.meaning(name_of(one) or "")
                if kind and secrets.real(
                    other.value, "login" if kind == "login" else "key"
                ):
                    if secrets.sure(other.value, kind):
                        self.add("secret-value", other, FOUND)
                    else:
                        self.add("secret-value", other, CHECK, SAMPLE)

    def signer(self, value, node, hasher=False):
        """A key that signs or encrypts. Any fixed text is a weakness here."""
        if self.test:
            return
        for value in value.items if isinstance(value, Group) else [value]:
            text, stands_in = self.written(value)
            if text is None and not hasher:
                self.want(value, node)
            if text is None or re.match(r"-----BEGIN (?:RSA )?PUBLIC", text):
                continue
            if stands_in:
                self.add(
                    "secret-fallback",
                    self.source(value) or node,
                    CHECK,
                    LIVE_SETTING,
                )
            elif hasher:
                if not secrets.drawn(text):
                    continue  # The label of a fingerprint.
                self.add(
                    "signing-key-in-code",
                    self.source(value) or node,
                    CHECK,
                    "Does anything trust the result, or is it only a fingerprint?",
                )
            elif secrets.DEVELOPMENT.search(text) or OBSCURES & set(
                secrets.words(name_of(value) or "")
            ):
                self.add(
                    "signing-key-in-code", self.source(value) or node, CHECK, SAMPLE
                )
            else:
                self.add("signing-key-in-code", self.source(value) or node, FOUND)

    def want(self, value, node):
        """The key has a name from another file. connect knows what it is."""
        found = self.possible(value)
        if len(found) == 1 and isinstance(found[0], (Name, Attr)):
            name = dotted(found[0])
            line, column = place(value)
            line, column = (line, column) if line else place(node)
            if name and name.partition(".")[0] in self.modules and line:
                self.wanted[name, line] = name, line, column

    def offers(self):
        """Fixed texts that other files can take from this one, by their name."""
        found = {}

        def note(name, value, depth):
            if isinstance(value, Table) and depth < 4 and len(found) < MAX_OFFERED:
                for key, item in self.rows(value)[0].items():
                    note(f"{name}.{key}" if name else key, item, depth + 1)
                return
            text, stands_in = self.written(value)
            line, column = place(self.source(value))
            if text is None or not line or re.search(r"\s{2}|\n", text):
                return
            if stands_in:
                seen = Seen("secret-fallback", line, column, CHECK, LIVE_SETTING)
            else:
                seen = Seen("signing-key-in-code", line, column)
            if (
                TOOL_FILE.fullmatch(self.path)
                or not stands_in
                and secrets.DEVELOPMENT.search(text)
            ):
                seen = Seen(seen.rule, line, column, CHECK, SAMPLE)
            found[name] = seen

        if self.test or self.apart:
            return found
        for name, values in self.values.items():
            if len(values) == 1 and isinstance(
                values[0], (Const, Table, Logic, Call, Typed)
            ):
                note(name, values[0], 0)
        for node in self.nodes:
            if isinstance(node, Export) and node.value is not None:
                note(node.name, node.value, 0)
            elif isinstance(node, Assign) and isinstance(node.target, Attr):
                if dotted(node.target) == "module.exports":
                    note("", node.value, 0)
        return found

    def source(self, value):
        """Where the text itself stands."""
        found = [o for o in self.possible(value) if isinstance(o, Const) and o.value]
        return found[-1] if found and place(found[-1])[0] else value

    # Calls

    def call(self, node):
        name = self.dotted(node.func)
        last = name_of(node.func) or ""
        self.draw(node, name)
        if name in SIGNERS:
            place = SIGNERS[name]
            value = (
                node.args[place]
                if len(node.args) > place
                else node.named.get("key", node.named.get("secret_key"))
            )
            if value is not None:
                self.signer(value, node, name in HASHERS)
        self.signer_options(node, name)
        if self.python:
            self.python_call(node, name, last)
        else:
            self.javascript_call(node, name, last)
        self.header(node, last)

    def signer_options(self, node, name):
        reached = [
            name,
            *(self.dotted(a) for a in node.args if isinstance(a, (Name, Attr))),
        ]
        module = next((r for r in reached if r.startswith(SIGNER_MODULES)), None)
        if module is None or module.startswith(BROWSER_PARTS):
            return
        given = dict(node.named)
        for value in node.args:
            rows, _ = self.table(value)
            given |= rows or {}
        for option in SIGNER_MORE.get(module.split(".")[0], SIGNER_OPTIONS):
            if option in given:
                self.signer(given[option], node)
        if name.startswith("express-session"):
            self.express_session(node, given)

    def express_session(self, node, given):
        rows, more = (
            self.table(given.get("cookie")) if "cookie" in given else ({}, False)
        )
        if rows is None or "secret" not in given:
            return
        if self.fixed(rows.get("httpOnly")) is False:
            self.add(
                "session-cookie",
                rows["httpOnly"],
                FOUND,
                "HttpOnly is off.",
                "express-session." + COOKIE_API["HttpOnly"],
                options=("httpOnly",),
            )
        elif self.off(rows, "secure", more):
            self.add(
                "session-cookie",
                rows.get("secure") or node,
                FOUND,
                "Secure is not set.",
                "express-session." + COOKIE_API["Secure"],
                options=("secure",),
            )

    def off(self, rows, name, more):
        """Whether an option is missing or false. A value nobody can read is neither."""
        if name not in rows:
            return not more
        found = self.possible(rows[name])
        return (
            len(found) == 1
            and isinstance(found[0], Const)
            and found[0].value in (False, None)
        )

    def python_call(self, node, name, last):
        named = node.named
        value = {key: self.fixed(item) for key, item in named.items()}
        token = re.search(r"(?i)\b(?:jwt|jose|jws)\b", name)
        if not token and last.lower() in REQUESTS:
            for option in ("verify", "verify_ssl", "ssl"):
                if value.get(option) is not False or last.lower() == "head":
                    continue
                if last.lower() == "get" and not CARRIES & named.keys():
                    self.add("certificate-check-off", named[option], CHECK, READ_ONLY)
                else:
                    self.add("certificate-check-off", named[option])
        if value.get("cert_reqs") in ("CERT_NONE", "NONE") or (
            "cert_reqs" in named
            and self.dotted(named["cert_reqs"]).endswith("ssl.CERT_NONE")
        ):
            self.add("certificate-check-off", named["cert_reqs"])
        if name.endswith("ssl._create_unverified_context"):
            self.add("certificate-check-off", node)
        if last == "set_missing_host_key_policy" and node.args:
            if re.search(r"AutoAddPolicy|WarningPolicy", self.dotted(node.args[0])):
                self.add("host-key-check-off", node)
        if last == "login" and re.match(r"smtplib\.SMTP\(\)", name):
            path = self.upgraded.get((dotted(node.func.base), id(self.inside)))
            if path is not None and path == self.path_of_branches[: len(path)]:
                pass
            elif self.once(
                "starttls", lambda: any(c.endswith(".starttls") for c in self.called)
            ):
                question = (
                    "Does this connection switch to encryption before it signs in?"
                )
                self.add("password-over-plain-connection", node, CHECK, question)
            elif self.far(node.func.base):
                self.add("password-over-plain-connection", node)
            else:
                self.add("password-over-plain-connection", node, CHECK, MAIL_HOST)
        elif last == "starttls" and isinstance(node.func, Attr):
            key = dotted(node.func.base), id(self.inside)
            self.upgraded.setdefault(key, self.path_of_branches)
        self.plain_address(node, last, named)
        if last == "set_cookie":
            self.python_cookie(node, value)
        if value.get("allow_credentials") is True:
            self.origins(node, named.get("allow_origins"))
            if value.get("allow_origin_regex") in (
                ".*",
                "^.*$",
                "https?://.*",
                "https://.*",
            ):
                self.add("any-origin-with-credentials", named["allow_origin_regex"])
        if (
            re.search(r"flask_cors\.(?:CORS|cross_origin)$", name)
            and value.get("supports_credentials") is True
        ):
            origins = named.get("origins")
            if "resources" in named:
                rows, _ = self.table(named["resources"])
                for item in (rows or {}).values():
                    inner, _ = self.table(item)
                    origins = (inner or {}).get("origins", origins)
                if origins is not None:
                    self.origins(node, origins)
            elif origins is None:
                self.add("any-origin-with-credentials", node)
            else:
                self.origins(node, origins)
        if last == "run" and value.get("debug") is True:
            self.debug_run(node, value)
        if (
            name in ("fastapi.FastAPI", "starlette.applications.Starlette")
            and value.get("debug") is True
        ):
            self.debug(named["debug"], "The framework shows stack traces to visitors.")
        if re.search(r"config\.(?:from_mapping|update)$", name):
            for key, item in named.items():
                if key == "SECRET_KEY":
                    self.signer(item, node)
        if re.search(r"(?:jsonify|Response|HTTPException|make_response)$", last):
            self.trace([*node.args, *named.values()])

    def debug(self, node, detail=""):
        if (
            not self.guarded
            and not SHOWN_FILE.fullmatch(self.path)
            and not self.test
            and not DEVELOPMENT_FILE.fullmatch(self.path)
        ):
            self.add("debug-on", node, FOUND, detail)

    def debug_run(self, node, value):
        if not any(
            d.startswith(("flask", "quart", "dash")) for d in self.modules.values()
        ):
            # from .shop import create_app; app = create_app()
            base = name_of(getattr(node.func, "base", None)) or ""
            if base not in ("app", "application", "create_app", "make_app"):
                return
        if self.guarded or self.test:
            return
        host = value.get("host")
        if host not in EVERYWHERE and secrets.LOCAL.fullmatch(str(host)):
            return
        if host in EVERYWHERE:
            self.add("debug-on", node.named["debug"], FOUND, DEBUGGER)
        else:
            self.add(
                "debug-on",
                node.named["debug"],
                CHECK,
                STARTED,
            )

    def python_cookie(self, node, value):
        args = node.args
        key = node.named.get("key", args[0] if args else None)
        content = node.named.get("value", args[1] if len(args) > 1 else None)
        if (
            len(args) > 3
            or any(isinstance(a, Spread) for a in args)
            or value.get("max_age") == 0
            or content is None
            or isinstance(self.fixed(content), str)
        ):
            return
        lax = any(m.startswith(("fastapi", "starlette")) for m in self.modules.values())
        rows = {
            "httpOnly": node.named.get("httponly"),
            "secure": node.named.get("secure"),
            "sameSite": node.named.get("samesite")
            or (Const(value="lax") if lax else None),
        }
        rows = {k: v for k, v in rows.items() if v is not None}
        # A manager of cookies may add its own settings.
        base = name_of(getattr(node.func, "base", None)) or ""
        self.cookie(node, key, rows, "cookie" in base.lower(), content)

    def javascript_call(self, node, name, last):
        args = node.args
        if last in ("cookie", "setCookie", "set", "serialize"):
            self.javascript_cookie(node, name, last, args)
        if name == "cors" or name == "hono/cors.cors":
            rows, more = self.table(args[0]) if args else ({}, False)
            if (
                rows
                and self.fixed(rows.get("credentials")) is True
                and "origin" not in rows
                and not more
            ):
                self.add(
                    "star-with-credentials",
                    rows["credentials"],
                    CHECK,
                    STAR,
                )
        self.plain_address(node, last, node.named)
        if (
            last == "goto"
            and args
            and self.once(("form", id(self.inside)), self.fills_in)
        ):
            self.sends(args[0], node, [Name(name="password")])
        if last in ("json", "send", "end", "write", "render", "Response"):
            # process.send() and other programs in the background are no visitors.
            if last in ("render", "Response") or ANSWERS.match(name):
                self.trace(args)
        if name == "errorhandler" and not self.guarded and not self.test:
            self.add(
                "error-details-shown",
                node,
                CHECK,
                "Does this handler also run on the live server?",
            )

    def javascript_cookie(self, node, name, last, args):
        base = self.dotted(node.func.base) if isinstance(node.func, Attr) else ""
        if last == "set" and not re.search(
            r"(?i)cookies?(?:store|jar)?(?:\(\))?$", base
        ):
            return
        if last == "serialize" and not re.match(r"cookie(?:\.|$)", name):
            return
        if last == "cookie" and (not base or len(args) < 2):
            return
        if last == "setCookie" and not base:
            # setCookie(context, name, value, options) or setCookie(name, value, options)
            if len(args) != 3 or self.table(args[2])[0] is None:
                args = args[1:]
        rows, more = None, True
        if len(args) == 1:
            rows, more = self.table(args[0])
            if rows is None:
                return
            key, content = rows.get("name"), rows.get("value")
        elif len(args) == 2:
            (key, content), rows, more = args, {}, False
        elif len(args) > 2:
            key, content = args[:2]
            rows, more = self.table(args[2])
        else:
            return
        if (
            rows is None
            or content is None
            or isinstance(content, Const)
            or isinstance(content, Name)
            and content.name == "undefined"
            or isinstance(self.fixed(content), str)
            or self.fixed(rows.get("maxAge")) == 0
        ):
            return
        if re.fullmatch(r"(?:this\.)?ctx\.cookies", base):
            # Koa sets HttpOnly itself, and Secure on a secure connection.
            rows = {"httpOnly": CHOSEN, "secure": CHOSEN, **rows}
        # A number drawn on the spot counts visitors. No account is known by it yet.
        drawn = any(
            isinstance(part, Call) and self.dotted(part.func) in COUNTS
            for part in walk([content])
        )
        self.cookie(node, key, rows, more, None if drawn else content)

    def cookie(self, node, key, rows, more, content):
        """content: what the cookie holds, or None if that opens nothing for sure."""
        text = self.fixed(key)
        known = isinstance(text, str)
        found = set(secrets.words(text if known else name_of(key) or ""))
        if not known and not found & {"cookie", "name", "key"}:
            return
        if not found & SESSION or found & NO_SESSION or self.test:
            return
        rows = {
            "httpOnly" if k.lower() == "httponly" else k: v for k, v in rows.items()
        }
        missing = [
            shown for name, shown in (("httpOnly", "HttpOnly"), ("secure", "Secure"), ("sameSite", "SameSite"))
            if self.off(rows, name, more)
        ]  # fmt: skip
        if missing:
            unsure = self.scripted(node, found) or not self.opens(found, known, content)
            self.add(
                "session-cookie",
                node,
                CHECK if unsure else FOUND,
                "Does this cookie open an account? If so, set "
                + ", ".join(missing)
                + "."
                if unsure
                else "Not set: " + ", ".join(missing) + ".",
                api=COOKIE_API[missing[0]],
                options=[COOKIE_OPTIONS[m] for m in missing if m in COOKIE_OPTIONS],
            )
        elif self.fixed(rows.get("sameSite")) in ("none", "None"):
            if not any(
                "csrf" in c.lower() or "xsrf" in c.lower()
                for c in [*self.called, *self.modules.values()]
            ):
                self.add(
                    "no-cross-site-protection",
                    node,
                    CHECK,
                    "What keeps another site from sending requests with this cookie?",
                )

    def knows_by_cookie(self):
        """Whether the file sets or reads a cookie, or uses a library that does."""
        return any(
            module.startswith(COOKIE_MODULES) for module in self.modules.values()
        ) or any(
            isinstance(node, (Name, Attr))
            and node.name in COOKIE_NAMES
            or isinstance(node, Attr)
            and node.name in ("cookie", "cookies", "session")
            and name_of(node.base) in VISITS
            or isinstance(node, Const)
            and isinstance(node.value, str)
            and node.value.lower() == "set-cookie"
            for node in self.all
        )

    def opens(self, found, known, content):
        """Whether the cookie holds what a visitor is known by, and not only something
        about signing in, such as a choice or a login that is not finished."""
        if content is None or found & {"registration", "signup"}:
            return False
        if {"login", "session"} <= found:
            return False
        if found & TOKENS or known and found & {"session", "sess", "sid"}:
            return True
        held = {name_of(node) or "" for node in walk([content])}
        return any(TOKENS & set(secrets.words(name)) for name in held)

    def scripted(self, node, found):
        """js-cookie writes it in the browser, and only its name speaks for a session."""
        module = self.dotted(node.func).startswith(("js-cookie", "universal-cookie"))
        return module and not found & {"token", "jwt", "auth"}

    # Cross-origin

    def origins(self, node, value):
        found = self.possible(value)
        for option in found if not self.only_debug(value) else ():
            items = option.items if isinstance(option, Group) else [option]
            for item in items:
                if (
                    self.fixed(item) in ("*", ".*", r"/*")
                    if item is not None
                    else False
                ):
                    # One of two on purpose, as in ["*"] if debug else [address].
                    chosen = CHOSEN in found
                    self.add(
                        "any-origin-with-credentials",
                        value if place(value)[0] else node,
                        CHECK if chosen else FOUND,
                        OPTIONAL_ORIGIN if chosen else "",
                    )

    def options(self, node):
        rows, _ = self.rows(node)
        # authenticate({ rejectUnauthorized: false }) is about people.
        if not self.around or not PEOPLE & set(secrets.words(self.around[-1])):
            self.unsafe_option(rows, node)
        if "origin" in rows and self.fixed(rows.get("credentials")) is True:
            found = self.possible(rows["origin"])
            for option in found if not self.only_debug(rows["origin"]) else ():
                value = option.value if isinstance(option, Const) else None
                if (
                    value is True
                    or isinstance(option, Function)
                    and self.lets_all(option)
                ):
                    if self.optional or len(found) > 1:
                        self.add(
                            "any-origin-with-credentials",
                            rows["origin"],
                            CHECK,
                            OPTIONAL_ORIGIN,
                        )
                    else:
                        self.add("any-origin-with-credentials", rows["origin"])
                elif value == "*":
                    self.add(
                        "star-with-credentials",
                        rows["origin"],
                        CHECK,
                        STAR,
                    )
        lower = {k.lower(): v for k, v in rows.items()}
        if "access-control-allow-origin" in lower:
            self.answered(lower["access-control-allow-origin"])

    def only_debug(self, value):
        """["*"] if debug else [address], also through a name."""
        for _ in range(4):
            if isinstance(value, Name):
                value = self.single(value.name)
            elif isinstance(value, Typed):
                value = value.value
        if not isinstance(value, Choice):
            return False
        live = self.side(value.test)
        if live is None:
            return False
        return not self.lets_any(value.yes if live else value.no)

    def side(self, test):
        """True if a condition holds on the live server only, False if it holds elsewhere
        only, and None if that is not clear."""
        if isinstance(test, Other) and len(test.items) == 1:
            test = test.items[0]
        if isinstance(test, Not):
            inner = self.side(test.item)
            return None if inner is None else not inner
        if isinstance(test, Compare) and test.operators in (["=="], ["==="]):
            for one, other in (test.items, test.items[::-1]):
                if (
                    isinstance(other, Const)
                    and other.value in ("development", "dev", "test", "local")
                    and LIVE.fullmatch(name_of(one) or "")
                ):
                    return False
        if isinstance(test, (Name, Attr, Call)):
            found = set(secrets.words(name_of(test) or ""))
            if found & {"debug", "dev", "development"} and not found & {"no", "not"}:
                return False
        return self.choice_of_live(test)

    def lets_any(self, value):
        for option in self.possible(value):
            for item in option.items if isinstance(option, Group) else [option]:
                if isinstance(item, Function):
                    if self.lets_all(item):
                        return True
                elif item is not None and self.fixed(item) in (True, "*", ".*", "/*"):
                    return True
        return False

    @staticmethod
    def lets_all(function):
        """(origin, callback) => callback(null, true), or origin => origin."""
        body = function.body
        while len(body) == 1 and getattr(body[0], "always", False):
            body = body[0].body
        if len(body) != 1 or not function.parameters:
            return False
        node = body[0].value if isinstance(body[0], Return) else body[0]
        if isinstance(node, Name):
            return node.name == function.parameters[0][0]
        if not isinstance(node, Call) or len(function.parameters) < 2:
            return False
        given = node.args[1:] if name_of(node.func) == function.parameters[1][0] else []
        return bool(given) and isinstance(given[0], Const) and given[0].value is True

    def header(self, node, last):
        if (
            last
            in ("setHeader", "header", "set", "append", "add_header", "__setitem__")
            and len(node.args) > 1
        ):
            name = self.fixed(node.args[0])
            if isinstance(name, str) and name.lower() == "access-control-allow-origin":
                self.answered(node.args[1])

    def answered(self, value):
        """A header allows an origin. That matters if cookies are allowed as well."""
        if not self.once(("credentials", id(self.inside)), self.credentials):
            return
        text = self.fixed(value)
        if text == "*":
            self.add(
                "star-with-credentials",
                value,
                CHECK,
                STAR,
            )
        elif (
            text is None
            and any(self.sent_origin(o) for o in self.possible(value))
            and not self.once("checked", self.origin_checked)
        ):
            if self.once("visitors", self.visitors):
                self.add("any-origin-with-credentials", value)
            else:
                self.add(
                    "any-origin-with-credentials",
                    value,
                    CHECK,
                    "Does this answer hold anything that not everyone may read?",
                )

    def visitors(self):
        """Whether the file itself looks at the session of a visitor."""
        return any(
            isinstance(node, (Name, Attr)) and node.name == "session"
            for node in self.all
        )

    def sent_origin(self, node):
        if isinstance(node, Call):
            name = name_of(node.func)
            asked = self.fixed(node.args[0]) if node.args else None
            return name in ("get", "header") and str(asked).lower() == "origin"
        return bool(re.search(r"(?i)headers\.origin$", self.dotted(node)))

    def credentials(self):
        for node in walk(self.inside.body) if self.inside else self.all:
            pairs = []
            if isinstance(node, Call) and len(node.args) > 1:
                pairs = [node.args[:2]]
            elif isinstance(node, Table):
                pairs = node.pairs
            elif isinstance(node, Assign) and isinstance(node.target, Index):
                pairs = [(node.target.key, node.value)]
            for key, value in pairs:
                if (
                    isinstance(key, Const)
                    and str(key.value).lower() == "access-control-allow-credentials"
                ):
                    if str(self.fixed(value)).lower() == "true":
                        return True
        return False

    def origin_checked(self):
        """Whether anything compares the origin or looks it up in a list."""
        for node in self.all:
            if isinstance(node, Call) and name_of(node.func) in LOOKS_UP:
                if any("origin" in (name_of(a) or "").lower() for a in node.args):
                    return True
            if isinstance(node, Compare):
                if any("origin" in (name_of(a) or "").lower() for a in node.items):
                    return True
        return False

    # Transport

    def strict(self):
        """Whether the file also has a strict choice, or looks at certificates itself."""
        for node in self.all:
            if isinstance(node, Table):
                value = self.rows(node)[0].get("rejectUnauthorized")
                if isinstance(value, Const) and value.value is True:
                    return True
            elif isinstance(node, (Attr, Name)) and (
                node.name in PEER or PINNED & set(secrets.words(node.name))
            ):
                return True
        return False

    def unsafe_option(self, rows, node):
        if self.path.endswith(("sx", "vue")) and any(
            module.startswith("socket.io-client") for module in self.modules.values()
        ):
            return  # A browser checks the certificate whatever this says.
        for name in ("rejectUnauthorized", "strictSSL"):
            if name in rows and self.fixed(rows[name]) is False:
                if self.fixed(rows.get("requestCert")) is False:
                    continue  # A server that asks visitors for no certificate.
                if self.once("strict", self.strict):
                    question = "Which servers get this choice, and is the strict one the default?"
                    self.add("certificate-check-off", rows[name], CHECK, question)
                elif id(node) in self.once("unread", self.unread):
                    self.add("certificate-check-off", rows[name], CHECK, NEVER_READ)
                else:
                    self.add("certificate-check-off", rows[name], options=(name,))
        if self.fixed(rows.get("ignoreTLS")) is True and "auth" in rows:
            host = self.fixed(rows.get("host"))
            if isinstance(host, str) and self.plain(Const(value=f"http://{host}")):
                self.add("password-over-plain-connection", rows["ignoreTLS"])
            else:
                self.add(
                    "password-over-plain-connection",
                    rows["ignoreTLS"],
                    CHECK,
                    MAIL_HOST,
                )
        if self.fixed(rows.get("dangerouslyAllowBrowser")) is True and not self.test:
            self.add(
                "server-key-in-browser",
                rows["dangerouslyAllowBrowser"],
                CHECK,
                "Whose key does the browser get, yours or the visitor's own?",
            )

    def plain_address(self, node, last, named):
        """A request with a password or a token to an address without encryption."""
        self.client(node, last, named)
        if (
            last.lower() not in REQUESTS | {"fetch", "axios", "ky", "got"}
            or not node.args
        ):
            return
        parts = [*node.args[1:], *named.values()]
        self.sends(node.args[0], node, parts)
        if self.plain(node.args[0]) and ("auth" in named or self.carries(parts)):
            self.add("password-over-plain-connection", node)

    def far(self, server):
        """Whether the code names a mail server on another network."""
        call = self.single(server.name) if isinstance(server, Name) else server
        if not isinstance(call, Call):
            return False
        host = call.args[0] if call.args else call.named.get("host")
        host = self.fixed(host)
        return isinstance(host, str) and self.plain(Const(value=f"http://{host}"))

    def plain(self, address):
        """Whether this is a fixed address with http that leads to another network."""
        match = re.match(r"(?i)http://([^/:?#]+)", self.start(address))
        return bool(
            match
            and "." in match[1]
            and not secrets.LOCAL.fullmatch(match[1])
            and not NEAR.match(match[1])
        )

    def client(self, node, last, named):
        """axios.create({ baseURL, headers }) and httpx.Client(base_url=x, auth=y)."""
        given = dict(named)
        if node.args and last in ("create", "request", "axios", "got", "extend"):
            given |= self.table(node.args[0])[0] or {}
        for name in ("baseURL", "base_url", "prefixUrl", "url"):
            if name in given:
                parts = [Const(value=key) for key in given if key != name]
                parts += [value for key, value in given.items() if key != name]
                self.sends(given[name], node, parts)
                if self.plain(given[name]) and ("auth" in given or self.carries(parts)):
                    self.add("password-over-plain-connection", node)

    def accepts(self, node):
        """A check lets addresses with http pass as well as those with https."""
        about = None
        if isinstance(node, Logic):
            found = {}
            for item in node.items:
                item = item.item if isinstance(item, Not) else item
                if isinstance(item, Call) and name_of(item.func) in STARTS_WITH:
                    if item.args and isinstance(item.args[0], Const):
                        name = name_of(getattr(item.func, "base", None))
                        found.setdefault(name, set()).add(item.args[0].value)
            about = next((n for n, v in found.items() if v >= WEB), None)
            if about is None:
                about = self.two_compared(node)
        elif isinstance(node, Compare):
            if node.operators in (["in"], ["not in"]) and self.both(node.items[1]):
                about = self.subject(node.items[0])
        elif node.args:
            last, base = name_of(node.func), getattr(node.func, "base", None)
            first = node.args[0]
            if last in STARTS_WITH and self.both(first):
                about = self.subject(base)
            elif (
                last in STARTS_WITH
                and isinstance(first, Const)
                and first.value == "http"
            ):
                about = self.subject(base)
            elif last in ("includes", "has") and self.both(base):
                about = self.subject(first)
            elif last in ("match", "fullmatch") and isinstance(first, Const):
                if isinstance(first.value, str) and BOTH.match(first.value):
                    if len(node.args) > 1:
                        about = self.subject(node.args[1])
            elif last in ("test", "regex", "match") and self.pattern(node):
                if last == "test":
                    about = self.subject(first)
                elif last == "match":
                    about = self.subject(base)
                else:
                    about = self.around[-1] if self.around else ""
        line, column = place(node)
        if about is not None and line and not self.test:
            if any(COMPLETED.search(t[:500]) for t in self.lines[line - 1 : line + 3]):
                return
            if self.once(("only here", id(self.inside)), self.only_here):
                return
            self.accepted[line] = about or "", line, column, self.inside_name

    def two_compared(self, node):
        """url.protocol !== "http:" && url.protocol !== "https:"."""
        found = {}
        for item in node.items:
            if isinstance(item, Compare) and item.operators in (["=="], ["!="]):
                for one, other in (item.items, item.items[::-1]):
                    if isinstance(other, Const) and isinstance(other.value, str):
                        key = item.operators[0], self.subject(one)
                        found.setdefault(key, set()).add(other.value.rstrip(":/"))
        wanted = {"http", "https"}
        return next((name for (_, name), v in found.items() if v >= wanted), None)

    def only_here(self):
        """Whether the function also looks for the address of this computer."""
        return self.inside is not None and any(
            isinstance(n, Const) and n.value in HERE for n in walk(self.inside.body)
        )

    def passes(self, node):
        """save({ url: check(input.url), password }) and check(input.url)."""
        called = name_of(node.func)
        if self.test or not called or not node.args or len(self.passed) >= MAX_PASSED:
            return
        names = []
        if isinstance(node.args[0], (Name, Attr, Call, Index)):
            names = [self.around[-1] if self.around else "", self.subject(node.args[0])]
        checked = node.args[0] if called in REFINES else None
        if isinstance(checked, Name):
            called, names = checked.name, self.around[-1:]
        names = [n for n in names if n and self.address_like(n)]
        if names and self.once(("beside", id(self.inside)), self.beside):
            for name in names:
                self.passed[called, name] = called, name, place(node)[0]

    @staticmethod
    def address_like(name):
        return bool(ADDRESS_LIKE & set(secrets.words(name)))

    def beside(self):
        """Whether the caller has a password or a key as well."""
        for node in walk(self.inside.body) if self.inside else self.all:
            name = node.value if isinstance(node, Const) else name_of(node)
            if isinstance(name, str) and len(name) < 100:
                if secrets.meaning(name) == "login":
                    return True
        return False

    def pattern(self, call):
        """Whether the call has /^https?:/ in it. The tree has no text of patterns."""
        if self.python or not 0 < call.line <= len(self.lines):
            return False
        line = self.lines[call.line - 1][call.column - 1 : call.column + 300]
        found = re.search(r"/\^[^/\s]{0,8}http", line)
        return bool(found and BOTH.match(line[found.start() :]))

    def both(self, node):
        """Whether these are the fixed texts http and https, with or without a mark."""
        for option in self.possible(node):
            if isinstance(option, Call) and option.args:
                option = option.args[0]  # new Set([...])
            if isinstance(option, Group) and len(option.items) == 2:
                texts = {self.fixed(item) for item in option.items}
                if all(isinstance(t, str) for t in texts):
                    if {t.rstrip(":/") for t in texts} == {"http", "https"}:
                        return True
        return False

    def subject(self, node):
        """The name of the address in url.protocol, new URL(url) or url.trim()."""
        for _ in range(6):
            if isinstance(node, (Attr, Call)):
                name = name_of(node)
                if (
                    isinstance(node, Call)
                    and node.args
                    and not isinstance(node.func, Attr)
                ):
                    node = node.args[0]
                elif (
                    isinstance(node, Call)
                    and name in ("urlparse", "urlsplit")
                    and node.args
                ):
                    node = node.args[0]
                elif isinstance(node, Call):
                    node = getattr(node.func, "base", None)
                elif name in ("protocol", "scheme"):
                    node = node.base
                else:
                    return name
            elif isinstance(node, Name):
                value = self.single(node.name)
                if not isinstance(value, Call):
                    return node.name
                node = value
            else:
                break
        return name_of(node) or ""

    def sends(self, address, node, parts):
        """A password goes to an address that comes from somewhere else."""
        if self.test or address is None or self.start(address):
            return
        found = self.possible(address)
        inner = found[0]
        for _ in range(6):
            if isinstance(inner, Join) and inner.items:
                inner = self.possible(inner.items[0])[0]
        if isinstance(inner, Call) and name_of(inner.func) in ("URL", "urljoin"):
            inner = (
                inner.args[-1 if name_of(inner.func) == "URL" else 0]
                if inner.args
                else None
            )
        line = place(node)[0]
        name = self.subject(inner) if inner is not None else ""
        if name and line and self.carries(parts):
            self.sent[line] = name, line, self.carries(parts, ("login",))

    def fills_in(self):
        """page.goto(address); page.fill("#login", user.password)"""
        for node in walk(self.inside.body) if self.inside else self.all:
            if isinstance(node, Call) and name_of(node.func) in FILLS:
                if self.carries(node.args[1:] or node.args):
                    return True
        return False

    def carries(self, parts, kinds=()):
        """Whether a password or token is among these parts of a request."""
        # const headers = { Authorization: x }
        named = [p for p in walk(parts) if isinstance(p, Name)][:50]
        tables = [
            o for n in named for o in self.possible(n)[:4] if isinstance(o, Table)
        ]
        for part in walk([*parts, *tables]):
            names = [part.value] if isinstance(part, Const) else [name_of(part)]
            for name in names:
                # fetch(url, { credentials: "include" }) is about cookies.
                if isinstance(name, str) and len(name) < 200 and name != "credentials":
                    kind = secrets.meaning(name)
                    if kind in kinds if kinds else kind or _authorizes(name):
                        return True
        return False

    def start(self, node):
        for option in self.possible(node):
            if isinstance(option, (Join, Other)) and option.items:
                option = option.items[0]
            if isinstance(option, Const) and isinstance(option.value, str):
                return option.value
        return ""

    # Assignments and single names

    def assign(self, target, value):
        name = name_of(target)
        if isinstance(target, Table) and self.dotted(value).endswith("env"):
            # const { SECRET = "x" } = process.env
            for key, item in self.rows(target)[0].items():
                if isinstance(item, Assign):
                    field = Attr(item.line, item.column, value, key)
                    self.hold(key, Logic(items=[field, item.value], operator="??"))
        if name is None:
            return
        self.hold(name, value)
        full = self.dotted(target) if isinstance(target, (Attr, Index)) else name
        fixed = self.fixed(value)
        if name == "NODE_TLS_REJECT_UNAUTHORIZED" and str(fixed) == "0":
            self.add(
                "certificate-check-off",
                target,
                FOUND,
                "This switches the check off for the whole program.",
            )
        elif name == "OAUTHLIB_INSECURE_TRANSPORT" and fixed:
            self.add(
                "password-over-plain-connection",
                target,
                CHECK,
                "Does this line also run on the live server?",
            )
        elif self.python and name == "check_hostname" and fixed is False:
            if self.once("required", self.required) or self.once("strict", self.strict):
                self.add(
                    "certificate-check-off",
                    target,
                    CHECK,
                    "Is only the certificate of this one server trusted here?",
                )
            else:
                self.add("certificate-check-off", target)
        elif (
            self.python
            and name == "verify_mode"
            and self.dotted(value).endswith("CERT_NONE")
        ):
            if self.once("strict", self.strict):
                question = "Is only the certificate of this one server trusted here?"
                self.add("certificate-check-off", target, CHECK, question)
            else:
                self.add("certificate-check-off", target)
        elif (
            self.python
            and name == "verify"
            and isinstance(target, Attr)
            and fixed is False
        ):
            if re.search(r"(?i)session|client|requests", self.dotted(target)):
                self.add("certificate-check-off", target)
        elif self.python and name == "_create_default_https_context":
            if "unverified" in self.dotted(value):
                self.add(
                    "certificate-check-off",
                    target,
                    FOUND,
                    "This switches the check off for the whole program.",
                )
        elif self.python and (
            name == "secret_key"
            and isinstance(target, Attr)
            or name == "SECRET_KEY"
            and isinstance(target, Index)
        ):
            self.signer(value, target)
        elif self.python and isinstance(target, (Attr, Index)) and fixed is True:
            if name == "debug" and re.search(
                r"(?:^|\.)(?:Flask|FastAPI|Quart)\(\)\.debug$|^app\.debug$", full
            ):
                self.debug(target)
            elif name == "DEBUG" and "config" in full:
                self.debug(target)
        elif name == "cookie" and full.endswith("document.cookie"):
            text, _, rest = self.start(value).partition("=")
            if rest.strip().startswith(";"):
                return  # The cookie is removed.
            found = set(secrets.words(text))
            if found & SESSION and not found & NO_SESSION and not self.test:
                sure = self.opens(found, True, value)
                self.add(
                    "session-cookie",
                    target,
                    FOUND if sure else CHECK,
                    "Scripts write this cookie, so it can never be HttpOnly."
                    if sure
                    else "Does this cookie open an account? Scripts can read it.",
                    COOKIE_API["HttpOnly"],
                )
        elif (
            isinstance(target, Index) and name.lower() == "access-control-allow-origin"
        ):
            self.answered(value)
        if self.python and isinstance(target, Index):
            self.flask_setting(name, target, fixed)

    def required(self):
        """Whether the file still asks for a certificate that somebody signed."""
        return any(isinstance(n, Attr) and n.name == "CERT_REQUIRED" for n in self.all)

    def flask_setting(self, name, target, fixed):
        if fixed is not False or self.guarded or self.test:
            return
        if name == "SESSION_COOKIE_HTTPONLY":
            self.add(
                "session-cookie",
                target,
                FOUND,
                "HttpOnly is off.",
                COOKIE_API["HttpOnly"],
            )
        elif name == "SESSION_COOKIE_SECURE":
            self.add(
                "session-cookie",
                target,
                FOUND,
                "Secure is not set.",
                COOKIE_API["Secure"],
            )
        elif name == "WTF_CSRF_ENABLED":
            self.add("no-cross-site-protection", target)
        elif name == "WTF_CSRF_CHECK_DEFAULT":
            # The program may choose itself which requests it checks.
            if not any(c.endswith(".protect") for c in self.called):
                self.add("no-cross-site-protection", target)

    def attribute(self, node):
        base = node.base
        if isinstance(base, Attr) and base.name == "env" and secrets.exposed(node.name):
            if self.once("server", self.server):
                self.add("secret-sent-to-browser", node, CHECK, ONLY_HERE)
            elif self.in_browser(node.name):
                self.add("secret-sent-to-browser", node, FOUND)
            else:
                self.add("secret-sent-to-browser", node, CHECK, IN_BROWSER)

    def in_browser(self, name):
        """Whether the file itself shows that a build puts it into the browser."""
        if any(
            isinstance(n, Const) and n.value == "use client" for n in self.nodes[:3]
        ):
            return True
        page = self.path.endswith(("sx", ".vue", ".svelte"))
        return page and not name.startswith("NEXT_PUBLIC_")

    def server(self):
        """Whether Next.js never puts this file into a page for the browser."""
        return bool(
            NEXT_SERVER_FILE.fullmatch(self.path)
            or any(
                isinstance(n, Const) and n.value == "use server" for n in self.nodes[:3]
            )
            or any(isinstance(n, Import) and n.full == "server-only" for n in self.all)
        )

    def settings(self):
        """Django settings, which are plain names at the top of a file."""
        if not self.python or self.test:
            return
        names = {}
        for node in self.nodes:
            if isinstance(node, Assign) and isinstance(node.target, Name):
                names[node.target.name] = node
        if not {"INSTALLED_APPS", "MIDDLEWARE", "ROOT_URLCONF"} & names.keys():
            return
        live = not DEVELOPMENT_FILE.fullmatch(self.path)
        value = {name: self.fixed(node.value) for name, node in names.items()}
        if "SECRET_KEY" in names:
            self.signer(names["SECRET_KEY"].value, names["SECRET_KEY"].target)
        if not live:
            self.found = {
                k: v
                for k, v in self.found.items()
                if v.rule not in ("debug-on", "signing-key-in-code")
            }
            return
        if value.get("DEBUG") is True:
            later = DEFAULTS_FILE.fullmatch(self.path)
            self.add(
                "debug-on",
                names["DEBUG"].target,
                CHECK if later else FOUND,
                "Does another settings file always switch this off?"
                if later
                else "Django shows settings and stack traces to visitors.",
            )
        elif "DEBUG" in names and any(
            isinstance(o, Const) and str(o.value).lower() in ("true", "1")
            for o in self.possible(names["DEBUG"].value)
        ):
            self.add(
                "debug-on",
                names["DEBUG"].target,
                CHECK,
                "Is the setting always there and off on the live server?",
            )
        every = (
            value.get("CORS_ALLOW_ALL_ORIGINS") is True
            or value.get("CORS_ORIGIN_ALLOW_ALL") is True
        )
        if every and value.get("CORS_ALLOW_CREDENTIALS") is True:
            self.add(
                "any-origin-with-credentials", names["CORS_ALLOW_CREDENTIALS"].target
            )
        for name, detail, part in (
            ("SESSION_COOKIE_HTTPONLY", "HttpOnly is off.", "HttpOnly"),
            ("SESSION_COOKIE_SECURE", "Secure is not set.", "Secure"),
        ):
            if value.get(name) is False:
                self.add(
                    "session-cookie",
                    names[name].target,
                    FOUND,
                    detail,
                    COOKIE_API[part],
                )
        for option in (
            self.possible(names["MIDDLEWARE"].value) if "MIDDLEWARE" in names else ()
        ):
            if isinstance(option, Group):
                texts = [self.fixed(item) for item in option.items]
                if all(isinstance(t, str) for t in texts) and any(
                    "SessionMiddleware" in t for t in texts
                ):
                    if not any("csrf" in t.lower() for t in texts):
                        self.add(
                            "no-cross-site-protection",
                            names["MIDDLEWARE"].target,
                            CHECK,
                            "Do visitors sign in by a cookie, or only by a token in a header?",
                        )

    # Random numbers

    def draw(self, node, name):
        if self.test or not WEAK_DRAW.fullmatch(name):
            return
        if not self.picks(node, name):
            self.drawn(node)

    def picks(self, node, name):
        """random.choice(api_keys) takes one that exists already."""
        if not name.endswith(".choice") or len(node.args) != 1:
            return False
        last = secrets.words(name_of(node.args[0]) or "")[-1:]
        return last in (["keys"], ["tokens"], ["secrets"], ["passwords"], ["codes"])

    def bare(self):
        """`token-${Math.random()}` is how samples are made, with a dot in the middle."""
        return {
            id(item)
            for node in self.all
            if isinstance(node, Join)
            and node.items
            and isinstance(node.items[0], Const)
            and isinstance(node.items[0].value, str)
            for item in node.items
            if isinstance(item, Call)
            and self.dotted(item.func) in ("Math.random", "random.random")
        }

    def many_draws(self):
        """Whether the file mostly makes samples."""
        weak = sum(
            isinstance(n, Call) and bool(WEAK_DRAW.fullmatch(self.dotted(n.func)))
            for n in self.all
        )
        return weak > MAX_DRAWS

    def also_strong(self):
        """Whether the same function has safe random numbers as well."""
        if self.outermost is None:
            return False
        for node in walk(self.outermost.body):
            if isinstance(node, Attr) and node.name == "getRandomValues":
                return True
            if isinstance(node, Call) and STRONG.fullmatch(self.dotted(node.func)):
                return True
        return False

    def signs_in(self):
        """Whether the function around a code is about a password or a proof."""
        around = [self.outermost] if self.outermost else []
        for node in walk(around):
            name = node.name if isinstance(node, (Name, Attr, Function)) else None
            if isinstance(node, Const) and isinstance(node.value, str):
                name = node.value if len(node.value) < 40 else None  # a field
            if name and PROOFS & set(secrets.words(name)):
                return True
        return False

    def counts_time(self, node):
        """`${Date.now()}-${Math.random()}` is the number of a request."""
        line = node.line or 0
        text = self.lines[line - 1] if 0 < line <= len(self.lines) else ""
        return bool(re.search(r"Date\.now\(|time\.time\(|getTime\(", text[:2000]))

    def drawn_name(self, node):
        """A name that got a random number earlier and now becomes a token."""
        if self.around and not self.test and self.single(node.name) is not None:
            if self.once(("marker", node.name), lambda: self.marker(node.name)):
                return
            for draw in self.once(("draws", node.name), lambda: self.draws(node)):
                self.drawn(draw)

    def draws(self, node):
        """The random numbers that a value is made of, not those that a call only gets."""
        found, waiting, names, left = [], [node], set(), 300
        while waiting and len(names) < MAX_FOLLOWED and left:
            node, left = waiting.pop(), left - 1
            if isinstance(node, Name) and node.name not in names:
                names.add(node.name)
                waiting.append(self.single(node.name))
                waiting += self.grown.get(node.name, ())[:4]
            elif isinstance(node, Call):
                drawn = self.dotted(node.func)
                if WEAK_DRAW.fullmatch(drawn):
                    if not self.picks(node, drawn):
                        found.append(node)
                    continue
                waiting.append(getattr(node.func, "base", None))
                if name_of(node.func) in CONVERTS:
                    waiting += node.args
            elif node is not None and not isinstance(node, (Name, Table, Function)):
                waiting += islice(children(node), left)
        return found

    def given_back(self, node):
        """reset_token() returns the number, so the function says what it is for."""
        name = getattr(self.inside, "name", None) or self.inside_name
        if name and node.value is not None and not self.test:
            around, self.around = self.around, [name]
            for draw in self.draws(node.value):
                self.drawn(draw)
            self.around = around

    def drawn(self, node):
        if any(SHOWS & set(secrets.words(name)) for name in self.around):
            return
        for name in reversed(self.around):
            if name == MANY:
                return
            found = secrets.words(name)
            if "for" in found:
                found = found[: found.index("for")]  # generateIdForToken
            while found and (
                found[-1].isdigit() or found[-1] in ("value", "string", "str")
            ):
                found.pop()
            if found == ["code"] and self.once(
                ("signs in", id(self.outermost)), self.signs_in
            ):
                self.add("weak-random", node, FOUND)
                return
            if tuple(found[-1:]) in DRAWN or tuple(found[-2:]) in DRAWN:
                # A password of three parts is one result.
                line = self.drew.setdefault((id(self.inside), name), node.line)
                if line != node.line:
                    return
                if self.once(("marker", name), lambda n=name: self.marker(n)):
                    return
                last = found[-1]
                if last in ("salt", "nonce") and not self.once("login", self.login):
                    return
                if (
                    last in ("salt", "nonce", "pin")
                    or found[-2:] == ["session", "id"]
                    or last == "token"
                    and not OPENS & set(found)
                ):
                    if not self.counts_time(node):
                        self.add("weak-random", node, CHECK, GUESSED)
                elif id(node) in self.once("bare", self.bare):
                    self.add("weak-random", node, CHECK, GUESSED)
                elif self.once("many draws", self.many_draws) or self.once(
                    ("strong", id(self.outermost)), self.also_strong
                ):
                    self.add("weak-random", node, CHECK, GUESSED)
                else:
                    self.add("weak-random", node, FOUND)
                return

    def login(self):
        """Whether the path is about signing in, where a nonce matters."""
        return bool(ABOUT_LOGIN & set(secrets.words(self.path[-200:])))

    def marker(self, name):
        """Whether a name only tells the newest request of a page from older ones."""
        uses, kept, compared = self.once("uses", self.uses)
        return compared[name] > 0 and uses[name] == kept[name] + compared[name]

    def uses(self):
        """How often each name is there at all, only stored, and only compared."""
        uses, kept, compared = Counter(), Counter(), Counter()
        for node in self.all:
            if isinstance(node, Name):
                uses[node.name] += 1
            elif isinstance(node, Compare):
                compared.update(i.name for i in node.items if isinstance(i, Name))
            elif isinstance(node, Assign):
                target, value = node.target, node.value
                if isinstance(target, Name):
                    kept[target.name] += 1
                base = getattr(target, "base", None)
                if isinstance(value, Name) and (
                    isinstance(base, Name)
                    and base.name == "this"
                    or isinstance(target, Attr)
                    and target.name == "current"
                ):
                    kept[value.name] += 1
        return uses, kept, compared

    # Error details

    def returned(self, node):
        if self.python and node.value is not None and not isinstance(node.value, Call):
            self.trace([node.value])
        elif (
            self.python
            and node.value is not None
            and self.dotted(node.value.func) == "traceback.format_exc"
        ):
            self.trace([node.value])

    def trace(self, values):
        if self.guarded or self.test or not values:
            return
        waiting = [*values]
        while waiting:
            node = waiting.pop()
            if (
                isinstance(node, (Choice, Logic, Branch))
                and self.live([node])
                or isinstance(node, Function)
            ):
                continue
            if (
                isinstance(node, Call)
                and self.dotted(node.func) == "traceback.format_exc"
            ):
                if self.web():
                    self.add("error-details-shown", node, FOUND)
            elif (
                not self.python
                and isinstance(node, Attr)
                and node.name == "stack"
                and re.search(
                    r"(?i)^(?:e|err|error|ex|exception|\w*error)$",
                    name_of(node.base) or "",
                )
            ):
                names = [
                    getattr(f, "name", "") or "" for f in (self.inside, self.outermost)
                ]
                names += [self.inside_name or ""]
                develops = any(
                    {"dev", "development"} & set(secrets.words(n)) for n in names
                )
                self.add(
                    "error-details-shown",
                    node,
                    CHECK if develops else FOUND,
                    CROSS if develops else "",
                )
            waiting += children(node)

    def web(self):
        return any(
            m.startswith(("flask", "django", "fastapi", "starlette", "quart"))
            for m in self.modules.values()
        )


NEAR = re.compile(
    r"10\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|169\.254\.|.*\.(?:internal|lan|svc)$"
)
STARTS_WITH = ("startsWith", "startswith")
PEER = ("getPeerCertificate", "getPeerX509Certificate", "fingerprint256", "authorized")
WEB = {"http://", "https://"}


def _authorizes(name):
    return name.lower() == "authorization"


def place(node):
    """The first place that a node or something in it has."""
    if node is None:
        return None, None
    if node.line:
        return node.line, node.column
    for inner in walk([node]):
        if inner.line:
            return inner.line, inner.column
    return None, None


def name_of(node):
    """The last name of an expression, such as secret in config.auth.secret."""
    if isinstance(node, (Name, Attr)):
        return node.name
    if (
        isinstance(node, Index)
        and isinstance(node.key, Const)
        and isinstance(node.key.value, str)
    ):
        return node.key.value
    if isinstance(node, Call):
        return name_of(node.func)
    return None


FIREBASE = ("google-services.json", "GoogleService-Info.plist")


def texts(text, path=""):
    """Secrets in any text file: those with a format, and named ones in other languages."""
    starts, known = [0, *(m.end() for m in re.finditer("\n", text))], set()

    def seen(offset, sure, text, api=None):
        line = bisect_right(starts, offset)
        known.add(line)
        column = offset - starts[line - 1] + 1
        certainty = FOUND if sure else CHECK
        return Seen("secret-value", line, column, certainty, text, api)

    test = TEST_FILE.fullmatch(path) or DEVELOPMENT_ENV.fullmatch(path)
    shown = SHOWN_FILE.fullmatch(path) or INTERFACE.match(text[:2000])
    unsure = (
        test
        or shown
        or DEVELOPMENT_FILE.fullmatch(path)
        or DEVELOPMENT_FOLDER.search(path)
    )
    firebase = "authDomain" in text or "firebaseapp.com" in text
    firebase = firebase or path.endswith(FIREBASE)
    asked, tests = set(), secrets.tests_of_rust(path, text)
    for offset, kind, sure in secrets.formats(text):
        if kind in ("private-key", "json-web-token"):
            # One question for each file is enough, and none about a sample.
            if (
                kind in asked
                and not sure
                or unsure
                or offset > tests
                or LOCAL_KEY.search(path)
                or PIPELINE.fullmatch(path)
            ):
                continue
            asked.add(kind)
        if kind == "address-with-password" and unsure:
            continue
        if kind == "google-api-key" and firebase:
            continue  # The settings of a Firebase web app are meant to be public.
        question = "Is this token or key real, and does it still work?"
        if kind == "google-api-key":
            question = "May this key be public, as in a browser app, and is it limited?"
        sure = sure and not test and not shown
        sure = sure and not secrets.explained(text, offset)
        yield seen(offset, sure, "" if sure else question, f"secret.{kind}")
    if unsure or PIPELINE.fullmatch(path):
        return
    pairs, held = [], {}
    for offset in secrets.signed_in_go(text) if path.endswith(".go") else ():
        line = bisect_right(starts, offset)
        known.add(line)
        yield Seen("signing-key-in-code", line, offset - starts[line - 1] + 1)
    # A search key of Algolia is public, and its name does not say so.
    unsure = "algolia" in text.lower()
    compose = COMPOSE_FILE.fullmatch(path)
    for offset, sure, name in secrets.pairs(path, text):
        if bisect_right(starts, offset) not in known:
            pairs.append((offset, sure, name))
            held.setdefault(name, []).append(offset)
    # One result stands for a list. It is the first that is sure, if there is one.
    certain = {name: offset for offset, sure, name in reversed(pairs) if sure}
    for offset, sure, name in pairs:
        if len(held[name]) > 2 and offset != certain.get(name, held[name][0]):
            continue  # The same field three times is a list. One result is enough.
        if compose and secrets.meaning(name) == "login":
            continue
        if bisect_right(starts, offset) in known:
            continue
        sure = sure and not unsure
        found = seen(offset, sure, "" if sure else SAMPLE)
        if len(held[name]) > 2:
            more = {bisect_right(starts, other) for other in held[name]}
            found = replace(found, more=tuple(sorted(more - {found.line})))
        if sure and SETTINGS_FILE.fullmatch(path):
            found = replace(found, setting=mark_of(name.lower()))
        yield replace(found, name=name) if compose else found


# A key that says by its path that it is for a computer of a developer.
LOCAL_KEY = re.compile(
    r"(?i)(?:^|[^a-z])(?:tests?|mocks?|localhost\w*|snakeoil|unsecure|insecure|dummy|"
    r"docker-compose|invalid|\.docker)(?:$|[^a-z])"
)
SETTINGS = frozenset(
    "env yaml yml json json5 toml ini cfg conf config properties tfvars plist pem key "
    "gradle xml npmrc pypirc netrc envrc".split()
)
LISTS = re.compile(
    r"(?i)(?:.*/)?(?:[^/]*[.-]lock(?:\.[^/]*)?|package-lock\.json|composer\.lock|go\.sum)"
)


STARTS_FILES = re.compile(
    r"(?i)(?:.*/)?(?:[^/]*dockerfile[^/]*|procfile|[^/]*compose[^/]*\.ya?ml)"
)
# CMD ["python", "-u", "app/run.py"]
STARTED_FILE = re.compile(
    r"\bpython[0-9.]{0,5}[\"',\s]{1,9}(?:-[a-zA-Z]{1,3}[\"',\s]{1,9}){0,3}([\w./-]{1,200}\.py)\b"
)


def wants(path, head):
    name = path.rpartition("/")[2].lower()
    if b"\0" in head or LISTS.fullmatch(path):
        return False
    if secrets.PRIVATE.match(head[:200].decode("latin-1").lstrip()):
        return True  # id_rsa and others without an ending
    if name in (".gitignore", "dockerfile", "procfile") or name.startswith(
        (".env", "dockerfile.")
    ):
        return True
    ending = name.rpartition(".")[2] if "." in name else ""
    return ending in SETTINGS or ending in LANGUAGES or ending in CODE


NAMES = re.compile(r"\w{3,100}")
SECRET_WORD = re.compile(
    r"(?i)secret|pass|pwd|token|key|credential|bearer|auth|role|salt|pepper|sign|encrypt|"
    r"url|dsn"
)


def named(path, text):
    """Marks of the names that the file has, to see whether anything reads a variable."""
    if TEST_FILE.fullmatch(path):
        return b""
    if SETTINGS_FILE.fullmatch(path):
        names = {match[1] for match in USED_SETTING.finditer(text)}
    else:
        names = {name for name in {*NAMES.findall(text)} if SECRET_WORD.search(name)}
    return b"".join(sorted({mark_of(name.lower()) for name in names}))


USED_SETTING = re.compile(r"\$\{?(\w{3,100})")


# Settings of Flask and Django, to which several files can give a value.
OPTION = re.compile(
    r"(?i)(?<!\w)(debug|secret_key|session_cookie_(?:secure|httponly)|wtf_csrf_(?:enabled|check_default)|"
    r"cors_origins|cors_allow_credentials|cors_allow_all_origins|cors_origin_allow_all)"
    r"(?!\w)[\"']?\]?\s{0,9}(?:=(?!=)|:)"
)
FRAME = re.compile(r"INSTALLED_APPS|ROOT_URLCONF|MIDDLEWARE|\bflask")
LOADS = re.compile(
    r"config\.from_|import \*|\bexec\(|django_heroku|\.config\.(?:update|load)"
)
LOCAL_START = re.compile(
    r"\.run\([^)\n]{0,200}host\s?=\s?[\"'](?:127\.0\.0\.1|localhost)[\"']"
)


def overridden(path, text, seen):
    """Note which setting a result is about, and whether the file changes it later."""
    lines = text.split("\n")
    if seen.certainty != FOUND or not FRAME.search(text) or seen.line > len(lines):
        return seen
    match = OPTION.search(lines[seen.line - 1])
    option = match[1].lower() if match else None
    if seen.rule == "any-origin-with-credentials" and "flask_cors" in text:
        option = option or "cors_origins"
    if option is None or seen.rule not in SET_BY_NAME:
        return seen
    rest = "\n".join(lines[seen.line :])
    if LOADS.search(rest) or option in given(rest):
        return replace(seen, certainty=CHECK, text=ELSEWHERE)
    if seen.rule == "session-cookie" and LOCAL_START.search(text):
        return replace(seen, certainty=CHECK, text=ELSEWHERE)
    return replace(seen, option=option)


def given(text):
    """The settings that a file gives a value, and "whole" if it is a program itself."""
    whole = {"whole"} if re.search(r"\bFlask\(|INSTALLED_APPS", text) else set()
    return whole | {match[1].lower() for match in OPTION.finditer(text)}


def _together(one, other, given):
    """Whether two files can be about one program. A project may hold several."""
    a, b = posixpath.dirname(one), posixpath.dirname(other)
    near = a == b or not a or not b or f"{a}/".startswith(f"{b}/")
    return one != other and (
        near or f"{b}/".startswith(f"{a}/") or "whole" not in given
    )


def read(file):
    if file.path.rpartition("/")[2] == ".gitignore":
        rules = file.text()
        if len(rules) > MAX_IGNORED:
            rules = rules[:MAX_IGNORED].rpartition("\n")[0]
        return Facts(ignored=rules)
    if b"\0" in file.content:
        return None
    facts, known = Facts(), [*texts(file.text(), file.path)]
    facts.named = named(file.path, file.text())
    facts.code = file.path.rpartition(".")[2].lower() in CODE
    if file.path.endswith((".py", ".cfg", ".toml", ".json")):
        if not TEST_FILE.fullmatch(file.path) and not DEVELOPMENT_FILE.fullmatch(
            file.path
        ):
            facts.given = given(file.text())
    if STARTS_FILES.fullmatch(file.path):
        text = file.text()[:200_000]
        facts.started = [m[1] for m in islice(STARTED_FILE.finditer(text), 100)]
    if file.language in (PYTHON, "javascript", "typescript"):
        look = Look(file.code().body, file.language, file.path, file.text())
        facts.seen = look.run()
        if look.python:
            text = file.text()
            facts.seen = [overridden(file.path, text, s) for s in facts.seen]
        facts.offered = look.offers()
        facts.wanted = [*look.wanted.values()]
        facts.accepted = [*look.accepted.values()]
        facts.sent = [*look.sent.values()]
        facts.passed = [*look.passed.values()]
        facts.cookies = not look.test and look.knows_by_cookie()
        facts.used = frozenset() if look.test else look.taken()
    # One secret is one result. The format says more than the name.
    lines = {seen.line for seen in known}
    signed = {s.line for s in facts.seen if s.rule == "signing-key-in-code"}
    kept = [
        s
        for s in facts.seen
        if s.rule not in SECRET_RULES
        or s.line not in lines
        and (s.rule == "signing-key-in-code" or s.line not in signed)
    ]
    facts.seen = sorted({*kept, *known}, key=lambda s: (s.line, s.column, s.rule))
    kept = facts.seen, facts.offered, facts.wanted, facts.accepted, facts.sent
    kept = (
        *kept,
        facts.passed,
        facts.cookies,
        facts.started,
        facts.used,
        facts.named,
        facts.given,
        # A file of a language without rules does not count as read for this alone.
        facts.code and file.language,
    )
    return facts if any(kept) else None


def connect(project):
    facts = project.facts(NAME)
    results, steps = {}, {}
    for path, found in facts.items():
        for seen in found.seen:
            key = path, seen.line, RULES[seen.rule][0]
            old = results.get(key)
            if old is None or old.certainty == CHECK or seen.certainty == FOUND:
                results[key] = seen
    for path, found in facts.items():
        for name, line, _ in found.wanted:
            target = project.resolve(path, name)
            if target is None or target.path is None or target.path not in facts:
                continue
            seen = facts[target.path].offered.get(target.name)
            if seen is None:
                continue
            key = target.path, seen.line, "secret-in-code"
            old = results.get(key)
            if old is None or old.certainty == CHECK or old.rule == seen.rule:
                if old is None or seen.certainty == FOUND:
                    results[key] = seen
                steps.setdefault(key, []).append((path, line))
    ignored, left, rules = {}, {}, 0
    for path, found in sorted(
        facts.items(), key=lambda item: (item[0].count("/"), len(item[1].ignored))
    ):
        if found.ignored and rules < MAX_RULES:
            ignored[path] = found.ignored
            rules += found.ignored.count("\n") + 1
    told, rows = {}, []
    kinds = {s.api for s in results.values() if s.certainty == FOUND}
    kinds = {api for api in kinds if api and api.startswith("secret.")}
    cookies = {_part(path) for path, found in facts.items() if found.cookies}
    started = {
        posixpath.basename(name) for found in facts.values() for name in found.started
    }
    # The check of settings files tells these secrets, or knows that they are for tests.
    told_there = {
        (path, spot.line)
        for path, found in project.facts("settings").items()
        for spot in found.spots
        if spot.mark
    }
    used = frozenset().union(*(found.used for found in facts.values()))
    named_here = {
        found.named[at : at + 3]
        for found in facts.values()
        for at in range(0, len(found.named), 3)
    }
    code = any(found.code for found in facts.values())
    for key, seen in results.items():
        path = key[0]
        if seen.certainty == FOUND and (
            seen.option
            and any(
                seen.option in f.given and _together(p, path, f.given)
                for p, f in facts.items()
            )
            or DEVELOPMENT_FILE.fullmatch(path)
            and RULES[seen.rule][0] in ("unsafe-cookie-or-cors", "unsafe-transport")
        ):
            seen = replace(seen, certainty=CHECK, text=ELSEWHERE)
        if seen.setting and code and seen.setting not in named_here:
            seen = replace(seen, certainty=CHECK, text=NOT_NAMED)
        if seen.name and (path, seen.line) in told_there:
            continue
        if seen.made and seen.certainty == FOUND:
            passed_on = "*" + posixpath.basename(path).partition(".")[0]
            if not used & {seen.made, mark_of(seen.made), passed_on}:
                seen = replace(seen, certainty=CHECK, text=NEVER_MADE)
        api = seen.api or RULES[seen.rule][2]
        part = _part(path)
        if api == "cors.any-origin" and not (
            cookies & {"", part} or cookies and not part
        ):
            # Without a cookie another site gets nothing of a visitor.
            seen = replace(seen, certainty=CHECK, text=NO_COOKIE)
        if seen.text == DEBUGGER and posixpath.basename(path) not in started:
            seen = replace(seen, certainty=CHECK, text=STARTED)
        if len(kinds) > MAX_KINDS and api in kinds:
            # Few have a key of so many services. These may test a search for keys.
            seen = replace(seen, certainty=CHECK, text=MANY_KEYS)
        # The same question about a whole folder or project is asked once.
        more = [(path, line) for line in seen.more]
        group = {
            "secret.private-key": posixpath.dirname(path),
            "secret.browser-client": "",
            "secret.address-with-password": "",
            "cors.any-origin": "",
            "debug": "",
        }.get(api)
        if group is None and seen.rule == "secret-value" and api != "secret.value":
            group = posixpath.dirname(path)
        if seen.text == NEARBY:
            group = path
        if seen.name:
            group = seen.name  # The same variable in several Compose files.
        if group is not None and seen.certainty == CHECK and seen.text != MANY_KEYS:
            before = told.setdefault((api, group), [])
            if len(before) >= (3 if api in ASKED_AGAIN else 1):
                before[-1] += [(path, line) for line in (seen.line, *seen.more)]
                continue
            before.append(more)
        if path not in left and SETTINGS_FILE.fullmatch(path) and len(left) < 500:
            left[path] = _kept_out(path, ignored)
        if left.get(path):
            # The rule can be younger than the file, or the folder a copy without Git.
            seen = replace(seen, certainty=CHECK, text=LEFT_OUT)
        rows.append((path, seen, steps.get(key, ()), more))
    for row in rows:
        yield _weakness(*row)
    yield from _plain(facts)


def _part(path):
    """The folder of one program in a project that may hold several."""
    folders = path.split("/")[:-1]
    several = folders and folders[0] in ("apps", "packages", "services", "projects")
    return "/".join(folders[: 2 if several else 1])


def _plain(facts):
    """Addresses that may start with http and then get a password or token."""
    everywhere, logins, told = {}, {}, set()
    for path, found in facts.items():
        for name, line, login in found.sent if not SHOWN_FILE.fullmatch(path) else ():
            words = tuple(secrets.words(name))
            everywhere.setdefault(words, []).append((path, line))
            if login:
                logins.setdefault(words, (path, line))
    # check(input.url) stands beside a password, and url gets one somewhere.
    given = {}
    for found in facts.values():
        for function, name, _ in found.passed:
            given.setdefault(function, []).append(tuple(secrets.words(name)))
    for path, found in facts.items():
        here = {
            tuple(secrets.words(name)): (path, line) for name, line, _ in found.sent
        }
        for name, line, column, function in found.accepted:
            words = tuple(secrets.words(name))
            place = here.get(words)
            stored = next(
                (logins[w] for w in given.get(function, ()) if w in logins),
                None,
            )
            if stored:
                place = stored
            elif not words or set(words) <= ANY_ADDRESS:
                # url is many things in one file. Close by it is the same one.
                if place is None or not 0 <= place[1] - line <= MAX_APART:
                    continue
            elif place is None and len(words) > 1:
                place = next(iter(everywhere.get(words, ())), None)
            if place is None or place in told:
                continue
            told.add(place)
            rule, cwe, api, what = RULES["plain-address-accepted"]
            yield Weakness(
                rule,
                path,
                line,
                CHECK,
                what,
                api,
                column,
                (
                    Step(path, line, "An address with http is accepted here"),
                    Step(*place, "A password or token is sent to such an address here"),
                ),
                question="Can this address lead to another computer? Then only https should be accepted.",
                cwe=cwe,
                key=api,
            )


SETTINGS_FILE = re.compile(r"(?i)(?:.*/)?(?:\.env[^/]*|[^/]*\.env)")


def _kept_out(path, ignored):
    """Whether Git leaves this settings file out, so that it stays on one computer."""
    folder = posixpath.dirname(path)
    while True:
        rules = ignored.get(posixpath.join(folder, ".gitignore"))
        kept = secrets.kept_out(path[len(folder) :].lstrip("/"), rules or "")
        if kept is not None:
            return kept
        if not folder:
            return False
        folder = posixpath.dirname(folder)


def _weakness(path, seen, uses, more):
    rule, cwe, api, what = RULES[seen.rule]
    api = seen.api or api
    steps = [Step(path, seen.line, "The text is written here")] if uses else []
    steps += [Step(p, line, "It is used as a key here") for p, line in uses[:8]]
    room = MAX_STEPS - len(steps)
    steps += [Step(p, line, "The same is here") for p, line in more[:room]]
    if len(more) > room:
        left = f"The same is here, and in {len(more) - room} more places"
        steps[-1] = replace(steps[-1], what=left)
    check = seen.certainty == CHECK
    return Weakness(
        rule,
        path,
        seen.line,
        seen.certainty,
        what,
        api,
        seen.column,
        tuple(steps),
        question=(seen.text or "Is this meant for the live server?") if check else None,
        note=None if check else seen.text or None,
        cwe=COOKIE_CWE.get(api.removeprefix("express-session."), cwe),
        facts=("development-only",) if DEVELOPMENT_FILE.fullmatch(path) else (),
        key=api,
    )
