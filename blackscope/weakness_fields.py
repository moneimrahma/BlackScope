"""Find fields that a visitor must not set, and private fields that a visitor gets.

client-decides: the price, role, plan, owner or a whole record comes from the request.
private-data-exposed: a password hash, a token or a whole record of a person is returned
or logged. unsafe-upload is in weakness_uploads and uses the same walk.

Every function of the project is followed from its own parameters. Nothing counts before
it is known to come from a request, so a function that nobody calls with input says
nothing. What this cannot see is not reported.
"""

import itertools
import re
import time
from dataclasses import dataclass, field, replace

from . import (
    crypto_python,
    weakness_code,
    weakness_forms,
    weakness_models,
    weakness_uploads,
    weakness_values,
)
from .crypto_analysis import COMPLEX, FAILED
from .weakness import CHECK, FOUND, Step, Weakness
from .weakness_meaning import (
    MAX_EACH,
    REPLIES,
    UNKNOWN_SCHEMA,
    Cls,
    FieldOf,
    Frame,
    Fun,
    In,
    Inst,
    Kept,
    Lib,
    Lit,
    Many,
    Obj,
    Of,
    Par,
    Reader,
    Rec,
    Res,
    Session,
    Test,
    chain,
    dotted,
    leaves,
    one,
    several,
    whole_of,
)
from .weakness_models import (
    MONEY,
    OWNER,
    PLAN,
    ROLE,
    SECRET,
    STATE,
    person,
    protects,
    words,
)

NAME = "fields"
MAX_DEPTH = 6
MAX_SECONDS = 40  # of the 60 that a detector has, after which it would lose everything
MAX_WALKS = 4_000  # for one function and all that it calls
MAX_AGAIN = 1_000_000  # steps for a function whose first share was not enough
ROUTE_CALLS = frozenset("get post put patch delete all route use options head".split())
ROUTE_DECORATORS = re.compile(
    r"(?:.*\.)?(?:route|get|post|put|patch|delete|Get|Post|Put|Patch|Delete|All|api_view"
    r"|action|websocket)"
)
NEXT_HANDLERS = frozenset(("GET", "POST", "PUT", "PATCH", "DELETE"))
PAGE_DATA = frozenset(("getServerSideProps", "getStaticProps", "loader"))
ADMIN = re.compile(
    r"\b(?:admins?|superusers?|super user|superadmin|staff|moderators?|roles?|permissions?"
    r"|permitted|permit|authori[sz]e|restrict(?: to)?|allowed to|can|ability|abilities"
    r"|privileges?|owner|seller|vendor|instructor|teacher|internal|cron)\b"
)
# Names of a library, where they say nothing about who may come in
RIGHTS_WORDS = re.compile(r"permission classes|rest framework permissions")
ADMIN_VALUE = re.compile(
    r"(?i).*(?:admin|owner|staff|moderator|superuser|root|manager).*"
)
SIGNED = re.compile(
    r"\b(?:auth|authenticated?|authentication|login|logged|signed|sign in|jwt|token|session|protect"
    r"|protected|verify user|current user|guard|require user|passport|clerk|bearer)\b"
)
VALIDATES = re.compile(r"\b(?:validat\w*|schema|celebrate|zod|joi|check schema|dto)\b")
# loginValidator and authLimiter stop nobody who is not signed in.
NO_GATE = re.compile(r"\b(?:validat\w*|schema|limit\w*|rate|throttle|slow down)\b")
# Middleware of packages that says nothing about who may come in
HARMLESS = re.compile(
    r"\b(?:json|urlencoded|raw|text|cors|helmet|compression|morgan|logger|log|multer|upload\w*"
    r"|single|array|fields|file|files|image|images|static|cookies?|body|parser|parse|cache"
    r"|csrf|csurf|async|handler|form|formidable|captcha|recaptcha|i18n|proxy|timeout|swagger)\b"
)
NO_CHECK = re.compile(
    r"(?i)(?:.*\.)?(?:isnan|isfinite|isinteger|isarray|isempty|typeof|length|len|bool"
    r"|boolean|isinstance|isemail|parsefloat|parseint|number|string|trim|json|log|error"
    r"|startswith|endswith|test|match)"
)
FREE = re.compile(
    r"(?i)donat|\btips?\b|tipping|contribut|pledge|top.?up|deposit|fund|sponsor|gift"
)
COUNT = re.compile(
    r"(?:.* )?(?:quantity|qty|count|number|seats?|nights?|days|hours|months|units?|pieces"
    r"|stock|size|weight|index|id|currency|code|percent|percentage|rate)"
)
PRICE = re.compile(
    r"(?:.* )?(?:price|amount|total|subtotal|cost|fee|discount|value|sum|charge|payable|cents"
    r"|tax|shipping)(?: .*)?"
)
SHOPS = re.compile(
    r"(?:.* )?(?:orders?|checkouts?|purchases?|bookings?|reservations?|payments?|carts?|sales?"
    r"|enrollments?|tickets?|rentals?)(?: (?:items?|lines?|products?|details?|entry|entries))?"
)
HOLDS_VALUE = re.compile(r"\b(?:wallets?|credits?|subscriptions?|quotas?|licenses?)\b")
TOKEN_HASH = re.compile(
    r"(?:.* )?(?:token|key) hash(?:ed)?|hashed (?:.* )?(?:token|key)"
)
TENANT = re.compile(
    r"(?:workspace|organi[sz]ation|org|tenant|team|company)(?: (?:id|uuid|uid))?"
)
SETTLED = re.compile(
    r"paid|payed|completed?|confirmed|succeeded|success|captured|settled"
)
PAYMENTS = (
    # (names at the end of the call, what the rest must contain, field, api)
    (("checkout", "sessions", "create"), "", "stripe.checkout.sessions.create"),
    (("checkout", "session", "create"), "", "stripe.checkout.Session.create"),
    (("paymentintents", "create"), "", "stripe.paymentIntents.create"),
    (("paymentintents", "update"), "", "stripe.paymentIntents.update"),
    (("paymentintent", "create"), "", "stripe.PaymentIntent.create"),
    (("charges", "create"), "", "stripe.charges.create"),
    (("charge", "create"), "", "stripe.Charge.create"),
    (("orders", "create"), "razor|instance|rzp|rp", "razorpay.orders.create"),
    (("order", "create"), "razor|client|rzp", "razorpay.order.create"),
    (("transaction", "initialize"), "paystack", "paystack.transaction.initialize"),
)
AMOUNTS = frozenset(("amount", "unit_amount", "unit_amount_decimal", "value"))
ROUTER = re.compile(r"(?i)(?:.*\W)?\w*(?:router|express|hono|elysia|koa)")
LOGS = re.compile(
    r"(?:console\.(?:log|info|warn|error|debug|dir|table)|print|pprint(?:\.pprint)?"
    r"|(?:.*\.)?(?:_?logger|logging|log|logs|winston|pino|getLogger|get_logger)\.(?:log|info|warn|warning|error"
    r"|debug|exception|critical|trace|verbose))"
)
PASSWORD = re.compile(
    r"(?:.* )?(?:password|passwd|pwd|passcode)(?: (?:confirm.*|again))?"
)
SIGNS_IN = re.compile(
    r"(?:.* )?(?:password|passwd|pwd|passcode)(?: (?:hash|hashed|digest))?"
    r"|(?:.* )?(?:hash|hashed) (?:password|passwd|pwd|pass)"
    r"|(?:.* )?(?:session|access|refresh|auth|login|remember) tokens?"
)
NEW_TOKEN = re.compile(r"(?:access|refresh|session|auth) tokens?")
SIGN_IN = re.compile(r"\b(?:log ?in|sign ?in|refresh|token|authenticate)\b")
SIGNS = re.compile(
    r"(?:.*\.)?(?:jwt\.sign|jsonwebtoken\.sign|jwt\.encode|signToken|jose\.jwt\.encode)"
)
ENV = re.compile(r"(?:process\.env|import\.meta\.env)\.([A-Z][A-Z0-9_]{2,80})")
ENV_SECRET = re.compile(
    r".*(?:SECRET|PASSWORD|PRIVATE_KEY|API_KEY|_TOKEN|DATABASE_URL|SERVICE_ROLE_KEY)"
)
ENV_OPEN = re.compile(r"(?:NEXT_PUBLIC|VITE|REACT_APP|PUBLIC|EXPO_PUBLIC)_.*")
# Fields whose place in an answer is a mistake in any case.
NEVER_SHOWN = re.compile(
    r"(?:.* )?(?:password|passwd|pwd|passcode|salt|hash|hashed)(?: .*)?"
    r"|(?:.* )?(?:reset|verification|verify|confirm|confirmation|activation|forgot|forget"
    r"|refresh|recovery|unlock|email|otp|totp|mfa|two factor)(?: .*)? (?:token|code|secret|otp)s?(?: .*)?"
    r"|.*\b(?:otp|cvv|cvc|ssn|totp)\b.*|social security number"
)
WHAT = {
    ROLE: "What a visitor sends decides the role or the rights of an account",
    PLAN: "What a visitor sends decides the plan, the balance or the customer number",
    MONEY: "What a visitor sends decides the price or the total of an order",
    OWNER: "What a visitor sends decides to whom a record belongs",
    STATE: "What a visitor sends decides whether something is paid, checked or approved",
}
QUESTIONS = {
    ROLE: "Can a visitor give an account more rights by sending this field?",
    PLAN: "Should the server set this field itself, or may the visitor choose it freely?",
    MONEY: "Does the server compare this amount with its own prices before anybody relies on it?",
    OWNER: "Is this the signed-in user, or can a visitor name somebody else here?",
    STATE: "Who may set this field, and does the server check that before it is saved?",
}
WHOLE = "The whole request is written to a record, with fields that only the server should set"
WHOLE_OPEN = "The whole request is written to a record without a list of allowed fields"
WHOLE_TYPED = (
    "The whole request is written to a record. The type of the body does not name every "
    "protected field, but a type removes nothing at run time"
)
TYPED_QUESTION = (
    "Does a ValidationPipe with whitelist, or something else, remove fields that the "
    "type does not name?"
)
WHOLE_QUESTION = (
    "Which fields does this record have, and may a visitor set every one of them?"
)
TENANT_QUESTION = "Can somebody move a record into the workspace or team of others by sending this field?"
OPEN_QUESTION = "Does the schema remove or refuse fields that it does not name?"
OTHERS_QUESTION = "Can anybody but an administrator reach this place?"
RUNS_QUESTION = "Is this code in use? Nothing was seen that loads it, or it is marked as an example."
PAYS = "The amount of a payment comes from the visitor"
PAYS_QUESTION = (
    "Is this amount compared with a price that the server knows before the payment?"
)
RETURNS = "A stored record is returned with private fields in it"
RETURNS_ONE = "A private field of a stored record is returned"
RETURNS_QUESTION = (
    "Does the person who gets this answer need this secret, or should it be left out?"
)
LOGGED = "A stored record is written to the log with private fields in it"
LOGGED_SENT = "A password or token that a visitor sent is written to the log"
LOGGED_NEW = "A new sign-in token is written to the log"
LOGGED_QUESTION = "Can this value hold a password or token, and who can read this log?"
LOGGED_KEY = "A secret from the settings of the server is written to the log"


@dataclass(slots=True)
class Facts:
    models: list
    values: object = None
    declared: dict = field(default_factory=dict)
    held: dict = field(default_factory=dict)
    loads: frozenset = frozenset()  # last names of the files that this one loads
    samples: tuple = ()  # lines of comments that call the code an example or unused


@dataclass(slots=True)
class Context:
    """What is known around a place: who may come here and the way that led here."""

    admin: bool = False
    signed: bool = False
    checked: bool = False  # a schema in front of the handler checked the body
    handler: bool = False
    framework: str | None = None
    path: str = ""
    steps: tuple = ()
    schema: object = None  # names that a schema in front of the handler allows
    shown: object = None  # names that a response model lets out, or UNKNOWN_SCHEMA
    label: str = ""
    entry: object = None  # the function that this walk began with
    guards: tuple = ()  # what was tested before this function was called
    open: bool = False  # a schema was seen that lets other fields through as well
    before: frozenset = frozenset()  # names of the body that the server set itself
    unsure: bool = False  # something in front of the handler could not be read

    def but(self, **changes):
        values = {name: getattr(self, name) for name in self.__slots__}
        return Context(**{**values, **changes})


def wants(path, head):
    return bool(
        weakness_code.language(path, head) in LANGUAGES
    ) or weakness_models.wants(path)


LANGUAGES = (weakness_code.PYTHON, weakness_code.JAVASCRIPT, weakness_code.TYPESCRIPT)


PARTS_OF_TYPES = re.compile(rb"Annotated\[|->\s*[\"']?[\w.]+\[")


def read(file):
    found = weakness_models.read(file.path, file.content)
    values = weakness_values.lower(file.code()) if file.language in LANGUAGES else None
    if values is not None and PARTS_OF_TYPES.search(file.content):
        tree, _ = crypto_python.parse(file.content)
        if tree is not None and file.language == weakness_code.PYTHON:
            weakness_values.annotated(values, tree)
    declared = weakness_models.declared(file.path, file.content)
    held = weakness_models.held(file.path, file.content)
    if not found and not values:
        return None
    return Facts(found, values, declared, held, *around(file.path, file.content))


def around(path, content):
    """(names of the files that a file loads, lines of comments that say example)"""
    if path.endswith(".py"):
        texts = [t for some in PYTHON_LOADS.findall(content) for t in some]
        names = {n for t in texts for n in re.findall(rb"\w+", t)}
    else:
        names = {stem(t) for t in SCRIPT_LOADS.findall(content)}
    samples = tuple(
        content.count(b"\n", 0, m.start()) + 1
        for m in itertools.islice(SAMPLE.finditer(content), 100)
    )
    names = {n.decode("utf-8", "replace").lower() for n in names}
    if SERVES.search(content):
        names.add("")  # Loaded by nobody, since it is what a person starts
    if path.endswith(".py") and b"ROOT_URLCONF" in content:
        names.add("*")
    return frozenset(names), samples


def stem(text):
    """user.controller for ./users/user.controller.js"""
    last = text.rstrip(b"/").rpartition(b"/")[2]
    return re.sub(rb"\.(?:[cm]?[jt]sx?|vue|svelte|py)$", b"", last)


def own_name(path):
    """The name under which other files load this one."""
    name = stem(path.encode()).decode().lower()
    if name in ("index", "__init__"):
        return path.rpartition("/")[0].rpartition("/")[2].lower() or name
    return name


PYTHON_LOADS = re.compile(
    rb"(?m)^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+(\([^)]{0,4000}\)|[^\n(]{0,1000})"
    rb"|^[ \t]*import[ \t]+([\w., \t]{1,1000})|\binclude\(\s*[\"']([\w.]{1,200})[\"']"
)
SCRIPT_LOADS = re.compile(
    rb"\b(?:from|import|require|load|register)\b\s{0,4}\(?\s{0,4}[\"'`]([^\"'`\n]{1,300})[\"'`]"
)
SERVES = re.compile(
    rb"\.listen\(|NestFactory\.create|uvicorn\.run\(|\bapp\.run\(|createServer\("
    rb"|\b(?:FastAPI|Flask|express|[Ff]astify)\("
)
SAMPLE = re.compile(
    rb"(?i)(?:#|(?<!:)//|/\*|^[ \t]*\*)[^\n]{0,80}?\b(?:(?<!for )examples?(?!\.\w)|sample|deprecated"
    rb"|unused|not used|no longer used|never called|dead code)\b",
    re.MULTILINE,
)
# Files that a framework or a person starts, and that no other file loads.
STARTS = re.compile(
    r"(?:.*/)?(?:(?:main|app|server|manage|urls|wsgi|asgi|run|start|worker|bot|cli)\.\w+"
    r"|(?:src/|server/|backend/|api/|app/)?index\.\w+"
    r"|(?:route|page|layout|middleware|proxy|instrumentation|\+page|\+server|\+layout"
    r"|hooks)(?:\.server)?\.[jt]sx?|(?:pages|app/routes|server/api|server/routes"
    r"|functions|convex)/.+)|api/.+"
)
ASIDE = frozenset(
    "example examples sample samples demo demos doc docs tutorial tutorials playground"
    " sandbox old legacy backup backups archive archived deprecated unused snippets"
    " boilerplate mock mocks stub stubs fixtures".split()
)


def connect(project):
    return Judge(project).run()


class Judge:
    def __init__(self, project):
        self.project = project
        self.end = time.process_time() + MAX_SECONDS
        facts = project.facts(NAME)
        self.models = weakness_models.Models()
        tests = []
        for path, found in facts.items():
            if found.values and found.values.cut:
                project.partial(path, COMPLEX)
            if len(self.models.all) + len(found.models) > weakness_models.MAX_MODELS:
                project.partial(path, COMPLEX)
            if project.is_test(path):
                tests += found.models
            else:
                self.models.add(found.models)
        self.models.add(tests)
        self.values = {p: f.values for p, f in facts.items() if f.values is not None}
        self.facts, self.loaded, self.called_outside = facts, None, None
        # No visitor reaches the code of tests. Only its names are of use.
        self.app = {p: v for p, v in self.values.items() if not project.is_test(p)}
        declared = {p: f.declared for p, f in facts.items() if f.declared}
        held = {p: f.held for p, f in facts.items() if f.held}
        self.reader = Reader(project, self.values, self.models, declared, held)
        self.reader.proves = self.proves
        self.found, self.seen, self.walks = {}, set(), 0
        self.handlers, self.files = {}, {}
        self.setters = {}  # {(file, number of the function): names of the body}
        self.front = {}  # what router.use(...) put in front of later routes
        self.filters = False  # something removes fields that a DTO does not name
        self.stripped = set()  # private fields that no answer of the app has
        self.logged = []
        self.shared = {}  # {model: {place: (context, fields)}} of returned records
        self.uploads = weakness_uploads.Uploads(self)
        self.forms = weakness_forms.Forms(self)
        self.priced = any(
            protects("price", "order")
            and any(PRICE.fullmatch(words(n)) for n in m.fields)
            and not SHOPS.fullmatch(words(m.name))
            for m in self.models.all
        )

    def run(self):
        self.prepare()
        bodies = [
            (path, body)
            for path, values in self.app.items()
            for body in values.bodies
            if not body.inner
        ]
        # What a request reaches comes first, in case that the time is not enough.
        bodies.sort(key=lambda found: not self.reached(*found))
        # Functions with much to follow come again, when all others had their turn.
        for each, last in ((MAX_EACH, False), (MAX_AGAIN, True)):
            waiting = []
            self.seen.clear()  # A call that was cut short is followed again.
            for path, body in bodies:
                self.begin(each)
                if not self.reader.cut:
                    self.trying(path, self.start, path, body)
                if self.walks > MAX_WALKS or self.reader.cut and last:
                    self.project.partial(path, COMPLEX)
                elif self.reader.cut:
                    waiting.append((path, body))
            bodies = waiting
        self.end = None
        self.begin()
        self.finish_logs()
        self.uploads.finish()
        self.forms.finish(Context)
        self.finish_shared()
        return [self.settled_for(entry) for entry in self.found.values()]

    def settled_for(self, entry):
        """Only code that runs, and that others than administrators reach, is found."""
        if entry.certainty == CHECK:
            return entry
        if not self.aside(entry.path, entry.line):
            return entry
        return replace(entry, certainty=CHECK, question=RUNS_QUESTION)

    def only_inside(self, path, line):
        """Whether no code of the browser was seen that calls this server action."""
        values = self.values.get(path)
        if values is None or values.directive != "use server":
            return False
        if self.called_outside is None:
            modules = self.project.names.modules
            self.called_outside = {
                name
                for p, v in self.app.items()
                if v.directive == "use client" and p in modules
                for _, name in modules[p].imported.values()
            }
        named = [b for b in values.bodies if b.exported and b.line <= line]
        name = max(named, key=lambda b: b.line).name if named else None
        return name not in self.called_outside

    def aside(self, path, line):
        """Whether code is an example, or stands in a file that nothing loads."""
        if {*words(path.replace("/", " ")).split()} & ASIDE:
            return True
        begin = (
            max((b.line for b in self.values[path].bodies if b.line <= line), default=1)
            if path in self.values
            else line
        )
        facts = self.facts.get(path)
        if facts and any(begin - 6 <= at <= line or at <= 3 for at in facts.samples):
            return True
        if self.loaded is None:
            self.loaded = self.all_loaded()
        return path not in self.loaded

    def all_loaded(self):
        """The files that are reached from one that a framework or a person starts."""
        named = {}
        for path in self.facts:
            named.setdefault(own_name(path), []).append(path)
        waiting = [
            p for p, f in self.facts.items() if STARTS.fullmatch(p) or "" in f.loads
        ]
        if not waiting:
            return self.facts.keys()  # A part of an app, or one of a kind not known
        if any("*" in f.loads for f in self.facts.values()):
            # The settings of Django name urls, middleware and apps as texts, and an
            # app loads its admin, signals and commands by their file names.
            waiting += [p for p in self.facts if p.endswith(".py")]
        reached = set(waiting)
        while waiting:
            for name in self.facts[waiting.pop()].loads:
                for path in named.pop(name, ()):
                    if path not in reached:
                        reached.add(path)
                        waiting.append(path)
        return reached

    def trying(self, path, work, *args):
        """Run something for one file. What it brings up costs only that file."""
        try:
            work(*args)
        except MemoryError:
            raise
        except Exception:
            self.project.partial(path, FAILED)

    def share(self, path, work, *args):
        """Run something with steps of its own, and say so if they were not enough."""
        self.begin()
        self.trying(path, work, *args)
        if self.reader.cut:
            self.project.partial(path, COMPLEX)

    def begin(self, each=MAX_EACH):
        """Every function gets its own share, so that one cannot use up everything."""
        self.reader.fresh(each)
        if self.end is not None:
            self.reader.end = min(self.reader.end, self.end + 2)
        if self.end is not None and time.process_time() > self.end:
            self.reader.cut = True
        self.walks = 0

    def reached(self, path, body):
        """Whether a function is, or registers, something that a request runs."""
        return (
            not body.number
            or bool(body.decorators)
            or (path, body.number) in self.handlers
            or body.exported
            and (
                body.name in NEXT_HANDLERS | PAGE_DATA
                or self.values[path].directive == "use server"
            )
        )

    # What stands in front of a handler

    def prepare(self):
        """Look for routes, and for what happens in front of them and behind them."""
        for path, values in self.app.items():
            for body in values.bodies:
                self.begin()
                if names := self.sets_body(path, body):
                    self.setters[path, body.number] = names
                for does in body.does:
                    if does.kind == "call":
                        self.whole_app(path, does)
        for path, values in self.app.items():
            for body in values.bodies:
                self.begin()
                frame = Frame(path)
                for does in body.does:
                    if does.kind == "call":
                        self.trying(path, self.registers, path, does, frame, body)

    def sets_body(self, path, body):
        """The names that middleware always writes into the body before next()."""
        goes_on = [
            d
            for d in body.does
            if d.kind == "call"
            and d.value[1]
            and d.value[1][0] == "param"
            and not d.value[2]
        ]
        found, frame = set(), Frame(path)
        for does in body.does if goes_on else ():
            if does.kind != "set" or not does.name:
                continue
            if not all(within_guards(does.guards, n.guards) for n in goes_on):
                continue
            value = does.value
            while value and value[0] == "obj" and value[1] and value[1][0][0] is None:
                value = value[1][0][1]
            if value and value[0] == "attr" and value[2] in ("body", "query"):
                if value[1] and value[1][0] == "param":
                    if not self.sent(self.reader.read(does.new, frame)):
                        found.add(does.name)
        return frozenset(found)

    @staticmethod
    def sent(meaning):
        """Whether a visitor chooses this value."""
        return any(
            isinstance(item, In) and item.kind in ("body", "query")
            for item in leaves(meaning)
        )

    def whole_app(self, path, does):
        """Pipes and interceptors of NestJS that see every request or answer."""
        what = does.value[1]
        last = what[2] if what and what[0] == "attr" else what and what[1]
        if not isinstance(last, str):
            return
        if last.endswith("ValidationPipe"):
            options = does.value[2][0] if does.value[2] else ("obj", ())
            if not options or options[0] != "obj":
                self.filters = True  # Its options cannot be seen.
            elif last != "ValidationPipe" or any(
                key is None or key == "whitelist" and value != ("lit", False)
                for key, value in options[1]
            ):
                self.filters = True
        elif last in ("useGlobalInterceptors", "Module"):
            for name in ("useClass",) if last == "Module" else (None,):
                self.interceptors(path, does.value[2], name)

    def interceptors(self, path, args, name):
        """The private fields that an interceptor for the whole app takes out."""
        waiting = [*args]
        for _ in range(400):
            if not waiting:
                return
            value = waiting.pop()
            if not value:
                continue
            if value[0] == "obj":
                entries = dict(value[1])
                if name and entries.get("provide") != ("lit", "APP_INTERCEPTOR"):
                    label = spelled(entries.get("provide"))
                    if not label.endswith("app interceptor"):
                        waiting += entries.values()
                        continue
                self.strips(path, entries.get(name))
            elif value[0] in ("list", "any"):
                waiting += value[1]
            elif name is None:
                self.strips(path, value[1] if value[0] == "call" else value)

    def strips(self, path, value):
        cls = self.reader.read(value, Frame(path)) if value else None
        cls = cls.cls if isinstance(cls, Inst) else cls
        if not isinstance(cls, Cls):
            return
        values = self.values[cls.file]
        changes = any(
            does.kind == "call" and dotted_value(does.value[1]) == "map"
            for body in values.bodies
            for does in body.does
        )
        texts = fixed_texts(values) if changes else set()
        # delete body[name] and {name, ...rest}, omit(body, names), a filter of entries,
        # or left[name] = body[name] for some of the names
        tests = {"has", "includes", "indexOf", "in", "not in", TESTED}
        chosen = "*" in texts and texts & tests
        if chosen or texts & {"without", "omit", "fromEntries"}:
            for text in texts:
                if protects(text) == SECRET:
                    self.stripped.add(text)

    def registers(self, path, does, frame, body):
        """router.post("/a", auth, handler), router.use(auth), app.use("/admin", isAdmin, router)"""
        what, args = does.value[1], does.value[2]
        if not what or what[0] != "attr" or what[2] not in ROUTE_CALLS or not args:
            return
        if self.values[path].language == weakness_code.PYTHON:
            return
        if what[1] and what[1][0] == "name" and what[1][1] == "Promise":
            return  # Promise.all(orders.map(refresh)) registers nothing.
        given = [self.reader.read(a, frame) for a in args]
        pattern = given[0].value if isinstance(given[0], Lit) else ""
        rest = given[1:] if isinstance(given[0], Lit) else given
        root = what[1]
        while root and root[0] in ("attr", "call"):
            if root[0] == "call" and root[2] and not pattern:
                # router.route("/a").get(list).post(auth, create)
                first = self.reader.read(root[2][0], frame)
                pattern = first.value if isinstance(first, Lit) else pattern
            root = root[1]
        router = path, body.number, root[1] if root and root[0] == "name" else root
        flat = []
        for item in rest:
            flat += (
                item.items if isinstance(item, Many) and item.kind == "list" else [item]
            )
        front = args if what[2] == "use" else args[:-1]
        names = " ".join(spelled(a) for a in front if not a or a[0] != "lit")
        context = Context(
            admin=bool(ADMIN.search(names)) or "admin" in words(str(pattern)).split(),
            signed=any(
                SIGNED.search(text) and not NO_GATE.search(text)
                for text in (spelled(a) for a in front if not a or a[0] != "lit")
            ),
            checked=bool(VALIDATES.search(names)),
            handler=True,
            framework="express",
            path=str(pattern),
            label=str(pattern),
            before=self.set_by(front, path, frame),
        )
        for item in flat if what[2] == "use" else flat[:-1]:
            self.in_front(item, context, what[2] == "use")
        earlier = self.front.setdefault(router, [])
        for prefix, more in earlier:
            if str(pattern).startswith(prefix):
                context.admin = context.admin or more.admin
                context.signed = context.signed or more.signed
                context.before = context.before | more.before
                context.unsure = context.unsure or more.unsure
        if what[2] == "use":
            found = False
            for item in flat:
                if (
                    isinstance(item, Of)
                    and isinstance(item.base, Lib)
                    and item.base.name == "module"
                ):
                    found = True
                    self.merge(self.files, item.name, context)
                elif isinstance(item, Res) and ROUTER.fullmatch(dotted(item)):
                    found = True
                    if item.file != path:
                        self.merge(self.files, item.file, context)
            if not found and isinstance(pattern, str):
                earlier.append((pattern, context))
            return
        if not isinstance(pattern, str):
            return
        context.schema = self.schema_of(args, frame)
        options = next((g for g in reversed(given) if isinstance(g, Obj)), None)
        if options is not None:
            self.options(options, context)
        handlers = args[-1:]
        if args[-1] and args[-1][0] == "obj":
            handlers = [v for k, v in args[-1][1] if k == "handler"]
        for item in handlers:
            function = self.handler(item, path, frame)
            if function is not None:
                self.merge(
                    self.handlers, (function.file, function.body.number), context, path
                )

    def in_front(self, item, context, every):
        """What one middleware lets through: only who is signed in, or has a right."""
        function = self.function(item)
        if function is not None:
            signed, admin = self.lets_in(function)
            context.signed = context.signed or signed
            context.admin = context.admin or admin
            return
        text = dotted(item) or ""
        if every and not text.startswith("."):
            return  # app.use(...) of a package is hardly ever about rights.
        text = self.called(item)
        if not any(
            known.search(text) for known in (HARMLESS, SIGNED, NO_GATE, VALIDATES)
        ):
            context.unsure = True

    def lets_in(self, function):
        """(only who is signed in, only who has a right) for a middleware or decorator.

        Both have to hold on every way on, which is next() or the decorated function.
        """
        body, inside = function.body, self.values[function.file].bodies
        goes_on = {("param", body.number, i) for i, _ in enumerate(body.parameters)}
        names = [name for name, _ in body.parameters]
        python = self.values[function.file].language == weakness_code.PYTHON
        if python:
            goes_on = {("param", body.number, 0)}
        elif "next" in names:
            goes_on = {("param", body.number, names.index("next"))}
        else:
            return False, False
        frame = Frame(function.file, function.frame, function.this)
        ways = [
            does.guards
            for other in (inside[body.number :] if python else (body,))
            for does in other.does
            if does.kind == "call" and does.value[1] in goes_on
            if python or not leaves_with_error(does.value[2])
        ]
        if not ways:
            return False, False
        admin = all(
            any(self.proves(self.reader.read(t, frame), h) for t, h in way)
            for way in ways
        )
        signed = all(any(somebody(t, h) for t, h in way) for way in ways)
        return signed or admin, admin

    def set_by(self, front, path, frame):
        """The names of the body that the middleware in front of a handler sets."""
        found = frozenset()
        for value in front:
            some = value[1] if value and value[0] == "list" else (value,)
            for item in some:
                function = self.handler(item, path, frame)
                if function is not None:
                    key = function.file, function.body.number
                    found |= self.setters.get(key, frozenset())
        return found

    def options(self, options, context):
        """{schema: {body: ...}, preHandler: [auth]} of a Fastify route."""
        entry = lambda base, name: self.reader.entry(base, name, 0, None)  # noqa: E731
        for name in ("preHandler", "onRequest", "preValidation", "beforeHandler"):
            text = self.called(entry(options, name))
            context.admin = context.admin or bool(ADMIN.search(text))
            context.signed = context.signed or bool(SIGNED.search(text))
        schema = entry(options, "schema")
        body = entry(schema, "body") if isinstance(schema, Obj) else schema
        if body is None:
            return
        shape = self.reader.shape(body)
        if shape:
            context.schema = shape
        elif isinstance(body, Obj) and entry(body, "properties") is not None:
            context.open = True
        else:
            context.checked = True

    def schema_of(self, args, frame):
        """The names that validate(schema) in front of a handler lets through."""
        found = None
        for arg in args[:-1]:
            if not arg or arg[0] != "call" or not VALIDATES.search(spelled(arg)):
                continue
            for inner in arg[2]:
                schema = self.reader.read(inner, frame)
                if (
                    isinstance(schema, Res)
                    and schema.args
                    and isinstance(schema.args[0], Obj)
                ):
                    schema = self.part(schema.args[0], "body") or schema
                elif isinstance(schema, Obj):
                    schema = self.part(schema, "body")
                shape = self.reader.shape(schema)
                if shape:
                    found = {**(found or {}), **shape}
        return found

    @staticmethod
    def part(entries, name):
        return next((v for k, v in entries.pairs if k == name), None)

    def handler(self, value, path, frame, level=0):
        """The function behind the last argument of a route.

        A wrapper such as asyncHandler(async (req, res) => ...) is looked through, also
        where the handler was made in another file.
        """
        if value is None or level > 6:
            return None
        if value[0] == "func":
            return Fun(path, self.values[path].bodies[value[1]], frame)
        if value[0] == "call":
            inner = [self.handler(a, path, frame, level + 1) for a in value[2]]
            return next((f for f in reversed(inner) if f is not None), None)
        if value[0] == "list" and value[1]:
            return self.handler(value[1][-1], path, frame, level + 1)
        if value[0] in ("name", "attr"):
            names = []
            while value and value[0] == "attr":
                names.append(value[2])
                value = value[1]
            if value and value[0] == "name":
                target = self.project.resolve(
                    path, ".".join([value[1], *reversed(names)])
                )
                here = target and target.path and self.values.get(target.path)
                if (
                    here
                    and (raw := here.names.get(target.name))
                    and raw[0] in ("func", "call")
                ):
                    return self.handler(
                        raw, target.path, self.reader.module(target.path), level + 1
                    )
        return (
            self.function(self.reader.read(value, frame))
            if not value or value[0] != "attr"
            else None
        )

    def function(self, meaning):
        """The function behind a handler, also when a wrapper such as asyncHandler holds it."""
        found = one(meaning, Fun)
        if found is not None:
            return found
        if isinstance(meaning, Res):
            for arg in meaning.args:
                if (found := self.function(arg)) is not None:
                    return found
        return None

    def merge(self, where, key, context, path=None):
        """A function with several routes has only what all of them have."""
        context = context.but(steps=())
        old = where.get(key)
        if old is not None:
            context.admin = context.admin and old.admin
            context.signed = context.signed and old.signed
            context.checked = context.checked and old.checked
            context.before = context.before & old.before
            context.unsure = context.unsure or old.unsure
            context.schema = context.schema or old.schema
            context.open = context.open or old.open
        if path is not None:
            context.steps = (path,)
        where[key] = context

    def called(self, meaning):
        """The words in the names of a middleware and of what it was made with."""
        if isinstance(meaning, Fun):
            return words(meaning.body.name)
        if isinstance(meaning, Res):
            text = [self.called(meaning.what), *(self.called(a) for a in meaning.args)]
            return " ".join(text)
        if isinstance(meaning, Lit) and isinstance(meaning.value, str):
            return words(meaning.value)
        if isinstance(meaning, Many):
            return " ".join(self.called(i) for i in meaning.items)
        if isinstance(meaning, Inst):
            return words(meaning.cls.kind.name)
        return words(dotted(meaning) or "")

    # Going through functions

    def start(self, path, body):
        """Follow one function with what is known about it as a handler."""
        context = self.handlers.get((path, body.number))
        around = None
        if context is not None:
            around = self.files.get(context.steps[0]) if context.steps else None
            context = context.but(steps=())
        else:
            context = Context()
        for more in (around, self.files.get(path)):
            if more is not None:
                context.admin = context.admin or more.admin
                context.signed = context.signed or more.signed
                context.before = context.before | more.before
                context.unsure = context.unsure or more.unsure
        parts = words(path.replace("/", " ")).split()
        context.admin = (
            context.admin or "admin" in parts or "seed" in parts or "scripts" in parts
        )
        context.label = f"{path} {body.name} {context.label}"
        context.entry = path, body.number
        frame = Frame(path)
        self.decorated(path, body, frame, context)
        self.walk(path, body, frame, context, 0)

    def decorated(self, path, body, frame, context):
        """What decorators, types and "use server" say about the parameters."""
        values, reader = self.values[path], self.reader
        marks = [reader.read(d, Frame(path)) for d in body.decorators]
        names = RIGHTS_WORDS.sub(" ", " ".join(self.called(m) for m in marks))
        plain = [dotted(m) for m in marks]
        python = values.language == weakness_code.PYTHON
        owner = values.classes.get(body.owner) if body.owner else None
        if owner:
            names += " " + self.around(owner, path)
        context.admin = context.admin or bool(ADMIN.search(names))
        context.signed = context.signed or bool(SIGNED.search(names))
        routed = any(ROUTE_DECORATORS.fullmatch(p) for p in plain if p)
        for mark in marks if python else ():
            if (function := one(mark, Fun)) is not None:
                signed, admin = self.lets_in(function)
                context.signed = context.signed or signed
                context.admin = context.admin or admin
        context.handler = context.handler or routed
        server = values.directive == "use server" and body.exported or body.server
        if body.exported and body.name in NEXT_HANDLERS | PAGE_DATA:
            context.framework = "next"
            context.handler = context.handler or body.name in PAGE_DATA
        if server:
            context.handler, context.framework = True, "next"
        for position, (name, kind) in enumerate(body.parameters):
            key = path, body.number, position
            line = body.line
            if server:
                if name in ("prevState", "_prevState", "previousState", "_"):
                    continue
                form = kind == "FormData" or "form" in name.lower()
                frame.given[key] = In("body", path, line, label=name, form=form)
            elif python and routed and kind and "." not in (name,):
                self.typed(path, frame, key, name, kind, body, line)
            elif name in body.marks:
                self.marked(path, frame, key, name, kind, body, line, owner)
        if python and routed:
            context.framework = self.python_framework(path)
            context.shown = self.response_model(path, body, marks)
            for default in body.defaults.values():
                text = self.called(reader.read(default, Frame(path)))
                context.admin = context.admin or bool(ADMIN.search(text))
                context.signed = (
                    context.signed or "current user" in text or "auth" in text
                )
            for key, given in frame.given.items():
                if key[:2] == (path, body.number) and isinstance(given, Session):
                    context.signed = True
                    context.admin = context.admin or given.name == "admin"

    def around(self, owner, path):
        """The words in the decorators, permissions and mixins of a class."""
        reader = self.reader
        found = [self.called(reader.read(d, Frame(path))) for d in owner.decorators]
        permissions = owner.fields.get("permission_classes")
        if isinstance(permissions, tuple):
            found.append(self.called(reader.read(permissions, Frame(path))))
        found.append(
            words(" ".join(b for b in owner.bases if "Mixin" in b or "Admin" in b))
        )
        return RIGHTS_WORDS.sub(" ", " ".join(found))

    def permitted(self, owner, path):
        """(only for administrators, only after a sign-in)"""
        names = self.around(owner, path)
        return bool(ADMIN.search(names)), bool(SIGNED.search(names))

    @staticmethod
    def never_shown(name):
        return bool(NEVER_SHOWN.fullmatch(words(name)))

    def python_framework(self, path):
        for name in ("fastapi", "flask", "django", "rest_framework"):
            module = self.project.names.modules.get(path)
            if (
                module is not None
                and name in repr(getattr(module, "imported", ""))[:20000]
            ):
                return "django" if name == "rest_framework" else name
        return None

    def response_model(self, path, body, marks):
        """The names that response_model=... or the return type lets out in FastAPI."""
        given = [
            m.named["response_model"]
            for m in marks
            if isinstance(m, Res) and "response_model" in m.named
        ]
        if given:
            if given[0] is None or not isinstance(given[0], Lit):
                found = [
                    i
                    for i in leaves(given[0])
                    if hasattr(i, "kind") or isinstance(i, Kept)
                ]
                found = found or [None]
            else:
                return None
        elif body.returns and body.returns.rpartition(".")[2] not in PLAIN_RETURNS:
            found = [self.reader.class_named(body.returns, path)]
            if found[0] is None:
                return None
        else:
            return None
        shown = {}
        for item in found:
            if item is None:
                return UNKNOWN_SCHEMA
            shape = (
                item.model.fields
                if isinstance(item, Kept)
                else self.reader.class_shape(item)
            )
            shown.update(dict.fromkeys(shape))
        return shown

    def typed(self, path, frame, key, name, kind, body, line):
        """A FastAPI parameter. A class with fields is a schema for the body."""
        target = self.project.resolve(path, kind)
        where = self.values.get(target.path) if target and target.path else None
        if where is not None and target.name in where.aliases:
            text = self.called(
                self.reader.read(where.aliases[target.name][1], Frame(target.path))
            )
            self.depends(text, frame, key)
            return
        last = kind.rpartition(".")[2]
        if last == "UploadFile":
            frame.given[key] = In("file", path, line, label=name)
            return
        if last in ("dict", "Dict", "Any"):
            frame.given[key] = In("body", path, line, label=name)
            return
        found = self.reader.class_named(kind, path)
        if isinstance(found, Kept):
            shape = dict.fromkeys(found.model.fields)
        elif found is not None and hasattr(found, "kind"):
            position = key[2]
            default = body.defaults.get(position)
            text = dotted(self.reader.read(default, Frame(path))) if default else ""
            if text.endswith(("Depends", "Security")):
                if SIGNED.search(
                    words(self.called(self.reader.read(default, Frame(path))))
                ):
                    frame.given[key] = Session()
                return
            shape = self.reader.class_shape(found)
        elif last in ("str", "int", "float", "bool") and key[2] not in body.defaults:
            frame.given[key] = In("query", path, line, (name,))
            return
        else:
            return
        default = body.defaults.get(key[2])
        if default and default[0] == "call" and "Depends" in str(default[1])[:200]:
            self.depends(
                self.called(self.reader.read(default, Frame(path))), frame, key, found
            )
            return
        frame.given[key] = In("body", path, line, label=name, allow=shape)

    def depends(self, text, frame, key, found=None):
        """user: User = Depends(current_user)"""
        if SIGNED.search(text) or "current" in text:
            rec = None
            if isinstance(found, Kept):
                rec = Rec(found.model, key[0], self.values[key[0]].bodies[key[1]].line)
            frame.given[key] = Session("admin" if ADMIN.search(text) else "", rec)

    def marked(self, path, frame, key, name, kind, body, line, owner):
        """@Body() dto: CreateUserDto in NestJS"""
        for mark in body.marks[name]:
            mark = self.reader.read(mark, Frame(path))
            label = (dotted(mark) or "").rpartition(".")[2]
            args = mark.args if isinstance(mark, Res) else ()
            inner = args[0].value if args and isinstance(args[0], Lit) else None
            kinds = {
                "Body": "body",
                "Query": "query",
                "Param": "path",
                "UploadedFile": "file",
            }
            if label in kinds:
                allow = None
                found = self.reader.class_named(kind, path) if kind else None
                if found is not None and hasattr(found, "kind"):
                    allow = self.reader.class_shape(found) or None
                steps = (inner,) if isinstance(inner, str) else ()
                frame.given[key] = In(
                    kinds[label],
                    path,
                    line,
                    steps,
                    allow,
                    label=name,
                    loose=allow is not None and not self.filters,
                )

    def walk(self, path, body, frame, context, depth):
        """Look at everything a function does, and go into the functions it calls."""
        self.walks += 1
        if self.walks > MAX_WALKS:
            return
        read = self.reader.read
        gates, fixed = [], []  # guards behind which only some people or values are
        for does in body.does:
            here = context
            if not context.admin and (
                any(self.proves(read(t, frame), holds) for t, holds in does.guards)
                or any(within_guards(g, does.guards) for g in gates)
            ):
                here = here.but(admin=True)
            names = {name for g, name in fixed if within_guards(g, does.guards)}
            if names:
                here = here.but(before=here.before | names)
            if does.kind == "call":
                if not context.signed and isinstance(read(does.value, frame), Session):
                    context = context.but(signed=True)
                    here = here.but(signed=True)
                if self.gate(does, frame):
                    gates.append(does.guards)
                if name := self.form_field(does, frame):
                    fixed.append((does.guards, name))
                self.look(path, body, does, frame, here, depth)
            elif does.kind == "set":
                self.set_field(path, does, frame, here)
            elif does.kind == "return" and here.handler and depth == 0:
                value = read(does.value, frame)
                if not self.answers(value):
                    self.returned(value, path, does.line, here, "return")

    @staticmethod
    def answers(value):
        """Whether the value is the result of a call that was already looked at."""
        text = dotted(value) if isinstance(value, Res) else ""
        return text.endswith((".json", ".send")) or text in ("res", "reply")

    def form_field(self, does, frame):
        """userId in formData.set("userId", session.user.id)"""
        what, args = does.value[1], does.value[2]
        if not what or what[0] != "attr" or what[2] != "set" or len(args) != 2:
            return None
        if not args[0] or args[0][0] != "lit":
            return None
        if one(self.reader.read(what[1], frame), In) is None:
            return None
        return None if self.sent(self.reader.read(args[1], frame)) else str(args[0][1])

    def gate(self, does, frame):
        """requireAdmin(user), which leaves the function for everybody else."""
        value = self.reader.read(does.value[1], frame)
        if isinstance(value, Fun):
            # ensurePermission.execute(...) of the class EnsurePermission
            text = words(f"{value.body.owner or ''} {value.body.name}")
            if not GATE.match(text):
                text = words(value.body.name)
        else:
            text = words(dotted(value) or "")
        if GATE.match(text) and ADMIN.search(text):
            return True
        return text.endswith(("check permission", "check permissions", "authorize"))

    def proves(self, meaning, holds, level=0):
        """Whether only somebody with special rights comes behind a test.

        The role has to be the one of the signed-in user and not what a visitor sent.
        holds says which way the test went.
        """
        if level > 8 or meaning is None:
            return False
        if isinstance(meaning, Test):
            mark, items = meaning.operator, meaning.items
            if mark == "not":
                return self.proves(items[0], not holds, level + 1)
            if mark in ("and", "or", "??"):
                every = holds != (mark == "and")
                found = (self.proves(i, holds, level + 1) for i in items)
                return all(found) if every else any(found)
            if mark in ("==", "!=", "is", "is not", "in", "not in"):
                equal = holds == (mark in ("==", "is", "in"))
                return any(
                    self.has_right(a, b, equal)
                    for a, b in zip(items, items[1:], strict=False)
                )
            return any(self.role_name(i) for i in items)
        if isinstance(meaning, Many):
            return any(self.proves(i, holds, level + 1) for i in meaning.items)
        if isinstance(meaning, Res):
            what = meaning.what
            name = words(dotted(what).rpartition(".")[2]) if what else ""
            if ADMIN.search(name):
                asks = name.split()[0] in ("is", "has", "can", "may")
                return holds if asks else True
            if name in ("includes", "has", "contains", "some") and isinstance(what, Of):
                return any(
                    self.has_right(a, what.base, holds)
                    or self.has_right(what.base, a, holds)
                    for a in meaning.args
                )
            return holds and any(self.role_name(a) for a in meaning.args)
        return holds and self.role_name(meaning, True)

    @staticmethod
    def role_name(meaning, alone=False):
        """user.isAdmin, and unless it stands alone also user.role."""
        if isinstance(meaning, Many) and meaning.kind == "any":
            return all(Judge.role_name(item, alone) for item in meaning.items)
        if isinstance(meaning, FieldOf):
            if protects(meaning.name, meaning.rec.model.name) != ROLE:
                return False
        elif not isinstance(meaning, (Of, Session)):
            return False
        elif not ADMIN.search(words(meaning.name)):
            return False
        return not alone or not re.fullmatch(
            r"(?:.* )?(?:roles?|permissions?)", words(meaning.name)
        )

    def has_right(self, role, other, equal):
        """role == "admin", "admin" in roles or role in ("admin", "owner")"""
        if not self.role_name(role):
            role, other = other, role
        values = [i.value for i in leaves(other) if isinstance(i, Lit)]
        values = [v for v in values if v is not None]
        if not self.role_name(role):
            # The name says nothing, but the value it is compared with does.
            if role is None or isinstance(role, Lit) or self.sent(role) or not values:
                return False
            texts = [v for v in values if isinstance(v, str)]
            return equal and bool(texts) and all(map(ADMIN_VALUE.fullmatch, texts))
        if isinstance(other, Lit) and other.value is None:
            return False
        if values and isinstance(values[0], bool):
            return equal == values[0]
        if not values and isinstance(other, (Of, Lib)):
            last = (dotted(other) or "").rpartition(".")[2]
            values = [last] if last.isupper() else []
        if values and not any(ADMIN_VALUE.fullmatch(str(v)) for v in values):
            return not equal  # Everybody but an ordinary user
        return equal

    def look(self, path, body, does, frame, context, depth):
        """One call: is it an end, and which functions does it run?"""
        reader = self.reader
        what = reader.read(does.value[1], frame)
        args, spread = [], None
        for arg in does.value[2]:
            value = reader.read(arg, frame)
            if arg and arg[0] == "spread":
                spread = value
            args.append(value)
        named = {name: reader.read(v, frame) for name, v in does.value[3]}
        if spread is not None:
            named[None] = spread
        call = Res(what, tuple(args), named, path, does.line)
        text = dotted(what) or ""
        guards = [(reader.read(t, frame), holds) for t, holds in does.guards]
        guards += context.guards
        self.payment(call, text, guards, context)
        # globalThis.prisma ?? new PrismaClient() is one of two, and either may store.
        several = isinstance(what, Many) and what.kind == "any"
        for one_of in what.items[:6] if several else (what,):
            self.stores(replace(call, what=one_of), one_of, guards, context)
        self.log(call, text, path, body, does.line, context)
        self.answer(call, what, text, path, does.line, context)
        self.uploads.look(call, what, text, guards, context)
        if isinstance(what, Cls) and "Meta" in what.kind.fields:
            self.forms.used(call, what, context)
        self.into(call, what, text, context.but(guards=tuple(guards[:40])), depth)

    def into(self, call, what, text, context, depth):
        if depth >= MAX_DEPTH:
            return
        for function in what.items if isinstance(what, Many) else (what,):
            if isinstance(function, Fun) and self.matters(call):
                self.enter(function, call.args, call.named, call, context, depth)
        if isinstance(what, In) and what.base is not None and what.path:
            what = Of(what.base, what.path[-1])  # Object.keys(body).forEach
        base = what.base if isinstance(what, Of) else None
        name = what.name if isinstance(what, Of) else ""
        inside = [a for a in call.args if isinstance(a, Fun)]
        for arg in call.args:
            if isinstance(arg, Obj):
                inside += [
                    v for k, v in arg.pairs if k == "handler" and isinstance(v, Fun)
                ]
        wrapped = self.values[call.file].language != weakness_code.PYTHON
        for function in inside if wrapped else ():
            given, around = (), context
            if name in ("map", "forEach", "filter", "some", "every", "find", "flatMap"):
                given = (self.reader.item(base),)
                around = context.but(handler=False)
            elif name == "then":
                given = (base,)
                around = context.but(handler=False)
            elif name in ("mutation", "query", "action", "handler", "subscription"):
                given, around = self.procedure(base, name, call, context)
            else:
                registered = self.handlers.get((function.file, function.body.number))
                if registered is None and name in ROUTE_CALLS and len(call.args) > 1:
                    continue  # The handler inside a wrapper is looked at where it stands.
                if registered is not None:
                    outer = self.files.get(call.file, Context())
                    around = registered.but(
                        steps=(),
                        entry=(function.file, function.body.number),
                        admin=registered.admin or outer.admin or context.admin,
                        signed=registered.signed or outer.signed,
                        label=f"{call.file} {registered.label}",
                    )
            self.enter(function, given, {}, call, around, depth)

    def procedure(self, base, name, call, context):
        """What tRPC and similar libraries hand to a procedure."""
        root, parts = chain(base)
        label = words(dotted(base) or "")
        shape = None
        for step, args, _ in parts:
            if not step and isinstance(root, Lib):
                step = root.name.rpartition(".")[2]
            if step in ("input", "schema", "inputSchema", "validator") and args:
                shape = self.reader.shape(args[0]) or UNKNOWN_SCHEMA
            if step == "use" and args and self.stops_strangers(args[0]):
                context = context.but(signed=True)
        around = context.but(
            admin=context.admin or bool(ADMIN.search(label)),
            signed=context.signed or bool(SIGNED.search(label)),
            handler=True,
            framework="trpc" if name != "action" else "next",
        )
        whole = In("body", call.file, call.line, allow=shape, label="input")
        pairs = (("input", whole), ("parsedInput", whole), ("data", whole))
        first = Obj((*pairs, ("ctx", Lib("trpc.ctx")), ("context", Lib("trpc.ctx"))))
        return (first,) if shape is not None else (), around

    @staticmethod
    def stops_strangers(meaning):
        """use(({ctx, next}) => { if (!ctx.user) throw ...; return next(...) })

        Every way on to next has to come after a test or a check, so that a function
        that only counts the users who are signed in does not stop the others.
        """
        if isinstance(meaning, Res) and meaning.args:
            meaning = meaning.args[0]  # t.middleware(...)
        if not isinstance(meaning, Fun):
            return False
        calls = [does for does in meaning.body.does if does.kind == "call"]
        goes_on = [
            does.guards for does in calls if dotted_value(does.value[1]) == "next"
        ]
        checks = [
            does.guards
            for does in calls
            if RIGHTS_CHECK.search(words(" ".join(strings([does.value[1]]))))
        ]
        return bool(goes_on) and all(
            any(somebody(test, holds) for test, holds in guards)
            or any(within_guards(check, guards) for check in checks)
            for guards in goes_on
        )

    def matters(self, call):
        """Whether anything goes into a function that could end badly there."""
        given = [*call.args, *call.named.values()]
        for value in leaves(several("list", given), 60):
            if isinstance(value, (In, Rec, FieldOf, Fun)):
                return True
            if isinstance(value, Par) and value.name.lower() in (
                "req",
                "request",
                "c",
                "ctx",
            ):
                return True
        return False

    def enter(self, function, args, named, call, context, depth):
        body = function.body
        key = (
            function.file,
            body.number,
            tuple(map(self.sign, args)),
            context.admin,
            context.handler,
            context.before,
        )
        mark = (*key, call.file, call.line)
        if mark in self.seen:
            return
        self.seen.add(mark)
        frame = self.reader.enter(function, args, named)
        steps = context.steps
        if body.name and len(steps) < 6:
            steps = (*steps, Step(call.file, call.line, "Passed to another function"))
        callback = not body.name
        inner = context.but(steps=steps, handler=context.handler and callback)
        self.walk(
            function.file,
            body,
            frame,
            inner,
            0 if callback and inner.handler and depth == 0 else depth + 1,
        )

    @staticmethod
    def mentioned(expressions, pattern):
        return any(pattern.search(text) for text in strings(expressions))

    def sign(self, meaning):
        """A short form that is equal for equal values."""
        if isinstance(meaning, In):
            return meaning.kind, meaning.path, meaning.file, meaning.line
        if isinstance(meaning, Rec):
            return meaning.model.name, meaning.line
        return type(meaning).__name__, id(meaning)

    # Results

    def signed(self, context):
        return context.signed or context.entry in self.reader.signed

    def add(self, rule, path, line, certainty, what, api, context, **more):
        origin, group = more.pop("origin", None), more.pop("group", None)
        steps = []
        if origin is not None:
            steps.append(
                Step(
                    origin.file,
                    max(1, origin.line),
                    INPUTS.get(origin.kind, INPUTS["body"]),
                )
            )
        steps += context.steps
        end = more.pop("end", None)
        if end:
            steps.append(Step(path, max(1, line), end))
        steps += more.pop("also", ())
        facts = [
            f
            for f, on in (
                ("needs-admin", context.admin),
                ("needs-sign-in", self.signed(context)),
            )
            if on
        ]
        subject = more.pop("subject", None)
        if certainty == FOUND and (rule == "client-decides" or context.admin):
            certainty = CHECK
            more["question"] = more.get("question") or OTHERS_QUESTION
        found = Weakness(
            rule,
            path,
            max(1, line),
            certainty,
            what,
            api,
            steps=tuple(steps[:12]),
            framework=context.framework,
            facts=tuple(facts[:1]),
            subject=subject[:120] if subject else None,
            key=(subject or "")[:120],
            **more,
        )
        key = rule, path, line, what, group
        old = self.found.get(key)
        if old is None or old.certainty == CHECK and certainty == FOUND:
            self.found[key] = found

    # client-decides

    def payment(self, call, text, guards, context):
        names = words(text.replace(".", " ")).replace(" ", "")
        parts = tuple(p.lower() for p in text.split("."))
        for ending, rest, api in PAYMENTS:
            if parts[-len(ending) :] != ending:
                continue
            if rest and not re.search(rest, names):
                continue
            given = [*call.args, Obj(tuple((k, v) for k, v in call.named.items()))]
            for value in self.amounts(given):
                self.amount(value, call, api, guards, context)
            return

    def amounts(self, given):
        """The values of amount and unit_amount, however deep they stand."""
        waiting, found, steps = [*given], [], 0
        while waiting and steps < 400:
            steps += 1
            item = waiting.pop()
            if isinstance(item, Many):
                waiting += item.items
            elif isinstance(item, Obj):
                for key, value in item.pairs:
                    if key in AMOUNTS and not isinstance(value, Obj):
                        found.append(value)
                    elif key != "metadata":
                        waiting.append(value)
        return found

    def amount(self, value, call, api, guards, context):
        parts = leaves(value)
        sent = [p for p in parts if isinstance(p, In)]
        if not sent:
            return
        known = [p for p in parts if isinstance(p, (Rec, FieldOf))]
        prices = [p for p in sent if PRICE.fullmatch(words(p.last))]
        prices = prices or [
            p for p in sent if not COUNT.fullmatch(words(p.last)) and not known
        ]
        if not prices or FREE.search(context.label) or FREE.search(prices[0].last):
            return
        first = prices[0]
        if self.held(first, guards):
            return
        self.add(
            "client-decides",
            call.file,
            call.line,
            CHECK,
            PAYS,
            api,
            context,
            origin=first,
            end="Used as the amount of a payment",
            question=PAYS_QUESTION,
            subject=first.last or None,
            cwe=602,
        )

    def stores(self, call, what, guards, context):
        """Records that this call creates or changes."""
        if isinstance(what, Kept):
            pairs = [(k, v) for k, v in call.named.items()]
            data = Obj(tuple(pairs)) if pairs else call.args[0] if call.args else None
            source = what.model.source
            if data is not None:
                self.written(
                    what.model,
                    (data,),
                    "create",
                    f"{source}.create",
                    call,
                    guards,
                    context,
                )
            return
        text = dotted(what) if not isinstance(what, Fun) else ""
        last = text.rpartition(".")[2]
        if last == "setattr" or text in (
            "Object.assign",
            "_.extend",
            "_.merge",
            "_.assign",
        ):
            self.merged(call, guards, context)
            return
        write = self.reader.written(call, call.file, call.line)
        if isinstance(what, Session) and what.name == "sqlmodel_update":
            if call.args and (record := self.person(call, what)):
                api = "sqlmodel.update"
                data = call.args[:1]
                self.written(record.model, data, "update", api, call, guards, context)
        elif write is not None and write.model is not None:
            self.written(
                write.model, write.data, write.op, write.api, call, guards, context
            )
        elif isinstance(what, Of) and (
            last in ("update", "set", "sqlmodel_update")
            and (record := one(what.base, Rec))
        ):
            data = call.args[0] if call.args else Obj(tuple(call.named.items()))
            api = f"{record.model.source}.{last}"
            self.written(record.model, (data,), "update", api, call, guards, context)

    def merged(self, call, guards, context):
        """Object.assign(user, req.body), and setattr(user, key, value) in a loop."""
        if not call.args:
            return
        record = one(call.args[0], Rec)
        if record is None and len(call.args) == 3 and one(call.args[0], Session):
            record = self.person(call, one(call.args[0], Session))
        if record is None:
            return
        if len(call.args) == 3 and not isinstance(call.args[1], Lit):
            _, name, value = call.args
            self.by_name(record.model, name, value, "setattr", call, guards, context)
        elif len(call.args) == 3:
            data = Obj(((str(call.args[1].value), call.args[2]),))
            self.written(
                record.model, (data,), "update", "setattr", call, guards, context
            )
        else:
            data = Obj(tuple((None, a) for a in call.args[1:]))
            self.written(
                record.model, (data,), "update", "Object.assign", call, guards, context
            )

    def person(self, call, session):
        """The stored record of the signed-in user, if only one model can be meant."""
        if session.rec is not None:
            return session.rec
        if self.values[call.file].language != weakness_code.PYTHON:
            return None
        some = [m for m in self.models.all if m.source in ("sqlalchemy", "django")]
        some = [m for m in some if person(m)]
        return Rec(some[0], call.file, call.line) if len(some) == 1 else None

    def by_name(self, model, name, value, api, call, guards, context):
        """user[name] = body[name]: the visitor names the field that is changed."""
        for item in leaves(name):
            if isinstance(item, Lit) and isinstance(item.value, str):
                data = Obj(((item.value, value),))
                self.written(model, (data,), "update", api, call, guards, context)
        sent = next(
            (i for i in leaves(name) if isinstance(i, In) and "[]" in i.path[-2:]), None
        )
        if sent is None:
            return
        allowed, denied = set(), set()
        pair = (
            replace(sent, path=(*sent.path[:-1], "0")) if sent.path[-1] == "1" else sent
        )
        for test, holds in guards:
            if self.compared(test, holds, pair, allowed, denied):
                return
        whole = whole_of(sent)
        if allowed:
            whole = replace(
                whole, allow=self.reader.both(whole.allow, dict.fromkeys(allowed))
            )
        whole = replace(whole, drop=whole.drop | denied)
        self.written(
            model, (Obj(((None, whole),)),), "update", api, call, guards, context
        )

    def set_field(self, path, does, frame, context):
        """user.role = req.body.role"""
        base = self.reader.read(does.value, frame)
        record = one(base, Rec)
        if record is None and isinstance(base, Obj):
            record = next((r for _, v in base.pairs if (r := one(v, Rec))), None)
        call = Res(None, (), {}, path, does.line)
        session = one(base, Session)
        if record is None and session is not None and session.name in ("", "admin"):
            record = self.person(call, session)  # current_user.is_admin = ...
        if record is None or not does.name:
            return
        value = self.reader.read(does.new, frame)
        guards = [(self.reader.read(t, frame), holds) for t, holds in does.guards]
        guards += context.guards
        if does.name == "*":
            api = f"{record.model.source}.save"
            key = self.reader.read(does.key, frame)
            self.by_name(record.model, key, value, api, call, guards, context)
            return
        data = Obj(((does.name, value),))
        api = f"{record.model.source}.save"
        self.written(record.model, (data,), "update", api, call, guards, context)

    def flat(self, data):
        """({field: value}, [whole inputs]) of what is written. Later entries win."""
        fields, wholes = {}, []
        waiting = [(None, data)]
        while waiting:
            key, value = waiting.pop(0)
            if key == "*":
                continue
            if key is not None:
                fields[key] = value
                wholes = [(w, taken | {key}) for w, taken in wholes]
                continue
            if isinstance(value, Obj):
                waiting = [*value.pairs, *waiting]
            elif isinstance(value, In):
                wholes.append((value, frozenset()))
            elif isinstance(value, Inst) and isinstance(value.given, Obj):
                waiting = [*value.given.pairs, *waiting]
            elif isinstance(value, Many) and value.kind in ("any", "list"):
                waiting = [*((None, i) for i in value.items), *waiting]
        return fields, wholes

    def written(self, model, data, op, api, call, guards, context):
        if model is None or context.admin:
            return
        for part in data:
            fields, wholes = self.flat(part)
            for whole, taken in wholes:
                self.whole(model, whole, taken, op, api, call, guards, context, fields)
            for name, value in fields.items():
                self.one_field(
                    model, name, value, op, api, call, guards, context, fields
                )

    def whole(self, model, whole, taken, op, api, call, guards, context, fields):
        """{...req.body}: every protected field that the visitor could add."""
        if whole.kind not in ("body", "query"):
            return
        last = whole.path[-1] if whole.path else ""
        if last and last not in (
            "[]",
            "data",
            "body",
            "formData",
            "values",
            "payload",
            "input",
        ):
            if weakness_models.simple(last) or protects(last) not in (None, OWNER):
                return
        reasons, passed = {}, []
        for entry in model.fields.values():
            name = entry.name
            if name in taken or name in whole.drop or name in context.before:
                continue
            if not whole.allows(name):
                if not whole.loose or entry.protected not in (ROLE, PLAN, STATE):
                    continue
                if not self.kept_out(whole, name, guards):
                    passed.append(name)
                continue
            if context.schema is not None and name not in context.schema:
                continue
            why = entry.protected
            if why == ROLE and self.asked_of_others(model, name):
                continue
            if why in (ROLE, PLAN, STATE, MONEY, OWNER) and not self.kept_out(
                whole, name, guards
            ):
                reasons.setdefault(why, []).append(name)
            elif (
                why == SECRET and op == "update" and NEVER_SHOWN.fullmatch(words(name))
            ):
                reasons.setdefault(why, []).append(name)
        if not self.shop(model):
            reasons.pop(MONEY, None)
        strong = [n for why in (ROLE, PLAN) for n in reasons.get(why, ())]
        if MONEY in reasons and SHOPS.fullmatch(words(model.name)):
            strong += reasons[MONEY]
        strong += [n for n in reasons.get(STATE, ()) if n != "status"]
        typed = not strong and passed and context.schema is None
        named = isinstance(whole.allow, dict) or context.schema is not None
        loose = context.checked and context.schema is None
        if strong and whole.allow != UNKNOWN_SCHEMA and not loose:
            what, question = WHOLE, WHOLE_QUESTION
            if context.open:
                question = OPEN_QUESTION
        elif typed and not context.checked:
            what, question, strong = WHOLE_TYPED, TYPED_QUESTION, passed
        elif strong or reasons.get(OWNER) and not named:
            if whole.allow == UNKNOWN_SCHEMA or loose:
                return
            what, question = WHOLE, WHOLE_QUESTION
            if not strong and op == "update":
                # Who may change a record can give it away, but not to a workspace
                # of others. Supabase often holds that back in the database.
                strong = [n for n in reasons[OWNER] if TENANT.fullmatch(words(n))]
                question = TENANT_QUESTION
                if not strong or model.source in ("sql", "supabase"):
                    return
            strong = strong or reasons[OWNER]
        elif (
            not model.fields
            and not named
            and whole.allow is None
            and not context.checked
        ):
            what, question, strong = WHOLE_OPEN, WHOLE_QUESTION, []
        else:
            return
        names = ", ".join(sorted(strong)[:4])
        self.add(
            "client-decides",
            call.file,
            call.line,
            CHECK,
            what,
            api,
            context,
            origin=whole,
            end="Written to a stored record",
            question=question,
            subject=f"{model.name}: {names}" if names else model.name,
            cwe=915,
        )

    @staticmethod
    def asked_of_others(model, name):
        """The scopes of an access to another service are no rights in this app."""
        if words(name) not in ("scope", "scopes") or person(model):
            return False
        return any(OUTSIDE.fullmatch(words(field)) for field in model.fields)

    def shop(self, model):
        """Whether prices of this record can be looked up in another one."""
        return bool(SHOPS.fullmatch(words(model.name))) and self.priced

    @staticmethod
    def settled(model, fields):
        """An order that is written as paid, in an app whose prices are not to be seen."""
        return bool(SHOPS.fullmatch(words(model.name))) and any(
            isinstance(i, Lit) and SETTLED.fullmatch(words(str(i.value)))
            for name, value in fields.items()
            if "status" in words(name) or "state" in words(name)
            for i in leaves(value)
        )

    def kept_out(self, whole, name, guards):
        inner = In(whole.kind, whole.file, whole.line, (*whole.path, name))
        return self.held(inner, guards)

    def one_field(self, model, name, value, op, api, call, guards, context, fields):
        """role: req.body.role"""
        entry = model.find(name)
        why = entry.protected if entry else protects(name, model.name)
        settled = why == MONEY and not self.shop(model) and self.settled(model, fields)
        if why not in WHAT or why == MONEY and not self.shop(model) and not settled:
            return
        if why == STATE and words(name) == "status":
            return
        parts = leaves(value)
        sent = [p for p in parts if isinstance(p, In) and p.kind in ("body", "query")]
        if not sent or any(isinstance(p, (Session, FieldOf, Rec)) for p in parts):
            return
        if why == MONEY:
            sent = [
                p for p in sent if PRICE.fullmatch(words(p.last)) or len(parts) == 1
            ]
            if FREE.search(context.label):
                return
        if why in (ROLE, STATE, PLAN, OWNER) and any(
            isinstance(p, Many) for p in parts
        ):
            return
        sent = [p for p in sent if not self.held(p, guards)]
        sent = [p for p in sent if not self.server_set(p, context)]
        if not sent:
            return
        first = sent[0]
        text = words(name)
        if (
            context.schema is not None
            and first.path[-1:]
            and first.path[-1] in context.schema
        ):
            first = self.limited(first, context.schema[first.path[-1]])
        if why == ROLE:
            if text in ("scope", "scopes") and not person(model):
                return  # What a key may do is chosen by the person whose key it is.
            allowed = self.allowed(first)
            if allowed is not None and not any(
                ADMIN_VALUE.fullmatch(v) for v in allowed
            ):
                return
        elif why == PLAN:
            if self.allowed(first) is not None or op == "create" and not person(model):
                return
            if text.startswith("stripe") and self.from_payment(fields):
                return
        elif why == OWNER:
            if op != "create" or not re.fullmatch(
                r"(?:user|owner|author|creator|customer|buyer|created by)(?: (?:id|uid))?",
                text,
            ):
                return
            if words(first.last) in ("email", "name"):
                return
            if any(isinstance(i, Session) for v in fields.values() for i in leaves(v)):
                return  # The other person of a pair, such as somebody to follow
        elif why == STATE:
            if words(first.last) != text and not text.startswith(("is ", "payment")):
                return
        self.add(
            "client-decides",
            call.file,
            call.line,
            CHECK,
            WHAT[why],
            api,
            context,
            origin=first,
            end="Written to a stored record",
            question=QUESTIONS[why],
            subject=f"{model.name}.{name}",
            cwe=602 if why == MONEY else 915,
        )

    @staticmethod
    def limited(sent, values):
        return replace(sent, allow=values) if isinstance(values, tuple) else sent

    @staticmethod
    def from_payment(fields):
        return any("stripe" in (dotted(v) or "").lower() for v in fields.values())

    @staticmethod
    def server_set(sent, context):
        """Middleware such as req.body.userId = token.id wrote this name itself."""
        return bool(sent.path) and sent.path[0] in context.before

    @staticmethod
    def allowed(sent):
        values, base = sent.allow, sent.base
        if values is None and base is not None and isinstance(base.allow, dict):
            values = base.allow.get(sent.last)  # schema.parse(body).permission
        return values if isinstance(values, tuple) else None

    # Was the value compared with something first?

    def held(self, sent, guards):
        """Whether a test in front of this place keeps bad values out."""
        allowed, denied = set(), set()
        for test, holds in guards:
            if self.compared(test, holds, sent, allowed, denied):
                return True
        if allowed:
            return not any(ADMIN_VALUE.fullmatch(v) for v in allowed)
        return any(ADMIN_VALUE.fullmatch(v) for v in denied)

    def same(self, meaning, sent):
        for item in leaves(meaning, 20):
            if (
                isinstance(item, In)
                and item.kind == sent.kind
                and item.path == sent.path
            ):
                return True
        return False

    def compared(self, test, holds, sent, allowed, denied, level=0):
        """True if sent was compared with something the server knows."""
        if test is None or level > 10:
            return False
        if isinstance(test, Many):
            if test.kind == "mix" and len(test.items) == 2:
                # amount > invoice.open: which way it goes is not in the tree
                left, right = test.items
                if self.same(right, sent):
                    left, right = right, left
                if self.same(left, sent) and self.known(right):
                    return True
            return any(
                self.compared(i, holds, sent, allowed, denied, level + 1)
                for i in test.items
            )
        if isinstance(test, Test):
            mark, items = test.operator, test.items
            if mark == "not":
                return self.compared(
                    items[0], not holds, sent, allowed, denied, level + 1
                )
            if mark in ("and", "or", "??"):
                return any(
                    self.compared(i, holds, sent, allowed, denied, level + 1)
                    for i in items
                )
            if len(items) != 2:
                return False
            left, right = items
            if not self.same(left, sent):
                left, right = right, left
            if not self.same(left, sent):
                return False
            if mark in ("in", "not in"):
                values = self.literals(right)
                if values is None:
                    return True
                (allowed if holds == (mark == "in") else denied).update(values)
                return False
            if mark in ("==", "!=", "is", "is not"):
                if isinstance(right, Lit):
                    if right.value not in (None, "", True, False, 0):
                        equal = holds == (mark in ("==", "is"))
                        (allowed if equal else denied).add(str(right.value))
                    return False
                name = dotted(right) or ""
                return (
                    right is not None
                    and name not in ("undefined", "NaN")
                    and not isinstance(right, In)
                )
            return mark in ("<", ">") and self.known(right)
        if isinstance(test, Res):
            given = [*test.args, *test.named.values()]
            what = test.what
            if not any(self.same(a, sent) or isinstance(a, Fun) for a in given):
                return False
            name = what.name if isinstance(what, (Of, Lib)) else ""
            if (
                name in ("every", "some")
                and isinstance(what, Of)
                and isinstance(given[0], Fun)
            ):
                inner = self.reader.apply(given[0], self.reader.item(what.base))
                return self.compared(inner, holds, sent, allowed, denied, level + 1)
            if name.rpartition(".")[2] in ("includes", "has", "contains", "indexOf"):
                values = self.literals(what.base) if isinstance(what, Of) else None
                if values is None:
                    return True
                (allowed if holds else denied).update(values)
                return False
            return not NO_CHECK.fullmatch(dotted(what) or "x")
        return False

    def known(self, meaning):
        """A value that comes from the server and is no fixed limit."""
        some = leaves(meaning)
        return (
            bool(some)
            and not all(isinstance(i, Lit) for i in some)
            and not any(isinstance(i, In) for i in some)
        )

    @staticmethod
    def literals(meaning):
        """The fixed texts of a list, a set or the keys of an object, or None."""
        if isinstance(meaning, Obj):
            return {k for k, _ in meaning.pairs if k} or None
        if isinstance(meaning, Res) and meaning.args:
            meaning = meaning.args[0]
        if not isinstance(meaning, Many) or meaning.kind == "mix":
            return None
        values = [i.value for i in leaves(meaning) if isinstance(i, Lit)]
        return {str(v) for v in values} if values else None

    # private-data-exposed

    def secrets(self, value, level=0):
        """[(record or None, names of private fields)] in an answer or a log entry."""
        if value is None or level > 8:
            return []
        if isinstance(value, Many):
            if value.kind == "mix" and len(value.items) == 1:
                return []  # !!user.password and typeof user are no secret.
            if value.kind == "mix" and level == 0:
                return [
                    s
                    for i in value.items
                    if isinstance(i, FieldOf)
                    for s in self.secrets(i, 1)
                ]
            found = [s for i in value.items for s in self.secrets(i, level + 1)]
            return self.as_replaced(value, found) if value.kind == "any" else found
        if isinstance(value, Obj):
            return self.of_object(value, level)
        if isinstance(value, Rec):
            return self.of_record(value, level)
        if isinstance(value, Session):
            if value.rec is not None and value.name in ("", "admin"):
                return self.of_record(value.rec, level)
            if not NEVER_SHOWN.fullmatch(words(value.name)):
                return []
            # current_user.password_hash
            some = [value.rec.model] if value.rec else filter(person, self.models.all)
            for model in some:
                entry = model.find(value.name)
                if entry and entry.protected == SECRET:
                    rec = value.rec or Rec(model, model.path, model.line)
                    return [(rec, [value.name], True)]
            return []
        if isinstance(value, FieldOf):
            entry = value.rec.model.find(value.name)
            if (
                entry
                and entry.protected == SECRET
                and NEVER_SHOWN.fullmatch(words(value.name))
            ):
                return [(value.rec, [value.name], True)]
        return []

    @staticmethod
    def as_replaced(value, found):
        """A name that another choice sets itself is hidden there, so it is unclear."""
        hidden = replaced(value) if found else ()
        some = []
        for rec, names, single in found:
            if there := [n for n in names if n in hidden]:
                some.append((replace(rec, drop=rec.drop | {"*"}), there, single))
            if left := [n for n in names if n not in hidden]:
                some.append((rec, left, single))
        return some

    def of_object(self, value, level):
        """Entries of an object. A later entry replaces one of a spread before it."""
        found, later = [], set()
        for key, inner in reversed(value.pairs):
            if key is None:
                some = self.secrets(inner, level + 1)
                found += [
                    (rec, left, single)
                    for rec, names, single in some
                    if (left := [n for n in names if n not in later])
                    and not any(inner_of(inner, name, rec) for name in later)
                ]
            elif key not in later:
                later.add(key)
                found += self.secrets(inner, level + 1)
        return found

    def of_record(self, rec, level):
        model, names = rec.model, []
        for entry in model.fields.values():
            name = entry.name
            if entry.protected != SECRET or name in rec.drop:
                continue
            if name in model.clean and not rec.plain:
                continue
            if rec.only is not None and name not in rec.only:
                continue
            if entry.hidden and not rec.made or entry.sealed and not rec.plain:
                continue
            names.append(name)
        found = [(rec, names, False)] if names else []
        for inner in rec.joined.values():
            found += self.secrets(inner, level + 1)
        return found

    def returned(self, value, path, line, context, api):
        """An answer to a visitor."""
        for rec, names, single in self.secrets(value):
            if context.shown == UNKNOWN_SCHEMA:
                continue
            if context.shown is not None and not single:
                names = [n for n in names if n in context.shown]
                if not names:
                    continue
            if api == "return":
                names = [n for n in names if n not in self.stripped]
            if not names:
                continue
            strong = [n for n in names if NEVER_SHOWN.fullmatch(words(n))]
            someone = person(rec.model)
            if not someone and single and self.signed(context):
                continue  # The password of a database, shown to its owner on purpose
            unclear = rec.made and (rec.model.source == "django" or not someone)
            # A hash of a long random token is of little use to anybody.
            unclear = unclear or "*" in rec.drop
            unclear = unclear or all(TOKEN_HASH.fullmatch(words(n)) for n in strong)
            if not strong and (single or not person(rec.model)):
                continue
            if strong and SIGN_IN.search(words(context.label)):
                # A sign-in or a refresh answers with the new token on purpose.
                if all(NEW_TOKEN.fullmatch(words(n)) for n in strong) and (
                    single or rec.only is not None
                ):
                    continue
            # Who runs a database or a mail server may be shown its password, and a
            # check in front of the route is not always seen.
            unclear = unclear or not someone or not proves_who(strong)
            # Said here and not at the end, so that all places make one question.
            unclear = unclear or context.admin or self.aside(path, line)
            unclear = unclear or api == "return" and self.only_inside(path, line)
            certainty = FOUND if strong and not unclear else CHECK
            shown = ", ".join(sorted(strong or names)[:4])
            here = context.but(
                steps=(
                    Step(rec.file, max(1, rec.line), "Record read or made"),
                    *context.steps,
                )
            )
            if certainty == CHECK:
                place = path, line, RETURNS_ONE if single else RETURNS, api
                same = self.shared.setdefault((rec.model.path, rec.model.name), {})
                old = same.get(place, (here, frozenset()))
                same[place] = old[0], old[1] | {*(strong or names)}
                continue
            self.add(
                "private-data-exposed",
                path,
                line,
                certainty,
                RETURNS_ONE if single else RETURNS,
                api,
                here,
                end="Returned to the visitor",
                subject=f"{rec.model.name}: {shown}",
                cwe=200,
            )

    def finish_shared(self):
        """One question for each kind of record, however many routes return it."""
        for (_, name), same in sorted(self.shared.items()):
            places = sorted(same)
            # One route can return several kinds. Another place says more, if there is one.
            used = {(entry.path, entry.line) for entry in self.found.values()}
            first = next((p for p in places if p[:2] not in used), places[0])
            path, line, what, api = first
            others = [
                p for p in dict.fromkeys(p[:2] for p in places) if p != (path, line)
            ]
            fields = sorted(frozenset().union(*(names for _, names in same.values())))
            more = "place" if len(others) == 1 else "places"
            self.add(
                "private-data-exposed",
                path,
                line,
                CHECK,
                what,
                api,
                same[first][0],
                end="Returned to the visitor",
                group=name,
                also=[
                    Step(p, max(1, at), "Returned here as well") for p, at in others[:6]
                ],
                question=RETURNS_QUESTION,
                subject=f"{name}: {', '.join(fields[:4])}",
                note=f"The same kind of record is returned in {len(others)} more {more}."
                if others
                else None,
                cwe=200,
            )

    def answer(self, call, what, text, path, line, context):
        """res.json(user), Response.json(user), c.json(user), JsonResponse(...)"""
        name = what.name if isinstance(what, Of) else ""
        last = text.rpartition(".")[2]
        if name in ("json", "send", "jsonp") and call.args:
            root, _ = chain(what)
            label = root.name.lower() if isinstance(root, (Par, Lib)) else ""
            if label in REPLIES or label in ("c", "ctx"):
                api = {"c": "hono.json", "ctx": "hono.json", "reply": "fastify.send"}
                self.returned(
                    call.args[0], path, line, context, api.get(label, f"express.{name}")
                )
            elif label.rpartition(".")[2] in (
                "NextResponse",
                "Response",
                "nextresponse",
                "response",
            ):
                self.returned(call.args[0], path, line, context, "next.Response.json")
        elif text.endswith(("NextResponse.json", "Response.json")) and call.args:
            self.returned(call.args[0], path, line, context, "next.Response.json")
        elif text in PAGE_ANSWERS and call.args:
            self.returned(call.args[0], path, line, context, "json")
        elif last in ("jsonify", "JsonResponse", "JSONResponse", "ORJSONResponse"):
            value = call.args[0] if call.args else Obj(tuple(call.named.items()))
            self.returned(value, path, line, context, f"python.{last}")

    def log(self, call, text, path, body, line, context):
        if not text or not LOGS.fullmatch(text):
            return
        if set(words(path.replace("/", " ")).split()) & {
            "seed",
            "seeds",
            "scripts",
            "seeder",
        }:
            return  # Run by hand, by those who know the data
        api = "console.log" if text.startswith("console") else "log"
        # Only what the function itself has in hand is sure to be what it writes.
        near = context.entry in (None, (path, body.number))
        for value in (*call.args, *(v for k, v in call.named.items() if k)):
            for rec, names, single in self.secrets(value):
                if path.endswith(".py") and not single and not rec.plain:
                    continue  # print(user) shows what __str__ gives, not the fields.
                strong = [n for n in names if NEVER_SHOWN.fullmatch(words(n))]
                if strong and "*" not in rec.drop:
                    shown = ", ".join(sorted(strong)[:4])
                    sure = near and person(rec.model) and proves_who(strong)
                    self.add(
                        "private-data-exposed",
                        path,
                        line,
                        FOUND if sure else CHECK,
                        LOGGED,
                        api,
                        context,
                        end="Written to the log",
                        question=None if sure else LOGGED_QUESTION,
                        subject=f"{rec.model.name}: {shown}",
                        cwe=532,
                    )
            items = printed(value)
            for item in items:
                if isinstance(item, In) and item.kind in ("body", "query"):
                    self.logged.append((item, path, line, api, context, near))
                elif isinstance(item, Res) and SIGNS.fullmatch(dotted(item) or ""):
                    self.add(
                        "private-data-exposed",
                        path,
                        line,
                        FOUND if near else CHECK,
                        LOGGED_NEW,
                        api,
                        context,
                        end="Written to the log",
                        question=None if near else LOGGED_QUESTION,
                        cwe=532,
                    )
                elif isinstance(item, Lib) and (match := ENV.fullmatch(item.name)):
                    if ENV_SECRET.fullmatch(match[1]) and not ENV_OPEN.fullmatch(
                        match[1]
                    ):
                        self.add(
                            "private-data-exposed",
                            path,
                            line,
                            CHECK,
                            LOGGED_KEY,
                            api,
                            context,
                            question=LOGGED_QUESTION,
                            end="Written to the log",
                            subject=match[1],
                            cwe=532,
                        )

    def span(self, entry):
        """The lines of the handler that a walk began with."""
        if entry is None or not entry[1]:
            return 0, -1
        body = self.values[entry[0]].bodies[entry[1]]
        return body.line, max((d.line for d in body.does), default=body.line)

    def finish_logs(self):
        """A logged body counts if its handler reads a password or token from it."""
        for sent, path, line, api, context, near in self.logged:
            last = words(sent.last) if sent.path else ""
            secret = protects(last) == SECRET if last else False
            if not secret and not sent.path:
                first, last_line = self.span(context.entry)
                secret = (
                    any(
                        (file, label) == (sent.file, sent.label)
                        and first <= line_ <= last_line
                        for file, line_, label in self.reader.touched
                    )
                    or isinstance(sent.allow, dict)
                    and any(
                        protects(n) == SECRET and sent.allows(n) for n in sent.allow
                    )
                )
            if secret:
                self.add(
                    "private-data-exposed",
                    path,
                    line,
                    CHECK,
                    LOGGED_SENT,
                    api,
                    context,
                    origin=sent,
                    question=LOGGED_QUESTION,
                    end="Written to the log",
                    cwe=532,
                )


def proves_who(names):
    """Whether one of the fields is a password, its hash or a token to sign in with."""
    return any(SIGNS_IN.fullmatch(words(n)) for n in names)


def printed(value, level=0):
    """What a value is made of, without what is only told as yes or no."""
    if isinstance(value, Many) and level < 20:
        if value.kind == "mix" and len(value.items) == 1:
            return []  # !!process.env.TOKEN
        return [i for item in value.items for i in printed(item, level + 1)][:200]
    return leaves(value)


def within_guards(some, more):
    """Whether everything that was tested for some was tested for more as well."""
    return all(any(g is o or g == o for o in more) for g in some)


def dotted_value(value):
    """The last name of an expression."""
    return value[2] if value and value[0] == "attr" else value and value[1]


def leaves_with_error(args):
    """Whether next(...) goes to what answers with an error and not to the handler."""
    first = args[0] if args else None
    if not first:
        return False
    return first[0] == "call" or bool(ERRORS.search(spelled(first)))


def somebody(test, holds, level=0):
    """Whether a test leaves only those who are signed in."""
    if not test or level > 8:
        return False
    if test[0] == "mix":
        return any(somebody(item, holds, level + 1) for item in test[1])
    if test[0] == "test":
        mark, items = test[1], test[2]
        if mark == "not":
            return somebody(items[0], not holds, level + 1)
        if mark in ("and", "or", "??"):
            found = [somebody(item, holds, level + 1) for item in items]
            return any(found) if holds == (mark == "and") else all(found)
        if mark in ("==", "!=", "is", "is not"):
            fixed = [i[1] for i in items if i and i[0] == "lit"]
            holds = holds == (mark in ("==", "is"))
            if not fixed or fixed[0] is False:
                return False
            # user !== null, or user.role === "admin", which nobody else can be
            there = holds != (fixed[0] is None)
            some = [i for i in items if i and i[0] != "lit"]
            return there and any(somebody(i, True, level + 1) for i in some)
        return False
    return holds and bool(strings([test]) & {"user", "session", "userId", "auth"})


# What a record has that keeps the access to another service.
OUTSIDE = re.compile(r"(?:.* )?(?:client (?:id|secret)|(?:access|refresh) token)")
ERRORS = re.compile(r"\b(?:e|ex|err|errors?|exception)\b")
TESTED = "a private name"
RIGHTS_CHECK = re.compile(
    r"\b(?:permissions?|authori[sz]e|require (?:user|auth|role))\b"
)


def strings(values):
    """All fixed texts and names in some expressions."""
    waiting, found = [*values], set()
    for _ in range(20_000):
        if not waiting:
            break
        item = waiting.pop()
        if isinstance(item, str):
            found.add(item)
        elif isinstance(item, tuple):
            waiting += item
    return found


def fixed_texts(values):
    """The fixed texts and the names of entries in all functions of one file."""
    waiting = [*values.names.values()]
    for body in values.bodies:
        for does in body.does:
            waiting += [does.value, does.new, does.key, *(t for t, _ in does.guards)]
    found = set()
    for _ in range(20_000):
        if not waiting:
            break
        item = waiting.pop()
        if isinstance(item, str):
            found.add(item)
        elif isinstance(item, tuple):
            waiting += item
            if len(item) == 3 and item[0] == "test" and item[1] in ("==", "!="):
                # key !== "password"
                sides = [i for i in item[2] if i and i[0] == "lit"]
                if any(protects(str(i[1])) == SECRET for i in sides):
                    found.add(TESTED)
    return found


def inner_of(spread, name, rec):
    """Whether rec is only in a spread record because of its entry name."""
    some = one(spread, Rec)
    return some is not None and any(
        isinstance(i, Rec) and i.joined is rec.joined  # which copies have in common
        for i in leaves(some.joined.get(name))
        if some.joined
    )


def replaced(value, level=0):
    """The names that an object or a choice sets to something else than a record has."""
    found = set()
    if isinstance(value, Many) and value.kind == "any" and level < 8:
        for item in value.items:
            found |= replaced(item, level + 1)
    elif isinstance(value, Obj) and level < 8:
        for name, inner in value.pairs:
            if name is None:
                found |= replaced(inner, level + 1)
            elif not any(isinstance(i, FieldOf) for i in leaves(inner)):
                found.add(name)
    return found


def spelled(value, level=0):
    """The words in the names of an expression, such as a middleware with arguments."""
    if not value or level > 8:
        return ""
    if value[0] == "name":
        return words(value[1])
    if value[0] == "attr":
        return f"{spelled(value[1], level + 1)} {words(value[2])}"
    if value[0] == "lit":
        return words(value[1]) if isinstance(value[1], str) else ""
    if value[0] == "call":
        parts = [value[1], *value[2]]
    elif value[0] in ("list", "any", "mix"):
        parts = value[1]
    else:
        return ""
    return " ".join(spelled(part, level + 1) for part in parts)


PLAIN_RETURNS = frozenset(
    ("dict", "Any", "Response", "None", "list", "str", "Dict", "JSONResponse")
)
PAGE_ANSWERS = frozenset(
    (
        "@remix-run/node.json",
        "@remix-run/node.defer",
        "@remix-run/cloudflare.json",
        "@sveltejs/kit.json",
    )
)
GATE = re.compile(
    r"(?:requires?|ensure|assert|check|verify|must|only|authorize|restrict|protect|enforce"
    r"|validate|guard|permissions?)\b"
)
INPUTS = {
    "body": "Input: body of the request",
    "query": "Input: address of the request",
    "path": "Input: address of the request",
    "file": "Input: uploaded file",
    "header": "Input: header of the request",
    "cookie": "Input: cookie of the request",
}
