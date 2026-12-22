"""Find fields that a visitor must not set, and private fields that a visitor gets.

client-decides: the price, role, plan, owner or a whole record comes from the request.
private-data-exposed: a password hash, a token or a whole record of a person is returned
or logged. unsafe-upload is in weakness_uploads and uses the same walk.

Every function of the project is followed from its own parameters. Nothing counts before
it is known to come from a request, so a function that nobody calls with input says
nothing. What this cannot see is not reported.
"""

import re
from dataclasses import dataclass, field, replace

from . import (
    crypto_python,
    weakness_code,
    weakness_forms,
    weakness_models,
    weakness_uploads,
    weakness_values,
)
from .weakness import CHECK, FOUND, Step, Weakness
from .weakness_meaning import (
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
from .weakness_models import MONEY, OWNER, PLAN, ROLE, SECRET, STATE, protects, words

NAME = "fields"
MAX_DEPTH = 6
MAX_WALKS = 40_000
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
    r"\b(?:auth|authenticated?|authentication|login|logged|signed|jwt|token|session|protect"
    r"|protected|verify user|current user|guard|require user|passport|clerk|bearer)\b"
)
VALIDATES = re.compile(r"\b(?:validat\w*|schema|celebrate|zod|joi|check schema|dto)\b")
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
LOGS = re.compile(
    r"(?:console\.(?:log|info|warn|error|debug|dir|table)|print|pprint(?:\.pprint)?"
    r"|(?:.*\.)?(?:_?logger|logging|log|logs|winston|pino)\.(?:log|info|warn|warning|error"
    r"|debug|exception|critical|trace|verbose))"
)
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
WHOLE_QUESTION = (
    "Which fields does this record have, and may a visitor set every one of them?"
)
OPEN_QUESTION = "Does the schema remove or refuse fields that it does not name?"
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
LOGGED_TOKEN = "A new sign-in token is written to the log"  # noqa: S105
LOGGED_KEY = "A secret from the settings of the server is written to the log"


@dataclass(slots=True)
class Facts:
    models: list
    values: object = None
    declared: dict = field(default_factory=dict)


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

    def but(self, **changes):
        values = {name: getattr(self, name) for name in self.__slots__}
        return Context(**{**values, **changes})


def wants(path, head):
    return bool(
        weakness_code.language(path, head) in LANGUAGES
    ) or weakness_models.wants(path)


LANGUAGES = (weakness_code.PYTHON, weakness_code.JAVASCRIPT, weakness_code.TYPESCRIPT)


def read(file):
    found = weakness_models.read(file.path, file.content)
    values = weakness_values.lower(file.code()) if file.language in LANGUAGES else None
    if values is not None and b"Annotated[" in file.content:
        tree, _ = crypto_python.parse(file.content)
        if tree is not None and file.language == weakness_code.PYTHON:
            weakness_values.annotated(values, tree)
    declared = weakness_models.declared(file.path, file.content)
    return Facts(found, values, declared) if found or values else None


def connect(project):
    return Judge(project).run()


class Judge:
    def __init__(self, project):
        self.project = project
        facts = project.facts(NAME)
        self.models = weakness_models.Models()
        tests = []
        for path, found in facts.items():
            (tests if project.is_test(path) else self.models).__class__
            if project.is_test(path):
                tests += found.models
            else:
                self.models.add(found.models)
        self.models.add(tests)
        self.values = {p: f.values for p, f in facts.items() if f.values is not None}
        declared = {p: f.declared for p, f in facts.items() if f.declared}
        self.reader = Reader(project, self.values, self.models, declared)
        self.found, self.seen, self.walks = {}, set(), 0
        self.handlers, self.files = {}, {}
        self.set_before = set()
        self.logged = []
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
        for path, values in self.values.items():
            for body in values.bodies:
                if not body.inner:
                    self.start(path, body)
        self.finish_logs()
        self.uploads.finish()
        self.forms.finish(Context)
        return [*self.found.values()]

    # What stands in front of a handler

    def prepare(self):
        """Look for routes and for middleware that sets fields of the body itself."""
        for path, values in self.values.items():
            for body in values.bodies:
                frame = Frame(path)
                passes = any(
                    d.kind == "call"
                    and d.value[1]
                    and d.value[1][0] == "param"
                    and not d.value[2]
                    for d in body.does
                )
                for does in body.does:
                    if does.kind == "set":
                        self.sets_body(does, frame, passes)
                    elif does.kind == "call":
                        self.sets_body(does, frame, passes)
                        self.registers(path, does, frame, body)

    def sets_body(self, does, frame, passes):
        """passes: the function is middleware, as it goes on with next()."""
        if does.kind == "call":
            # formData.set("userId", session.user.id)
            what, args = does.value[1], does.value[2]
            if what and what[0] == "attr" and what[2] == "set" and len(args) == 2:
                if (
                    args[0]
                    and args[0][0] == "lit"
                    and one(self.reader.read(what[1], frame), In)
                ):
                    self.set_before.add(str(args[0][1]))
            return
        if not passes:
            return
        value = does.value
        while value and value[0] == "obj" and value[1] and value[1][0][0] is None:
            value = value[1][0][1]
        if value and value[0] == "attr" and value[2] in ("body", "query") and value[1]:
            if value[1][0] == "param" and does.name:
                new = leaves(self.reader.read(does.new, frame))
                if not any(
                    isinstance(item, In) and item.kind in ("body", "query")
                    for item in new
                ):
                    self.set_before.add(does.name)

    def registers(self, path, does, frame, body):
        """router.post("/a", auth, handler), router.use(auth), app.use("/admin", isAdmin, router)"""
        what, args = does.value[1], does.value[2]
        if not what or what[0] != "attr" or what[2] not in ROUTE_CALLS or not args:
            return
        if self.values[path].language == weakness_code.PYTHON:
            return
        given = [self.reader.read(a, frame) for a in args]
        pattern = given[0].value if isinstance(given[0], Lit) else ""
        rest = given[1:] if isinstance(given[0], Lit) else given
        if isinstance(what[1], tuple) and what[1][0] == "call" and what[1][2]:
            # router.route("/a").post(auth, handler)
            first = self.reader.read(what[1][2][0], frame)
            pattern = first.value if isinstance(first, Lit) else pattern
        flat = []
        for item in rest:
            flat += (
                item.items if isinstance(item, Many) and item.kind == "list" else [item]
            )
        front = args if what[2] == "use" else args[:-1]
        names = " ".join(spelled(a) for a in front if not a or a[0] != "lit")
        context = Context(
            admin=bool(ADMIN.search(names)) or "admin" in words(str(pattern)).split(),
            signed=bool(SIGNED.search(names)),
            checked=bool(VALIDATES.search(names)),
            handler=True,
            framework="express",
            path=str(pattern),
            label=str(pattern),
        )
        if what[2] == "use":
            for item in flat:
                if (
                    isinstance(item, Of)
                    and isinstance(item.base, Lib)
                    and item.base.name == "module"
                ):
                    self.merge(self.files, item.name, context)
                elif isinstance(item, Res) and item.file != path:
                    self.merge(self.files, item.file, context)
            if not pattern:
                self.merge(
                    self.files,
                    path,
                    Context(admin=context.admin, signed=context.signed),
                )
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
                self.called(self.reader.read(default, Frame(path))), frame, key
            )
            return
        frame.given[key] = In("body", path, line, label=name, allow=shape)

    def depends(self, text, frame, key):
        """user: User = Depends(current_user)"""
        if SIGNED.search(text) or "current" in text:
            frame.given[key] = Session("admin" if ADMIN.search(text) else "")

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
                    allow = self.reader.class_shape(found)
                steps = (inner,) if isinstance(inner, str) else ()
                frame.given[key] = In(
                    kinds[label], path, line, steps, allow, label=name
                )

    def walk(self, path, body, frame, context, depth):
        """Look at everything a function does, and go into the functions it calls."""
        self.walks += 1
        if self.walks > MAX_WALKS:
            return
        read = self.reader.read
        admin = context.admin
        for does in body.does:
            if not context.admin and self.gated(does, frame):
                context = context.but(admin=True)
            if does.kind == "call":
                if not context.signed and isinstance(read(does.value, frame), Session):
                    context = context.but(signed=True)
                self.look(path, body, does, frame, context, depth)
            elif does.kind == "set":
                self.set_field(path, does, frame, context)
            elif context.handler and depth == 0:
                value = read(does.value, frame)
                if not self.answers(value):
                    self.returned(value, path, does.line, context, "return")
        context.admin = admin

    @staticmethod
    def answers(value):
        """Whether the value is the result of a call that was already looked at."""
        text = dotted(value) if isinstance(value, Res) else ""
        return text.endswith((".json", ".send")) or text in ("res", "reply")

    def gated(self, does, frame):
        """Whether from here on only somebody with special rights can be."""
        for test, holds in does.guards:
            meaning = self.reader.read(test, frame)
            if self.names_admin(meaning):
                return True
        if does.kind == "call":
            value = self.reader.read(does.value[1], frame)
            text = (
                words(dotted(value) or "")
                if not isinstance(value, Fun)
                else words(value.body.name)
            )
            first = text.split()[:1]
            if first and first[0] in GATES and ADMIN.search(text):
                return True
            if text.endswith(
                ("has permission", "check permission", "check permissions", "authorize")
            ):
                return True
        return False

    def names_admin(self, meaning, level=0):
        """A test of the role of the signed-in user, not of what the visitor sent."""
        if level > 8 or meaning is None:
            return False
        if isinstance(meaning, Session):
            return bool(ADMIN.search(words(meaning.name)))
        if isinstance(meaning, FieldOf):
            return protects(meaning.name, meaning.rec.model.name) == ROLE
        if isinstance(meaning, (Test, Many)):
            return any(self.names_admin(i, level + 1) for i in meaning.items)
        if isinstance(meaning, Of):
            return bool(ADMIN.search(words(meaning.name)))
        if isinstance(meaning, Res):
            text = words(dotted(meaning) or "")
            if ADMIN.search(text.rpartition("  ")[2]):
                return True
            return any(self.names_admin(a, level + 1) for a in meaning.args)
        return False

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
        self.stores(call, what, guards, context)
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
        origin = more.pop("origin", None)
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
        facts = [
            f
            for f, on in (
                ("needs-admin", context.admin),
                ("needs-sign-in", self.signed(context)),
            )
            if on
        ]
        subject = more.pop("subject", None)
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
        key = rule, path, line, what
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
        unclear = known or context.admin
        self.add(
            "client-decides",
            call.file,
            call.line,
            CHECK if unclear else FOUND,
            PAYS,
            api,
            context,
            origin=first,
            end="Used as the amount of a payment",
            question=PAYS_QUESTION if unclear else None,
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
        if write is not None and write.model is not None:
            self.written(
                write.model, write.data, write.op, write.api, call, guards, context
            )
        elif (
            isinstance(what, Of)
            and isinstance(what.base, Rec)
            and last in ("update", "set")
        ):
            data = call.args[0] if call.args else Obj(tuple(call.named.items()))
            api = f"{what.base.model.source}.{last}"
            self.written(what.base.model, (data,), "update", api, call, guards, context)

    def merged(self, call, guards, context):
        """Object.assign(user, req.body), and setattr(user, key, value) in a loop."""
        if not call.args:
            return
        record = one(call.args[0], Rec)
        if record is None and len(call.args) == 3 and one(call.args[0], Session):
            record = self.person(call)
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

    def person(self, call):
        """The stored record of the signed-in user, if only one model can be meant."""
        if self.values[call.file].language != weakness_code.PYTHON:
            return None
        some = [m for m in self.models.all if m.source in ("sqlalchemy", "django")]
        some = [m for m in some if PEOPLE_MODELS.fullmatch(words(m.name))]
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
        if record is None or not does.name:
            return
        value = self.reader.read(does.new, frame)
        guards = [(self.reader.read(t, frame), holds) for t, holds in does.guards]
        guards += context.guards
        call = Res(None, (), {}, path, does.line)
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
        reasons = {}
        for entry in model.fields.values():
            name = entry.name
            if name in taken or not whole.allows(name) or name in self.set_before:
                continue
            if context.schema is not None and name not in context.schema:
                continue
            why = entry.protected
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
        named = isinstance(whole.allow, dict) or context.schema is not None
        loose = context.checked and context.schema is None
        if strong and whole.allow != UNKNOWN_SCHEMA and not loose:
            certainty, what, question = FOUND, WHOLE, None
            if context.open:
                certainty, question = CHECK, OPEN_QUESTION
        elif strong or reasons.get(OWNER) and not named:
            if whole.allow == UNKNOWN_SCHEMA or loose:
                return
            strong = strong or reasons[OWNER]
            certainty = FOUND if self.signed(context) else CHECK
            what, question = WHOLE, WHOLE_QUESTION if certainty == CHECK else None
        elif (
            not model.fields
            and not named
            and whole.allow is None
            and not context.checked
        ):
            certainty, what, question, strong = CHECK, WHOLE_OPEN, WHOLE_QUESTION, []
        else:
            return
        names = ", ".join(sorted(strong)[:4])
        self.add(
            "client-decides",
            call.file,
            call.line,
            certainty,
            what,
            api,
            context,
            origin=whole,
            end="Written to a stored record",
            question=question,
            subject=f"{model.name}: {names}" if names else model.name,
            cwe=915,
        )

    def shop(self, model):
        """Whether prices of this record can be looked up in another one."""
        return bool(SHOPS.fullmatch(words(model.name))) and self.priced

    def kept_out(self, whole, name, guards):
        inner = In(whole.kind, whole.file, whole.line, (*whole.path, name))
        return self.held(inner, guards)

    def one_field(self, model, name, value, op, api, call, guards, context, fields):
        """role: req.body.role"""
        entry = model.find(name)
        why = entry.protected if entry else protects(name, model.name)
        if why not in WHAT or why == MONEY and not self.shop(model):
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
        sent = [p for p in sent if not self.held(p, guards) and not self.server_set(p)]
        if not sent:
            return
        first = sent[0]
        text = words(name)
        certainty = FOUND
        if (
            context.schema is not None
            and first.path[-1:]
            and first.path[-1] in context.schema
        ):
            first = self.limited(first, context.schema[first.path[-1]])
        if why == ROLE:
            if re.fullmatch(
                r"(?:scope|permission|group)s?", text
            ) and not PEOPLE_MODELS.fullmatch(words(model.name)):
                return
            allowed = self.allowed(first)
            if allowed is not None and not any(
                ADMIN_VALUE.fullmatch(v) for v in allowed
            ):
                return
            if text not in STRONG_ROLES and not text.startswith(
                ("is ", "role", "user role", "permission")
            ):
                certainty = CHECK
            if op != "create" and not PEOPLE_MODELS.fullmatch(words(model.name)):
                certainty = CHECK
        elif why == PLAN:
            if (
                self.allowed(first) is not None
                or op == "create"
                and not PEOPLE_MODELS.fullmatch(words(model.name))
            ):
                return
            if text.startswith("stripe") and self.from_payment(fields):
                return
            certainty = (
                FOUND if re.search(r"credit|balance|is |has |quota", text) else CHECK
            )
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
            certainty = FOUND if self.signed(context) else CHECK
        elif why == STATE:
            if words(first.last) != text and not text.startswith(("is ", "payment")):
                return
            certainty = CHECK
        if whole_schema(first):
            certainty = CHECK
        self.add(
            "client-decides",
            call.file,
            call.line,
            certainty,
            WHAT[why],
            api,
            context,
            origin=first,
            end="Written to a stored record",
            question=QUESTIONS[why] if certainty == CHECK else None,
            subject=f"{model.name}.{name}",
            cwe=602 if why == MONEY else 915,
        )

    @staticmethod
    def limited(sent, values):
        return replace(sent, allow=values) if isinstance(values, tuple) else sent

    @staticmethod
    def from_payment(fields):
        return any("stripe" in (dotted(v) or "").lower() for v in fields.values())

    def server_set(self, sent):
        """Middleware such as req.body.userId = token.id wrote this name itself."""
        return bool(sent.path) and sent.path[0] in self.set_before

    @staticmethod
    def allowed(sent):
        return sent.allow if isinstance(sent.allow, tuple) else None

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
            return False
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
            if value.kind == "mix" and level == 0:
                return [
                    s
                    for i in value.items
                    if isinstance(i, FieldOf)
                    for s in self.secrets(i, 1)
                ]
            return [s for i in value.items for s in self.secrets(i, level + 1)]
        if isinstance(value, Obj):
            return self.of_object(value, level)
        if isinstance(value, Rec):
            return self.of_record(value, level)
        if isinstance(value, FieldOf):
            entry = value.rec.model.find(value.name)
            if (
                entry
                and entry.protected == SECRET
                and NEVER_SHOWN.fullmatch(words(value.name))
            ):
                return [(value.rec, [value.name], True)]
        return []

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
                ]
            elif key not in later:
                later.add(key)
                found += self.secrets(inner, level + 1)
        return found

    def of_record(self, rec, level):
        model, names = rec.model, []
        if not model.clean or rec.plain:
            for entry in model.fields.values():
                name = entry.name
                if entry.protected != SECRET or name in rec.drop:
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
            strong = [n for n in names if NEVER_SHOWN.fullmatch(words(n))]
            certainty = (
                FOUND
                if strong and not (rec.made and rec.model.source == "django")
                else CHECK
            )
            if not strong and (
                single or not PEOPLE_MODELS.fullmatch(words(rec.model.name))
            ):
                continue
            shown = ", ".join(sorted(strong or names)[:4])
            here = context.but(
                steps=(
                    Step(rec.file, max(1, rec.line), "Record read or made"),
                    *context.steps,
                )
            )
            self.add(
                "private-data-exposed",
                path,
                line,
                certainty,
                RETURNS_ONE if single else RETURNS,
                api,
                here,
                end="Returned to the visitor",
                question=RETURNS_QUESTION if certainty == CHECK else None,
                subject=f"{rec.model.name}: {shown}",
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
        for value in (*call.args, *(v for k, v in call.named.items() if k)):
            plain = []
            for rec, names, single in self.secrets(value):
                if path.endswith(".py") and not single and not rec.plain:
                    continue  # print(user) shows what __str__ gives, not the fields.
                strong = [n for n in names if NEVER_SHOWN.fullmatch(words(n))]
                if strong or single:
                    shown = ", ".join(sorted(strong or names)[:4])
                    self.add(
                        "private-data-exposed",
                        path,
                        line,
                        FOUND,
                        LOGGED,
                        api,
                        context,
                        end="Written to the log",
                        subject=f"{rec.model.name}: {shown}",
                        cwe=532,
                    )
            items = leaves(value) if not isinstance(value, Lit) else plain
            for item in items:
                if isinstance(item, In) and item.kind in ("body", "query"):
                    self.logged.append((item, path, line, api, context))
                elif isinstance(item, Res) and SIGNS.fullmatch(dotted(item) or ""):
                    self.add(
                        "private-data-exposed",
                        path,
                        line,
                        FOUND,
                        LOGGED_TOKEN,
                        api,
                        context,
                        end="Written to the log",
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
                            FOUND,
                            LOGGED_KEY,
                            api,
                            context,
                            end="Written to the log",
                            subject=match[1],
                            cwe=532,
                        )

    def finish_logs(self):
        """A logged body counts if its handler reads a password or token from it."""
        for sent, path, line, api, context in self.logged:
            last = sent.last if sent.path else ""
            secret = protects(last) == SECRET if last else False
            if not secret and not sent.path:
                secret = (
                    (sent.file, sent.line) in self.reader.touched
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
                    FOUND,
                    LOGGED_SENT,
                    api,
                    context,
                    origin=sent,
                    end="Written to the log",
                    cwe=532,
                )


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


def whole_schema(sent):
    return sent.allow == UNKNOWN_SCHEMA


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
GATES = frozenset(
    "require requires ensure assert check verify must only is has can authorize restrict "
    "protect enforce validate guard permission permissions".split()
)
STRONG_ROLES = frozenset(("role", "roles", "admin", "superuser", "staff", "user role"))
PEOPLE_MODELS = weakness_models.PEOPLE
INPUTS = {
    "body": "Input: body of the request",
    "query": "Input: address of the request",
    "path": "Input: address of the request",
    "file": "Input: uploaded file",
    "header": "Input: header of the request",
    "cookie": "Input: cookie of the request",
}
