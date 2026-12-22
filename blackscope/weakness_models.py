"""Read which records a project stores, and which of their fields a visitor must not set.

Models come from schema files and model classes: Prisma, Drizzle, Mongoose, Sequelize,
TypeORM, SQL, SQLAlchemy, SQLModel and Django. Only names, kinds and places are kept.
Every file is untrusted text. Nothing in it is run.
"""

import ast
import re
from bisect import bisect_left
from dataclasses import dataclass, field
from itertools import islice

from . import crypto_python
from .crypto_javascript_tokens import KINDS, TEXT, Tokens

# Why a field is protected.
SECRET, ROLE, PLAN, OWNER, MONEY, STATE = (
    "secret",
    "role",
    "plan",
    "owner",
    "money",
    "state",
)
STRING = KINDS[TEXT]
MAX_MODELS = 100_000
MAX_FIELDS = 400
WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")

SECRETS = re.compile(
    r"(?:.* )?(?:password|passwd|pwd|passcode|passphrase|salt|secret|otp|totp|cvv|cvc|ssn)"
    r"(?: (?:hash|hashed|digest|encrypted|salt|key|code|secret|value))*"
    r"|(?:hashed|encrypted) (?:password|pass|pw|key|token)"
    r"|(?:.* )?(?:reset|verification|verify|confirm|confirmation|activation|refresh|access"
    r"|session|auth|remember|invite|api|bearer|csrf|id|magic|recovery|oauth|bot|unlock"
    r"|forgot|forget|device|push|jwt|login|email|password|webhook)"
    r" tokens?(?: (?:hash|hashed|value|encrypted))?"
    r"|(?:.* )?(?:api|private|secret|signing|encryption|webhook|license) keys?"
    r"(?: (?:hash|hashed|encrypted))?"
    r"|(?:.* )?(?:recovery|backup|reset|verification|otp|mfa) codes?(?: hash)?"
    r"|(?:token|key) hash|credentials|pin|pin (?:code|hash)|social security number"
)
NOT_SECRET = re.compile(
    r"(?:has|is|needs|must|require|requires|use|uses|allow|show|no|enable|enabled|max|min"
    r"|total|used|num|number|count) .*"
    r"|.* (?:at|on|date|time|expiry|expires|expire|expiration|expired|count|length|used|limit"
    r"|policy|url|uri|path|type|name|provider|attempts|enabled|required|strength|changed"
    r"|updated|valid|validity|prefix|hint|last four|id|ids|status|version|budget|cost|usage)"
)
ROLES = re.compile(
    r"(?:(?:user|account|member|membership|org|organization|team|workspace|global|system|app"
    r"|platform|access|site) )?roles?(?: (?:id|ids|name|type|key))?"
    r"|(?:is |has )?(?:super |site |org |global |platform |system )?(?:admin|administrator"
    r"|superuser|super user|superadmin|staff|moderator|root)(?: (?:role|access|user|flag"
    r"|level|rights))?"
    r"|(?:user |account |access |member )?(?:permissions?|privileges?|scopes?)(?: level)?"
    r"|(?:access|permission|security|clearance|admin|privilege) level"
    r"|user (?:type|level|kind)|user permissions|groups"
)
PLANS = re.compile(
    r"(?:(?:user|account|current|active|billing|stripe|subscription|membership|pricing) )*"
    r"(?:plan|tier|subscription|membership)(?: (?:id|name|type|tier|status|level|key|plan))?"
    r"|(?:is |has )(?:pro|premium|paid|paying|subscribed|vip|lifetime|active subscription"
    r"|access|lifetime access|paid plan|subscription)(?: (?:user|member|plan))?"
    r"|(?:ai |api |bonus |remaining |available |free |total |image |usage |extra |account"
    r" |user |monthly )*(?:credits?|balance|quota|tokens balance|tokens remaining)"
    r"(?: (?:balance|remaining|limit|left|count|amount|cents))?"
    r"|(?:wallet|loyalty|reward|referral)(?: (?:balance|points|credits|amount))?"
    r"|(?:usage|request|token|seat|project|message|storage) limit"
    r"|stripe (?:customer|subscription|price|account|product|current period end)(?: id)?"
    r"|(?:customer|subscription|price) stripe id|entitlements?|features? flags?"
)
OWNERS = re.compile(
    r"(?:user|owner|author|creator|customer|account|member|seller|vendor|organi[sz]ation|org"
    r"|tenant|team|workspace|company|created by|posted by|uploaded by|submitted by|belongs to"
    r"|profile|clerk|clerk user|auth user|merchant|student|instructor|teacher|buyer|sender)"
    r"(?: (?:id|uid|uuid|ref|pk|email))?|uid|created by(?: (?:id|user|user id))?"
)
MONEYS = re.compile(
    r"(?:.* )?(?:price|amount|total|subtotal|sub total|cost|discount|fee|fees|tax|taxes|payable"
    r"|unit price|total price|grand total|refund|payout|shipping price|shipping cost|charge)"
    r"(?: (?:cents|amount|price|usd|eur|minor|paid|due|value|decimal|money))?"
)
STATES = re.compile(
    r"(?:is |has )?(?:paid|verified|approved|confirmed|banned|blocked|suspended|locked|disabled"
    r"|email verified|phone verified|delivered|refunded|identity verified|kyc verified"
    r"|trusted|activated|email confirmed|payment done|account verified|user verified)"
    r"(?: (?:at|on|by|date))?"
    r"|(?:payment|kyc|verification|approval|account|fulfillment|payout) status"
    r"|email verified|email confirmed at|payment (?:id|intent|intent id|result|info|status)"
)
# Models in which a price or a total is what somebody has to pay, or was paid.
BILLS = re.compile(
    r"(?:.* )?(?:orders?|payments?|invoices?|checkouts?|purchases?|transactions?|charges?"
    r"|refunds?|payouts?|subscriptions?|bookings?|reservations?|donations?|withdrawals?"
    r"|deposits?|wallets?|carts?|basket|sales?|enrollments?|transfers?|bills?)"
    r"(?: (?:items?|lines?|products?|details?|entry|entries|records?|history|lists?))?"
)
PEOPLE = re.compile(
    r"(?:.* )?(?:users?|accounts?|profiles?|members?|customers?|admins?|employees?|people"
    r"|persons?|memberships?|sellers?|vendors?|students?|teachers?|doctors?|patients?"
    r"|drivers?|agents?|clients?|staffs?|auth)"
)
DEVICES = frozenset(("number", "int", "integer", "float", "bool", "boolean", "date"))


def words(name):
    """The words of a name in small letters: isAdmin, is_admin and IS-ADMIN are equal."""
    return " ".join(WORD.findall(name[:200])).lower()


def protects(name, model="", kind=""):
    """Why a visitor must not choose or see this field, or None.

    model is the name of the record. A price is only protected where somebody pays it.
    kind is the simple type of the field, if it is known.
    """
    text = words(name)
    if not text:
        return None
    if SECRETS.fullmatch(text) and not NOT_SECRET.fullmatch(text):
        if kind not in ("bool", "date") and (kind != "number" or "token" not in text):
            return SECRET
    owner = words(model)
    if ROLES.fullmatch(text):
        # A job title in a list of experiences is no permission.
        return ROLE if not owner or PEOPLE.fullmatch(owner) or text != "role" else None
    if PLANS.fullmatch(text):
        return PLAN
    if MONEYS.fullmatch(text) and BILLS.fullmatch(owner):
        return MONEY
    if STATES.fullmatch(text) and kind != "date":
        return STATE
    if text == "status" and BILLS.fullmatch(owner):
        return STATE
    if OWNERS.fullmatch(text) and (kind != "text" or text.endswith((" id", "uid"))):
        return OWNER
    return None


@dataclass(slots=True)
class Field:
    """hidden: it is left out when a record is read. sealed: when it becomes JSON."""

    name: str
    column: str = ""
    kind: str = ""
    line: int = 1
    hidden: bool = False
    sealed: bool = False
    protected: str | None = None
    relation: str | None = None


@dataclass(slots=True)
class Model:
    """A kind of record. names: how code refers to it, such as a table or a variable."""

    name: str
    source: str
    path: str
    line: int = 1
    names: set = field(default_factory=set)
    fields: dict = field(default_factory=dict)
    # Fields that every record leaves out when it becomes JSON, or in toObject().
    clean: frozenset = frozenset()
    cleaned: frozenset = frozenset()
    # More fields may exist that the file does not show.
    open: bool = False
    bases: list = field(default_factory=list)
    cls: object = None  # its class in the code, if weakness_meaning knows one

    def add(self, name, **more):
        if len(self.fields) < MAX_FIELDS:
            entry = Field(name, **more)
            entry.protected = protects(name, self.name, entry.kind)
            self.fields[name] = entry

    def shown(self, reason):
        """The fields with this reason that a reader of the record gets."""
        return [
            f for f in self.fields.values() if f.protected == reason and not f.hidden
        ]

    def find(self, name):
        found = self.fields.get(name)
        return found or next(
            (f for f in self.fields.values() if f.column == name), None
        )


def simple(kind):
    """The simple type behind a type name of a schema language."""
    kind = kind.lower()
    if re.match(
        r"(?:big|small|tiny|medium)?int|serial|float|double|decimal|numeric|real|num|money",
        kind,
    ):
        return "number"
    if kind.startswith("bool"):
        return "bool"
    if kind.startswith(("date", "time")):
        return "date"
    if re.match(r"str|text|varchar|char|citext|uuid|objectid|mongoid|enum", kind):
        return "id" if kind.startswith(("uuid", "objectid")) else "text"
    return ""


# Prisma

PRISMA_BLOCK = re.compile(r"(?m)^[ \t]*(model|type|view)[ \t]+(\w+)[ \t]*\{")
PRISMA_FIELD = re.compile(r"[ \t]*(\w+)[ \t]+(\w+)(\[\])?(\?)?(.*)")
PRISMA_MAP = re.compile(r'@map\(\s*(?:name:\s*)?"([^"\n]{1,200})"')


def prisma(path, text):
    result, place = [], _lines(text)
    blocks = list(islice(PRISMA_BLOCK.finditer(text), MAX_MODELS))
    stops = [*(block.start() for block in blocks[1:]), len(text)]
    for block, stop in zip(blocks, stops, strict=False):
        end = text.find("\n}", block.end(), stop)
        body = text[block.end() : end if end >= 0 else stop]
        line = place(block.start(2))
        name = block[2]
        model = Model(name, "prisma", path, line, {name, name[:1].lower() + name[1:]})
        for offset, row in enumerate(body.split("\n")):
            row = row.split("//")[0]
            if row.strip().startswith("@@map"):
                if mapped := re.search(r'"([^"]{1,200})"', row):
                    model.names.add(mapped[1])
                continue
            found = PRISMA_FIELD.fullmatch(row.rstrip())
            if not found:
                continue
            column = PRISMA_MAP.search(found[5])
            kind = simple(found[2])
            model.add(
                found[1],
                column=column[1] if column else "",
                kind=kind,
                line=line + offset,
                relation=None if kind or found[2] in ("Json", "Bytes") else found[2],
            )
        result.append(model)
    known = {m.name for m in result}
    for model in result:
        for entry in model.fields.values():
            if entry.relation not in known:
                entry.relation = None  # An enum
            else:
                entry.protected = None  # Another record, set by its own field
    return result


# SQL

SQL_TABLE = re.compile(
    r"(?i)\bcreate\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?"
    r"((?:[\"\x60\[]?\w+[\"\x60\]]?\s*\.\s*)?[\"\x60\[]?\w+[\"\x60\]]?)\s*\("
)
SQL_ALTER = re.compile(
    r"(?i)\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?"
    r"((?:[\"\x60\[]?\w+[\"\x60\]]?\s*\.\s*)?[\"\x60\[]?\w+[\"\x60\]]?)\s+([^;]{0,5000})"
)
SQL_ADD = re.compile(
    r"(?i)\badd\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?[\"\x60\[]?(\w+)[\"\x60\]]?\s+(\w+)"
)
SQL_COLUMN = re.compile(r"\s*[\"\x60\[]?(\w+)[\"\x60\]]?\s+(\w+)")
SQL_NOISE = re.compile(r"--[^\n]*|/\*(?:[^*]|\*(?!/))*+\*/|'(?:[^']|'')*+'")
SQL_WORDS = frozenset(
    "primary foreign unique constraint check key index exclude like fulltext period".split()
)


def _blank(match):
    return re.sub(r"[^\n]", " ", match[0])


def _lines(text):
    """A function that gives the line of a place. It counts the lines only once."""
    breaks = [found.start() for found in re.finditer("\n", text)]
    return lambda place: bisect_left(breaks, place) + 1


def _parts(text, start, stop):
    """The parts between commas of the bracket that opens before start."""
    depth, first, limit = 1, start, min(stop, start + 200_000)
    for i in range(start, limit):
        char = text[i]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if not depth:
                yield first, text[first:i]
                return
        elif char == "," and depth == 1:
            yield first, text[first:i]
            first = i + 1


def sql(path, text, alone=True):
    """alone: the whole text is SQL, and not code with SQL in it."""
    text = SQL_NOISE.sub(_blank, text) if alone else text
    result = {}

    def bare(name):
        return re.split(r"\s*\.\s*", name)[-1].strip('"\x60[]')

    place = _lines(text)
    tables = list(islice(SQL_TABLE.finditer(text), MAX_MODELS))
    ends = [*(found.start() for found in tables[1:]), len(text)]
    for found, stop in zip(tables, ends, strict=False):
        name = bare(found[1])
        model = Model(name, "sql", path, place(found.start(1)), {name})
        for start, part in _parts(text, found.end(), stop):
            column = SQL_COLUMN.match(part)
            if column and column[1].lower() not in SQL_WORDS:
                at = place(start + column.start(1))
                model.add(column[1], kind=simple(column[2]), line=at)
        result.setdefault(name, model)
    for found in islice(SQL_ALTER.finditer(text), MAX_MODELS):
        name = bare(found[1])
        for column in SQL_ADD.finditer(found[2]):
            if column[1].lower() in SQL_WORDS:
                continue
            line = place(found.start(2) + column.start(1))
            if name not in result:
                result[name] = Model(name, "sql", path, line, {name}, open=True)
            result[name].add(column[1], kind=simple(column[2]), line=line)
    return list(result.values())


USED = re.compile(
    r"(?i)\binsert\s+(?:or\s+\w+\s+)?into\s+[\"\x60]?(\w+)[\"\x60]?\s*\(([\w\s,\"\x60]{1,2000})\)\s*values"
    r"|\bselect\s+([\w\s,.\"\x60]{1,1000}?)\s+from\s+[\"\x60]?(\w+)"
    r"|\bupdate\s+[\"\x60]?(\w+)[\"\x60]?\s+set\s+[\"\x60]?(\w+)[\"\x60]?\s*="
)


def used(path, text):
    """Columns that queries in code name. A table is often made somewhere else."""
    result, place = {}, _lines(text)
    for found in USED.finditer(text):
        table = found[1] or found[4] or found[5]
        columns = found[2] or found[3] or found[6]
        line = place(found.start())
        model = result.setdefault(
            table, Model(table, "sql", path, line, {table}, open=True)
        )
        for column in columns.split(","):
            column = column.strip().strip('"\x60').rpartition(".")[2].split()
            if len(column) == 1 and column[0].lower() not in SQL_WORDS:
                model.add(column[0], line=line)
    return list(result.values())


# JavaScript and TypeScript: read from tokens, as these are plain tables of names

JS_MARK = re.compile(
    rb"\b(?:pgTable|mysqlTable|sqliteTable|Schema|define|init|Entity|createTable|Table"
    rb"|model)\b|Row\s*:"
)
TABLES = re.compile(r"(?:pg|mysql|sqlite|create|singlestore)Table(?:Creator)?|table")
HIDES = frozenset(("select", "hidden"))


def _name(what):
    return what[:1].isalpha() or what[:1] in ("_", "$")


class _Script:
    """Finds model definitions in the tokens of one file."""

    def __init__(self, path, text, typed):
        self.path = path
        self.tokens = tokens = Tokens(text, typed=typed)
        self.what, self.values, self.match = tokens.what, tokens.values, tokens.match
        self.size = len(self.what)
        self.result = []
        self.schemas, self.places = {}, {}  # by variable, by first token

    def at(self, i):
        return self.what[i] if 0 <= i < self.size else ""

    def line(self, i):
        return self.tokens.place(i)[0]

    def after(self, i):
        return (
            self.match.get(i, i) + 1
            if self.at(i) in ("(", "[", "{", "\x60", "<jsx", "\x24{")
            else i + 1
        )

    def pairs(self, opening):
        """(name, first token of the value, end of the value) of an object or class body."""
        i, end = opening + 1, min(self.match.get(opening, self.size), self.size)
        while i < end:
            what = self.what[i]
            key = self.values[i] if what == STRING else what if _name(what) else None
            first = i
            if key and self.at(i + 1) == ":":
                i += 2
            start = i
            while i < end and self.what[i] != ",":
                i = max(self.after(i), i + 1)
            if key and start > first:
                yield key, first, start, i
            i += 1

    def variable(self, i):
        """The name that the expression at i is given to."""
        if self.at(i - 1) == "=":
            i -= 2
            # const users: Type = ...
            back = i
            while (
                back > 0
                and back > i - 12
                and self.at(back) not in ("const", "let", "var", ";")
            ):
                back -= 1
            if self.at(back) in ("const", "let", "var"):
                return self.what[back + 1]
            return self.what[i] if _name(self.at(i)) else None
        return None

    def first_call(self, start, end):
        """The name of the first call of a chain such as text("x").notNull()."""
        i = start
        while i < end and (_name(self.what[i]) or self.what[i] == "."):
            i += 1
        return (
            (self.what[i - 1], i)
            if i < end and self.what[i] == "("
            else (self.at(start), None)
        )

    def fill(self, model, opening, read):
        for key, at, start, end in self.pairs(opening):
            read(model, key, self.line(at), start, end)

    def column(self, model, key, line, start, end):
        """Drizzle: role: text("role").notNull()"""
        called, bracket = self.first_call(start, end)
        column = ""
        if bracket and self.at(bracket + 1) == STRING:
            column = self.values[bracket + 1] or ""
        model.add(key, column=column, kind=simple(called), line=line)

    def path_(self, model, key, line, start, end):
        """Mongoose and Sequelize: role: String, or role: {type: String, select: false}"""
        kind, hidden, relation, sealed = "", False, None, False
        while self.at(start) == "[":
            start += 1
        if self.at(start) == "{":
            options = {k: s for k, _, s, _ in self.pairs(start)}
            if "type" in options:
                kind = self.kind(options["type"])
                hidden = self.at(options.get("select", -1)) == "false"
                # What the usual toJSON plugin goes by
                sealed = self.at(options.get("private", -1)) == "true"
                if self.at(options.get("ref", -1)) == STRING:
                    relation = self.values[options["ref"]]
            elif options:
                model.add(key, kind="object", line=line)
                for k, at, s, e in self.pairs(start):
                    self.path_(model, f"{key}.{k}", self.line(at), s, e)
                return
        else:
            kind = self.kind(start)
        if kind == "VIRTUAL":
            return  # Sequelize works it out and stores nothing.
        model.add(
            key,
            kind=simple(kind),
            line=line,
            hidden=hidden,
            relation=relation,
            sealed=sealed,
        )

    def kind(self, i):
        while self.at(i) == "[":
            i += 1
        last = self.at(i)
        while self.at(i + 1) == "." and _name(self.at(i + 2)):
            i += 2
            last = self.what[i]
        return last

    def table(self, i):
        name = self.at(i + 1) == "(" and self.at(i + 2) == STRING and self.values[i + 2]
        opening = i + 4
        if not name or self.at(i + 3) != ",":
            return
        if self.at(opening) == "(":  # (t) => ({...})
            opening = self.after(opening)
            opening += (
                2 if self.at(opening) == "=>" and self.at(opening + 1) == "(" else 0
            )
        if self.at(opening) != "{":
            return
        start = i
        while self.at(start - 1) == "." and _name(self.at(start - 2)):
            start -= 2
        variable = self.variable(start)
        model = Model(name, "drizzle", self.path, self.line(i), {name})
        if variable:
            model.names.add(variable)
        self.fill(model, opening, self.column)
        self.result.append(model)

    def schema(self, i):
        """new mongoose.Schema({...}, options)"""
        opening = i + 1
        if self.at(opening) == "<" and opening in self.tokens.angles:
            opening = self.tokens.angles[opening] + 1
        if self.at(opening) != "(" or self.at(opening + 1) != "{":
            return
        start = i
        while self.at(start - 1) == "." and _name(self.at(start - 2)):
            start -= 2
        if self.at(start - 1) == "new":
            start -= 1
        variable = self.variable(start) or ""
        guess = re.sub(r"(?i)_?schema$", "", variable) or variable
        model = Model(guess, "mongoose", self.path, self.line(i))
        self.fill(model, opening + 1, self.path_)
        options = self.after(opening + 1) + 1
        close = self.match.get(opening, 0)
        if options < close and self.at(options) == "{":
            for key, _, first, end in self.pairs(options):
                if key == "toJSON":
                    model.clean = self.excluded(model, first, end)
                elif key == "toObject":
                    model.cleaned = self.excluded(model, first, end)
        self.schemas[variable] = self.places[start] = model

    def excluded(self, model, start, end):
        """The private fields of model that the code between start and end leaves out.

        delete ret.password, ret.password = undefined, const {password, ...rest} = ret,
        omit(ret, ["password"]), and a new object that names every entry it has.
        """
        secret = {f.name for f in model.fields.values() if f.protected == SECRET}
        found, named, loose, built = set(), set(), False, False
        for i in range(start, end):
            what = self.what[i]
            if what == "delete":
                k = i + 1
                while _name(self.at(k)) and self.at(k + 1) in (".", "?."):
                    k += 2
                if self.at(k + 1) == "[":
                    loose = loose or self.at(k + 2) != STRING
                    found.add(self.values[k + 2])
                else:
                    found.add(self.at(k))
            elif what == "omit":
                loose = True
            elif what == STRING:
                named.add(self.values[i])
            elif _name(what) and self.at(i - 1) == "." and self.at(i + 1) == "=":
                if self.at(i + 2) in ("undefined", "null"):
                    found.add(what)
            elif what == "{" and i > start:
                keys, rest = set(), False
                for k in range(i + 1, min(self.match.get(i, end), end)):
                    if self.what[k] == "...":
                        rest = True
                        break
                    if self.at(k - 1) in ("{", ","):
                        keys.add(self.what[k])
                if rest:
                    found |= keys
                elif self.at(i - 1) == "return" or self.at(i - 2) == "=>":
                    built = True
        if loose:
            found |= named
        if built and not found:
            found = secret - {self.what[i] for i in range(start, end)}
        return frozenset(found & secret)

    def method_cleans(self):
        """userSchema.methods.toJSON = function () { ... delete user.password ... }"""
        for i, what in enumerate(self.what):
            if what in ("toJSON", "toObject") and self.at(i - 1) == ".":
                owner = self.at(i - 4) if self.at(i - 2) == "methods" else ""
                start = next(
                    (
                        k
                        for k in range(i, min(i + 12, self.size))
                        if self.what[k] == "{"
                    ),
                    None,
                )
            elif what == "set" and self.at(i - 1) == "." and self.at(i + 1) == "(":
                # userSchema.set("toJSON", {transform})
                owner, start = self.at(i - 2), i + 1
                what = self.values[i + 2] if self.at(i + 2) == STRING else ""
            else:
                continue
            schema = self.schemas.get(owner)
            if schema is None or start is None:
                continue
            found = self.excluded(schema, start, self.match.get(start, start))
            if what == "toJSON":
                schema.clean |= found
            elif what == "toObject":
                schema.cleaned |= found

    def named(self, i):
        """mongoose.model("User", userSchema)"""
        if self.at(i + 1) == "<" and i + 1 in self.tokens.angles:
            i = self.tokens.angles[i + 1] - 0
        if self.at(i + 1) != "(" or self.at(i + 2) != STRING or self.at(i + 3) != ",":
            return
        name = self.values[i + 2]
        # model("User", userSchema) and model("User", new Schema({...}))
        schema = self.places.get(i + 4) or self.schemas.get(self.at(i + 4))
        if schema is None or not name:
            return
        model = Model(name, "mongoose", self.path, schema.line, {name})
        model.clean, model.cleaned = schema.clean, schema.cleaned
        for entry in schema.fields.values():
            model.add(
                entry.name,
                kind=entry.kind,
                line=entry.line,
                hidden=entry.hidden,
                relation=entry.relation,
                sealed=entry.sealed,
            )
        start = i
        while (
            self.at(start - 1) not in ("=", ";", "", "(", "{", "}", ",")
            and start > i - 14
        ):
            start -= 1
        variable = self.variable(start)
        if variable and variable not in ("exports", "model"):
            model.names.add(variable)
        self.result.append(model)

    def around(self, i):
        """The name of the class that the token at i stands in."""
        for k in range(i, max(0, i - 400), -1):
            if self.what[k] == "class" and self.match.get(k, 0) == 0:
                return self.at(k + 1)
        return ""

    def define(self, i):
        """sequelize.define("User", {...}) and User.init({...}, {modelName})"""
        opening = i + 2
        name = None
        if self.what[i] == "define":
            if (
                self.at(i + 1) != "("
                or self.at(i + 2) != STRING
                or self.at(i + 4) != "{"
            ):
                return
            name, opening = self.values[i + 2], i + 4
        elif self.at(i + 1) == "(" and self.at(i + 2) == "{" and self.at(i - 1) == ".":
            name = self.at(i - 2)
            if name in ("super", "this"):
                name = self.around(i)
            close = self.match.get(i + 1, i)
            if not any(
                w in ("sequelize", "modelName", "tableName")
                for w in self.what[self.after(opening) : close]
            ):
                return
        if not name or not _name(name):
            return
        model = Model(name, "sequelize", self.path, self.line(i), {name})
        if variable := self.variable(i - 2):
            model.names.add(variable)
        self.fill(model, opening, self.path_)
        self.result.append(model)

    def entity(self, i):
        """TypeORM: @Entity() class User { @Column({select: false}) password: string }"""
        if self.at(i - 1) != "@":
            return
        k, names = i + 1, set()
        if self.at(k) == "(":
            if self.at(k + 1) == STRING:
                names.add(self.values[k + 1])
            k = self.after(k)
        while k < self.size and self.what[k] != "class" and k < i + 60:
            k = max(self.after(k), k + 1)
        if self.at(k) != "class" or not _name(self.at(k + 1)):
            return
        name = self.what[k + 1]
        while k < self.size and self.what[k] != "{":
            k += 1
        model = Model(name, "typeorm", self.path, self.line(i), {name, *names})
        end, j = min(self.match.get(k, self.size), self.size), k + 1
        hidden = sealed = column = False
        while j < end:
            what = self.what[j]
            if what == "@":
                label = self.at(j + 1)
                inner = []
                j += 2
                if self.at(j) == "(":
                    inner = self.what[j : self.after(j)]
                    j = self.after(j)
                column = column or label.endswith(("Column", "ToOne", "ToMany"))
                sealed = sealed or label in ("Exclude", "HideField")
                for n, w in enumerate(inner[:-2]):
                    hidden = (
                        hidden
                        or w == "select"
                        and inner[n + 1 : n + 3] == [":", "false"]
                    )
                continue
            if _name(what) and self.at(j + 1) in (":", "?", "!") and column:
                k = j + 1 + (self.at(j + 1) in ("?", "!"))
                kind = self.at(k + 1) if self.at(k) == ":" else ""
                model.add(
                    what,
                    kind=simple(kind),
                    line=self.line(j),
                    hidden=hidden,
                    sealed=sealed,
                )
                hidden = sealed = column = False
            if what == ";" or what == "{":
                hidden = sealed = column = False
            j = max(self.after(j), j + 1)
        if model.fields:
            self.result.append(model)

    def members(self):
        """{class: {name: type}} of the fields that classes only declare."""
        found = {}
        for i, what in enumerate(self.what):
            if what != "class" or not _name(self.at(i + 1)):
                continue
            k = i + 2
            while k < self.size and self.what[k] != "{" and k < i + 60:
                k += 1
            if self.at(k) != "{":
                continue
            fields = found.setdefault(self.what[i + 1], {})
            j, end = k + 1, min(self.match.get(k, self.size), self.size)
            while j < end:
                if _name(self.what[j]) and self.at(j + 1) in (":", "?", "!"):
                    k = j + 1 + (self.at(j + 1) in ("?", "!"))
                    if self.at(k) == ":" and _name(self.at(k + 1)):
                        fields[self.what[j]] = self.at(k + 1)
                    while (
                        j < end and self.what[j] != ";" and self.line(j) == self.line(k)
                    ):
                        j = max(self.after(j), j + 1)
                    continue
                j = max(self.after(j), j + 1)
        return found

    def generated_rows(self, i):
        """Types that Supabase writes: profiles: { Row: { role: string } }"""
        if self.at(i + 1) != ":" or self.at(i + 2) != "{" or self.at(i - 1) != "{":
            return
        if self.at(i - 2) != ":" or not _name(self.at(i - 3)):
            return
        name = self.what[i - 3]
        model = Model(name, "supabase", self.path, self.line(i - 3), {name})
        j, end = i + 3, self.match.get(i + 2, self.size)
        while j < end:
            if _name(self.what[j]) and self.at(j + 1) == ":":
                model.add(self.what[j], kind=simple(self.at(j + 2)), line=self.line(j))
                j += 2
                while j < end and not self.tokens.fresh[j]:
                    j = max(self.after(j), j + 1)
            else:
                j += 1
        self.result.append(model)

    def read(self):
        for i, what in enumerate(self.what):
            if self.at(i + 1) in ("(", "<", ":"):
                if TABLES.fullmatch(what):
                    self.table(i)
                elif what == "Schema":
                    self.schema(i)
                elif what in ("define", "init"):
                    self.define(i)
                elif what == "Entity":
                    self.entity(i)
                elif what == "Row":
                    self.generated_rows(i)
        self.method_cleans()
        for i, what in enumerate(self.what):
            if what in ("model", "models") and self.at(i + 1) in ("(", "<"):
                self.named(i)
        named = {m.line for m in self.result if m.source == "mongoose"}
        for schema in self.schemas.values():
            if schema.line not in named and schema.name:
                schema.names.add(schema.name)
                self.result.append(schema)
        return self.result


def script(path, content):
    if not JS_MARK.search(content):
        return []
    typed = path.endswith((".ts", ".mts", ".cts", ".tsx"))
    return _Script(path, content.decode("utf-8", "replace"), typed).read()


def declared(path, content):
    """Fields of the classes of a TypeScript file, such as the DTOs of NestJS."""
    if not path.endswith((".ts", ".mts", ".cts")) or b"class " not in content:
        return {}
    return _Script(path, content.decode("utf-8", "replace"), True).members()


# Python

DJANGO_USERS = ("AbstractUser", "AbstractBaseUser", "PermissionsMixin")
COLUMNS = frozenset(("Column", "mapped_column", "Field", "deferred", "relationship"))


def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _call(node):
    return _dotted(node.func).rpartition(".")[2] if isinstance(node, ast.Call) else ""


def _type_of(call):
    for arg in call.args[:3]:
        name = _dotted(arg.func if isinstance(arg, ast.Call) else arg)
        if kind := simple(name.rpartition(".")[2]):
            return kind
    return ""


def python(path, tree):
    """Models of SQLAlchemy, SQLModel and Django in the syntax tree of one file."""
    result = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        bases = [_dotted(base) for base in node.bases]
        lasts = [base.rpartition(".")[2] for base in bases]
        django = "models.Model" in bases or bool(set(lasts) & set(DJANGO_USERS))
        source = "django" if django else "sqlalchemy"
        model = Model(node.name, source, path, node.lineno, {node.name}, bases=lasts)
        real = django or any(
            keyword.arg == "table"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            for keyword in node.keywords
        )
        if "AbstractUser" in lasts or "AbstractBaseUser" in lasts:
            model.add("password", kind="text", line=node.lineno)
        if "AbstractUser" in lasts or "PermissionsMixin" in lasts:
            for name in ("is_superuser", "groups", "user_permissions"):
                model.add(name, line=node.lineno)
        if "AbstractUser" in lasts:
            model.add("is_staff", kind="bool", line=node.lineno)
        for item in node.body:
            if isinstance(item, ast.AnnAssign):
                target, value = item.target, item.value
                note = ast.unparse(item.annotation)[:200]
            elif isinstance(item, ast.Assign) and len(item.targets) == 1:
                target, value, note = item.targets[0], item.value, ""
            else:
                continue
            if not isinstance(target, ast.Name):
                continue
            if target.id == "__tablename__" and isinstance(value, ast.Constant):
                model.names.add(str(value.value)[:200])
                real = True
                continue
            made = _call(value)
            kind = _type_of(value) if isinstance(value, ast.Call) else ""
            relation = None
            if note:
                mapped = re.fullmatch(r"(?:\w+\.)?Mapped\[(.*)\]", note)
                real = real or bool(mapped)
                inner = re.sub(
                    r"Optional\[|\| None|\]", "", mapped[1] if mapped else note
                )
                kind = kind or simple(inner.strip().rpartition(".")[2])
            if made in ("Column", "mapped_column"):
                real = True
            elif made == "relationship":
                continue
            elif made.endswith(("Field", "ForeignKey")) and django:
                kind = kind or _django_kind(made)
                if made in ("ForeignKey", "OneToOneField") and value.args:
                    first = value.args[0]
                    relation = (
                        str(first.value)
                        if isinstance(first, ast.Constant)
                        else _dotted(first).rpartition(".")[2]
                    )
            elif not note:
                continue
            model.add(target.id, kind=kind, line=item.lineno, relation=relation)
        model.open = not real
        if real or _maybe_model(lasts, node):
            result.append(model)
    return result


def _django_kind(name):
    if name.startswith(("Boolean", "NullBoolean")):
        return "bool"
    if name.startswith(("Date", "Time", "Duration")):
        return "date"
    if re.match(r"(?:Big|Small|Positive|Auto|Integer|Float|Decimal)", name):
        return "number"
    return "id" if name in ("ForeignKey", "OneToOneField", "UUIDField") else ""


def _maybe_model(bases, node):
    """A class on top of another class of the project that may be a model."""
    return any(_call(getattr(item, "value", None)) in COLUMNS for item in node.body)


# Not emailProtected or emailSentAt, which other records have as well.
SIGNS_IN = re.compile(
    r"(?:.* )?(?:emails?|email address|user ?name|login|roles?|is admin|password(?: .*)?)"
)
ADDRESS = re.compile(r"emails?(?: (?:id|addr|address|login|normalized))?")


def person(model):
    """Whether a record stands for somebody who signs in."""
    names = {words(name) for name in model.fields}
    if PEOPLE.fullmatch(words(model.name)):
        # An account can be one at a bank, or the access to another service.
        account = re.search(r"\baccounts?$", words(model.name)) and not model.open
        return not account or not names or any(map(SIGNS_IN.fullmatch, names))
    names.discard(words(model.name) + " id")  # emailId of a table of mail servers
    return any(map(ADDRESS.fullmatch, names)) and any(
        "password" in n.split() for n in names
    )


class Models:
    """All models of a project, found by the names that code uses for them."""

    def __init__(self):
        self.all = []
        self._index, self._found = {}, {}

    def add(self, models):
        for model in models[: max(0, MAX_MODELS - len(self.all))]:
            self.all.append(model)
            role = model.fields.get("role")
            if role and role.protected is None and not role.relation and person(model):
                role.protected = ROLE
            for name in model.names:
                self._index.setdefault(name.lower(), []).append(model)

    def at(self, path, name):
        """The model that the file at path defines under this name."""
        found = self._index.get(name.lower(), ())
        return next((m for m in found if m.path == path and name in m.names), None)

    def find(self, name, near="", sources=()):
        """The model for a name. Of several, the one whose file is nearest.

        A table of SQL is often made in one file and changed in others, so its fields
        are put together.
        """
        key = name.lower(), near, sources
        if key not in self._found:
            self._found[key] = self._find(*key)
        return self._found[key]

    def _find(self, name, near, sources):
        found = self._index.get(name, ())
        if sources:
            found = [m for m in found if m.source in sources]
        if not found:
            return None

        def distance(model):
            parts, other = model.path.split("/"), near.split("/")
            same = 0
            while same < min(len(parts), len(other)) and parts[same] == other[same]:
                same += 1
            return -same, -len(model.fields)

        best = min(found, key=distance)
        parts = [m for m in found if m.source in ("sql", "supabase")]
        if best.source not in ("sql", "supabase") or len(parts) < 2:
            return best
        whole = Model(best.name, best.source, best.path, best.line, best.names)
        for model in (best, *parts):
            for name_, entry in model.fields.items():
                whole.fields.setdefault(name_, entry)
        return whole


HELD = re.compile(
    r"\b(\w{1,80})\s*[?!]?\s*:\s*(?:\w+\.)?(?:\w{0,20}Repository|Model|ModelStatic"
    r"|ReturnModelType|ModelCtor)\s*<\s*(?:typeof\s+)?(\w{1,80})\s*[>,]"
)


def held(path, content):
    """{name: model} of what NestJS hands over: private users: Repository<User>"""
    if not path.endswith((".ts", ".mts", ".cts")) or b"<" not in content:
        return {}
    found = HELD.finditer(content.decode("utf-8", "replace"))
    return {one[1]: one[2] for one in islice(found, MAX_FIELDS)}


def wants(path):
    return path.endswith(
        (".prisma", ".sql", ".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts")
    )


def read(path, content, tree=None):
    """The models in one file. tree is the syntax tree of a Python file, if known."""
    if path.endswith(".py"):
        if tree is None:
            tree, _ = crypto_python.parse(content)
        text = content.decode("utf-8", "replace")
        found = sql(path, text, False) if SQL_TABLE.search(text) else []
        return python(path, tree) + found + used(path, text)
    if path.endswith((".prisma", ".sql")):
        text = content.decode("utf-8", "replace")
        return prisma(path, text) if path.endswith(".prisma") else sql(path, text)
    text = content.decode("utf-8", "replace")
    found = sql(path, text, False) if SQL_TABLE.search(text) else []
    return script(path, content) + found + used(path, text)
