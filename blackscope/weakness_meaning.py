"""What an expression of weakness_values stands for, across the files of a project.

It tells apart what a visitor sent, a stored record with its fields, the signed-in user,
an object with known entries and a function or class of the project. Library calls that
matter for this are known by name. Everything else is not known, and nothing is concluded
from it.
"""

import gc
import re
import time
from dataclasses import dataclass, field, replace

from . import crypto_registry
from . import weakness_models as models

MAX_CALLS = 7  # functions of the project inside each other
MAX_STEPS = 40_000_000  # for the whole project
MAX_EACH = 40_000  # for one function and all that it calls
MEMORY = 400 * 1024**2  # after which less is kept. A detector may have 1 GiB.
EACH_SECONDS = 10  # for the same, where single steps are slow
MAX_PARTS = 60
MAX_LEVELS = 80
UNKNOWN_SCHEMA = "?"

REQUESTS = frozenset(("req", "request", "_req", "_request", "httprequest"))
CONTEXTS = frozenset(("c", "ctx", "context", "event", "_ctx"))
REPLIES = frozenset(("res", "response", "reply", "_res", "rep"))
REQUEST_TYPES = re.compile(
    r"(?:.*\.)?(?:Next)?(?:Api)?(?:Fastify|Http|Express|Authenticated|Auth|Custom|User)?"
    r"Request(?:WithUser|WithAuth)?"
)
SESSION = re.compile(
    r"(?i)(?:.*\.)?(?:getServerSession|getSession|currentUser|current_user|useSession"
    r"|getCurrentUser|get_current_user|getUser|getAuth|validateRequest|requireUser"
    r"|requireAuth|getUserFromRequest|verifySession|getAuthUser|getSessionUser|auth)"
)
PRISMA_READS = frozenset(
    "findUnique findUniqueOrThrow findFirst findFirstOrThrow findMany delete".split()
)
PRISMA_WRITES = frozenset(
    "create update upsert createMany updateMany createManyAndReturn "
    "updateManyAndReturn".split()
)
MONGO_READS = frozenset(
    "find findOne findById findOneAndDelete findByIdAndDelete findByIdAndRemove "
    "findOneAndRemove findAll findByPk findAndCountAll findOrFail findOneBy "
    "findOneOrFail findOneByOrFail findBy findAndCount scan".split()
)
MONGO_WRITES = {
    "create": 0,
    "insertMany": 0,
    "insertOne": 0,
    "insert": 0,
    "bulkCreate": 0,
    "build": 0,
    "save": 0,
    "findByIdAndUpdate": 1,
    "findOneAndUpdate": 1,
    "findOneAndReplace": 1,
    "updateOne": 1,
    "updateMany": 1,
    "replaceOne": 1,
    "update": None,
    "upsert": 0,
    "merge": None,
    "preload": 0,
}
GIVES_RECORD = frozenset(
    "create insertMany bulkCreate build save findByIdAndUpdate findOneAndUpdate "
    "findOneAndReplace upsert merge preload".split()
)
# Methods whose result is still the same value for this purpose.
SAME = frozenset(
    "trim toString toLowerCase toUpperCase lean exec toObject catch finally toFixed "
    "strip lower upper copy unwrap returning execute limit offset orderBy sort skip "
    "first all scalars one one_or_none scalar scalar_one scalar_one_or_none get_or_404 "
    "first_or_404 unique reverse slice filter filter_by where eq neq order order_by "
    "single maybeSingle throwOnError cursor hint session collation options join "
    "outerjoin leftJoin innerJoin groupBy with_for_update last latest earliest "
    "select_related prefetch_related distinct exclude overrideTypes returns "
    "flat to_list read valueOf normalize mappings fetchall fetchone populate_existing "
    "clone cast refresh reload fresh".split()
)
READS_BODY = frozenset(("json", "formData", "form", "text", "parseBody"))
CONNECTION = re.compile(r"_*(?:db|database|conn|connection|cur|cursor|pool|engine)")
PATH_WRITES = frozenset(("write_bytes", "write_text", "open"))
# In JavaScript, req.data is the job of a queue or the answer of another server.
PYTHON_ONLY = frozenset(
    "POST GET FILES data json form validated_data query_params args".split()
)
SERIALIZES = frozenset("to_dict as_dict to_json serialize".split())
LEAVES_OUT = re.compile(
    r"(?i)_*(?:.*_)?(?:exclu\w*|hidden|hide|private|secrets?|sensitive|omit\w*|ignored?"
    r"|protected|blacklist|serialize_rules)(?:_.*)?"
)
COPIES = frozenset("model_dump dict to_dict items entries copy get json".split())
ONE_OF = frozenset(("find", "at", "pop", "shift", "findLast"))
CONVERTS = frozenset(
    "Number parseInt parseFloat String Decimal int float str round abs BigInt "
    "Number.parseInt Number.parseFloat Math.round Math.floor Math.ceil Math.abs "
    "Math.trunc decimal.Decimal dict list JSON.parse JSON.stringify json.loads "
    "json.dumps structuredClone jsonable_encoder fastapi.encoders.jsonable_encoder "
    "Promise.resolve toNumber Object.values Array.from Object.fromEntries "
    "Object.freeze escape unquote Money".split()
)
MERGES = frozenset(
    "Object.assign _.extend _.merge _.assign _.defaults lodash.merge lodash.extend "
    "lodash.assign extend merge".split()
)
STRIPE = re.compile(r"(?i)stripe")
SQL_READ = re.compile(
    r"(?is)\s*select\s+(?P<columns>.{1,1000}?)\s+from\s+[\"\x60]?(?:\w+[\"\x60]?\.[\"\x60]?)?(?P<table>\w+)"
)
SQL_INSERT = re.compile(
    r"(?is)\s*insert\s+(?:or\s+\w+\s+)?into\s+[\"\x60]?(?:\w+\.)?(?P<table>\w+)[\"\x60]?\s*"
    r"\((?P<columns>[^()]{1,2000})\)\s*values\s*\((?P<values>.{1,2000}?)\)"
)
SQL_UPDATE = re.compile(
    r"(?is)\s*update\s+[\"\x60]?(?:\w+\.)?(?P<table>\w+)[\"\x60]?\s+set\s+(?P<sets>.{1,2000}?)"
    r"(?:\s+where\b|\s+returning\b|$)"
)


class Meaning:
    __slots__ = ()


@dataclass(slots=True, eq=False)
class In(Meaning):
    """What a visitor sent. path: the names on the way from the whole of it.

    allow: names that a schema lets through, with the values it allows or None; or
    UNKNOWN_SCHEMA. drop: names that were taken out.
    """

    kind: str
    file: str
    line: int
    path: tuple = ()
    allow: object = None
    drop: frozenset = frozenset()
    label: str = ""
    form: bool = False
    base: object = None
    loose: bool = False  # allow is only a type, which stops nothing at run time

    @property
    def last(self):
        named = (p for p in reversed(self.path) if p != "[]" and not p.isdigit())
        return next(named, self.label)

    def allows(self, name):
        if name in self.drop:
            return False
        return not isinstance(self.allow, dict) or name in self.allow


@dataclass(slots=True, eq=False)
class Rec(Meaning):
    """A stored record. only: the fields that were asked for, or None for all."""

    model: object
    file: str
    line: int
    only: object = None
    drop: frozenset = frozenset()
    joined: dict = field(default_factory=dict)
    made: bool = False  # just created, so hidden fields are still in it
    plain: bool = False  # already a plain object: nothing hides fields any more


@dataclass(slots=True, eq=False)
class FieldOf(Meaning):
    rec: Rec
    name: str
    line: int


@dataclass(slots=True, eq=False)
class Obj(Meaning):
    pairs: tuple


@dataclass(slots=True, eq=False)
class Many(Meaning):
    """kind: any (one of them), mix (made of them) or list."""

    kind: str
    items: tuple


@dataclass(slots=True, eq=False)
class Lit(Meaning):
    value: object


@dataclass(slots=True, eq=False)
class Without(Meaning):
    base: Meaning
    names: frozenset


@dataclass(slots=True, eq=False)
class Fun(Meaning):
    file: str
    body: object
    frame: object = None
    this: object = None


@dataclass(slots=True, eq=False)
class Cls(Meaning):
    file: str
    kind: object


@dataclass(slots=True, eq=False)
class Inst(Meaning):
    """An object of a class of the project. given: what went into its constructor."""

    cls: Cls
    given: object = None


@dataclass(slots=True, eq=False)
class Kept(Meaning):
    """A model itself, such as User in User.findOne()."""

    model: object


@dataclass(slots=True, eq=False)
class Lib(Meaning):
    name: str


@dataclass(slots=True, eq=False)
class Par(Meaning):
    """A parameter of which nobody knows what it gets."""

    name: str
    type: object
    file: str
    body: object


@dataclass(slots=True, eq=False)
class Of(Meaning):
    base: Meaning
    name: str
    line: int = 0


@dataclass(slots=True, eq=False)
class Res(Meaning):
    """The result of a call that is not known better."""

    what: Meaning
    args: tuple
    named: dict
    file: str
    line: int


@dataclass(slots=True, eq=False)
class Test(Meaning):
    operator: str
    items: tuple


@dataclass(slots=True, eq=False)
class Session(Meaning):
    """The signed-in user, or what belongs to it. rec: its record, if it is one."""

    name: str = ""
    rec: object = None


@dataclass(slots=True, eq=False)
class Shape(Meaning):
    """A schema that names the entries it lets through: {name: allowed values or None}."""

    fields: dict


@dataclass(slots=True, eq=False)
class Write(Meaning):
    """A record is created or changed. data: what it gets, as a list."""

    model: object
    data: tuple
    op: str
    api: str
    line: int
    file: str


class Frame:
    """The values of parameters while one function is looked at."""

    __slots__ = ("cache", "file", "given", "outer", "this")

    def __init__(self, file, outer=None, this=None):
        self.file, self.outer, self.this = file, outer, this
        self.given, self.cache = {}, {}

    def param(self, key):
        frame = self
        while frame is not None:
            if key in frame.given:
                return frame.given[key]
            frame = frame.outer
        return None


def dotted(meaning):
    """The names of a chain such as stripe.checkout.sessions.create, as far as known."""
    names = []
    while True:
        if isinstance(meaning, Of):
            names.append(meaning.name)
            meaning = meaning.base
        elif isinstance(meaning, Res):
            meaning = meaning.what
        elif isinstance(meaning, Lib):
            names.append(meaning.name)
            break
        elif isinstance(meaning, Par):
            names.append(meaning.name)
            break
        elif isinstance(meaning, Session):
            names.append("session")
            break
        elif isinstance(meaning, Inst):
            names.append(meaning.cls.kind.name)
            break
        elif isinstance(meaning, Many) and meaning.items:
            meaning = next((i for i in meaning.items if i is not None), None)
        else:
            break
    return ".".join(reversed(names))


def chain(meaning):
    """[(name, args or None, named)] from the root to the end, and the root."""
    found = []
    while True:
        if isinstance(meaning, Of):
            found.append((meaning.name, None, {}))
            meaning = meaning.base
        elif isinstance(meaning, Res):
            call, what = meaning, meaning.what
            if isinstance(what, Of):
                found.append((what.name, call.args, call.named))
                meaning = what.base
            else:
                found.append(("", call.args, call.named))
                meaning = what
        else:
            break
    return meaning, found[::-1]


def one(meaning, kind):
    """The meaning itself, or the first of several, if it is of this kind."""
    if isinstance(meaning, kind):
        return meaning
    if isinstance(meaning, Many) and meaning.kind == "any":
        for item in meaning.items:
            if (found := one(item, kind)) is not None:
                return found
    return None


def field_in(meaning, names):
    return isinstance(meaning, FieldOf) and meaning.name in names


def holds_record(meaning):
    """Whether this is a stored record, or an object with all fields of one."""
    if isinstance(meaning, Obj):
        return any(key is None and one(v, Rec) for key, v in meaning.pairs)
    return one(meaning, Rec) is not None


def several(kind, items):
    items = tuple(items)[:MAX_PARTS]
    if kind == "any":
        flat = []
        for item in items:
            flat += (
                item.items if isinstance(item, Many) and item.kind == "any" else [item]
            )
        items = tuple(i for i in flat if i is not None)[:MAX_PARTS]
        if len(items) < 2:
            return items[0] if items else None
    return Many(kind, items)


def fixed_texts(value):
    """The fixed texts in one expression."""
    waiting, found = [value], set()
    for _ in range(5_000):
        if not waiting:
            break
        item = waiting.pop()
        if isinstance(item, tuple):
            if len(item) == 2 and item[0] == "lit" and isinstance(item[1], str):
                found.add(item[1])
            else:
                waiting += item
    return found


def leaves(meaning, limit=200):
    """What a value is made of, without what only chose or tested it."""
    waiting, found = [meaning], []
    while waiting and len(found) < limit:
        item = waiting.pop()
        if isinstance(item, Many):
            waiting += reversed(item.items)
        elif isinstance(item, Without):
            waiting.append(item.base)
        elif isinstance(item, Obj):
            waiting += [value for _, value in reversed(item.pairs)]
        elif item is not None:
            found.append(item)
    return found


class Reader:
    """Turns expressions into meanings. One for the whole project."""

    def __init__(self, project, values, known, declared=None, held=None):
        self.project, self.values, self.models = project, values, known
        self.steps = self.depth = self.level = 0
        self.until, self.cut = MAX_EACH, False
        self.end = time.process_time() + EACH_SECONDS
        self.results, self.stopped = {}, 0  # of functions, and how many were cut off
        used = crypto_registry._memory()
        self.enough, self.most = used + MEMORY, used + 2 * MEMORY
        self.modules, self.running = {}, set()
        self.g, self.g_records = None, {}  # what Flask keeps for one request
        self.signs = {}  # {(id of a value, depth): (the value, its sign)}
        self.classes = {}
        self.declared, self.held = declared or {}, held or {}
        for path, found in values.items():
            for name, kind in found.classes.items():
                self.classes.setdefault(name, []).append(Cls(path, kind))
        self.touched = set()  # places of a body from which a password is read
        self.proves = None  # tells whether a test leaves only people with rights
        self.signed = set()  # functions that use the signed-in user
        self.resolved = {}
        self.entries = {}  # with the object and the frame, so that no id is used again

    def fresh(self, each=MAX_EACH):
        """Begin with a new function, which gets its own share of the steps."""
        self.entries.clear()
        self.signs.clear()
        if crypto_registry._memory() > self.enough:
            self.results.clear()  # They only save time, and gather over a project.
            gc.collect()
            self.enough = max(self.enough, crypto_registry._memory() + MEMORY // 4)
        self.cut = self.steps >= MAX_STEPS
        self.until = min(self.steps + each, MAX_STEPS)
        self.end = time.process_time() + EACH_SECONDS

    def spent(self):
        """Count one step. True if the function has used up its steps or its time."""
        self.steps += 1
        if not self.steps % 64 and time.process_time() > self.end:
            self.until = self.steps  # Nothing more for this function.
        if not self.steps % 4096 and crypto_registry._memory() > self.most:
            self.results.clear()
            self.until = self.steps
        return self.steps > self.until

    # Names

    def module(self, path):
        if path not in self.modules:
            self.modules[path] = Frame(path)
        return self.modules[path]

    def named(self, path, name, line=0):
        key = path, name
        if key in self.resolved:
            return self.resolved[key]
        self.resolved[key] = None  # A name that needs itself is not known.
        found = self.resolved[key] = self._named(path, name)
        if self.cut:
            del self.resolved[key]  # It may not have been read in full.
        return found

    def _named(self, path, name):
        target = self.project.resolve(path, name)
        if target is None:
            here = self.values.get(path)
            if here and (name in here.names or name in here.classes):
                return self.defined(path, name)
            return Lib(name)
        if target.path is None:
            if target.name in (
                "flask_login.current_user",
                "flask_login.utils.current_user",
            ):
                return Session()
            return Lib(target.name)
        if not target.name:
            only = [
                m
                for m in self.models.all
                if m.path == target.path and m.source != "sql"
            ]
            if len(only) == 1:
                return Kept(only[0])
            return Of(Lib("module"), target.path)
        return self.defined(target.path, target.name)

    def defined(self, path, name):
        first, _, rest = name.partition(".")
        here = self.values.get(path)
        found = None
        model = self.models.at(path, first)
        if model is not None and model.source != "sql":
            found = Kept(model)
        else:
            model = None
        if here is None:
            return found
        if first in here.classes:
            cls = Cls(path, here.classes[first])
            found = Kept(replace_class(model, cls)) if model else cls
        elif found is None and first in here.names:
            found = self.read(here.names[first], self.module(path))
        elif found is None and first == "default":
            only = [m for m in self.models.all if m.path == path and m.source != "sql"]
            found = Kept(only[0]) if len(only) == 1 else None
        for part in rest.split(".") if rest else ():
            found = self.attr(found, part, 0, self.module(path))
        return found

    def class_named(self, name, path):
        """The class with this name that is nearest: imported, or the only one."""
        if not name:
            return None
        found = self.named(path, name)
        if isinstance(found, Cls):
            return found
        if isinstance(found, Kept):
            return found
        some = self.classes.get(name.rpartition(".")[2], ())
        return some[0] if len(some) == 1 else None

    # Expressions

    def read(self, value, frame):
        if value is None:
            return None
        key = id(value)
        if key in frame.cache:
            return frame.cache[key][1]
        if self.spent() or self.level > MAX_LEVELS:
            self.cut = True
            return None
        self.level += 1
        try:
            found = getattr(self, "_" + value[0])(value, frame)
        finally:
            self.level -= 1
        if not self.cut:
            frame.cache[key] = value, found
        return found

    def _when(self, value, frame):
        """What only somebody with a right puts into an object."""
        for test, holds in value[2]:
            if self.proves is not None and self.proves(self.read(test, frame), holds):
                return Lib("chosen by somebody with a right")
        return self.read(value[1], frame)

    def _name(self, value, frame):
        return self.named(frame.file, value[1], value[2])

    def _this(self, value, frame):
        if frame.this is not None:
            return frame.this
        here = self.values[frame.file].classes.get(value[1])
        return Inst(Cls(frame.file, here)) if here else None

    def _param(self, value, frame):
        given = frame.param((frame.file, value[1], value[2]))
        if given is not None:
            return given
        body = self.values[frame.file].bodies[value[1]]
        name, kind = body.parameters[value[2]]
        if name in ("self", "cls") and body.owner:
            here = self.values[frame.file].classes.get(body.owner)
            if here:
                cls = Cls(frame.file, here)
                return (
                    Inst(cls)
                    if name == "self"
                    else self.defined(frame.file, body.owner)
                )
        return Par(name, kind, frame.file, body)

    def _attr(self, value, frame):
        base = self.read(value[1], frame)
        if (
            isinstance(base, Of)
            and isinstance(base.base, Lib)
            and base.base.name == "module"
        ):
            names, first = [value[2]], value[1]
            while first and first[0] == "attr":
                names.append(first[2])
                first = first[1]
            if first and first[0] == "name":
                return self.named(frame.file, ".".join([first[1], *reversed(names)]))
        return self.attr(base, value[2], value[3], frame)

    def _item(self, value, frame):
        return self.item(self.read(value[1], frame))

    def _obj(self, value, frame):
        pairs = [(key, self.read(v, frame)) for key, v in value[1]]
        if any(key == "*" for key, _ in pairs) and holds_record(Obj(tuple(pairs))):
            # record[key] = change(record[key]) sets a field and no other record.
            for i, (key, item) in enumerate(pairs):
                if key == "*" and isinstance(item, Many):
                    left = [part for part in item.items if not holds_record(part)]
                    pairs[i] = key, several(item.kind, left)
                elif key == "*" and holds_record(item):
                    pairs[i] = key, None
        return Obj(tuple(pairs))

    def _list(self, value, frame):
        return several("list", [self.read(v, frame) for v in value[1]])

    def _any(self, value, frame):
        return several("any", [self.read(v, frame) for v in value[1]])

    def _mix(self, value, frame):
        return several("mix", [self.read(v, frame) for v in value[1]])

    def _lit(self, value, frame):
        return Lit(value[1])

    def _spread(self, value, frame):
        return self.read(value[1], frame)

    def _without(self, value, frame):
        names = []
        for name in value[2]:
            if not isinstance(name, str):
                # for (const name of HIDDEN) delete user[name]
                some = leaves(self.read(name, frame))
                fixed = [i.value for i in some if isinstance(i, Lit)]
                known = fixed and len(fixed) == len(some)
                names += map(str, fixed) if known else ("*",)
            else:
                names.append(name)
        return self.less(self.read(value[1], frame), names)

    def _test(self, value, frame):
        return Test(value[1], tuple(self.read(v, frame) for v in value[2]))

    def _func(self, value, frame):
        body = self.values[frame.file].bodies[value[1]]
        return Fun(frame.file, body, frame, frame.this)

    def _call(self, value, frame):
        what = self.read(value[1], frame)
        args, spread = [], []
        for arg in value[2]:
            read = self.read(arg, frame)
            if arg and arg[0] == "spread":
                spread.append(read)
            args.append(read)
        named = {name: self.read(v, frame) for name, v in value[3]}
        if spread:
            named[None] = several("any", spread) if len(spread) > 1 else spread[0]
        return self.call(what, tuple(args), named, frame.file, value[4])

    # Entries

    def less(self, meaning, names):
        names = frozenset(names)
        if "*" in names and isinstance(meaning, In):
            return replace(meaning, allow=UNKNOWN_SCHEMA)
        if isinstance(meaning, In):
            return replace(meaning, drop=meaning.drop | names)
        if isinstance(meaning, Rec):
            left = {k: v for k, v in meaning.joined.items() if k not in names}
            return replace(meaning, drop=meaning.drop | names, joined=left)
        if isinstance(meaning, Many) and meaning.kind != "mix":
            return several(meaning.kind, [self.less(i, names) for i in meaning.items])
        if isinstance(meaning, Obj):
            pairs = []
            for key, value in meaning.pairs:
                if key is None:
                    value = self.less(value, names)
                elif key == "*" and isinstance(value, Many):
                    left = [i for i in value.items if not field_in(i, names)]
                    value = several(value.kind, left)
                elif key == "*" and field_in(value, names):
                    continue
                if key not in names:
                    pairs.append((key, value))
            return Obj(tuple(pairs))
        return Without(meaning, names) if meaning is not None else None

    def item(self, base):
        if isinstance(base, In):
            path = (*base.path, "[]")
            return replace(
                base, path=path, allow=None, drop=frozenset(), base=base, loose=False
            )
        if isinstance(base, Many):
            if base.kind == "list":
                return several("any", base.items)
            return several(base.kind, [self.item(i) for i in base.items])
        if isinstance(base, (Rec, Session)):
            return base
        if isinstance(base, Obj):
            if holds_record(base):
                return base  # {...record}: a list of records looks the same.
            return several("any", [v for _, v in base.pairs])
        return Of(base, "[]") if base is not None else None

    def attr(self, base, name, line, frame):
        if base is None or isinstance(base, Lit) and base.value is None:
            return None
        if isinstance(base, Many):
            if base.kind == "mix":
                # (folder / name).write_bytes(...)
                return Of(base, name, line) if name in PATH_WRITES else None
            if base.kind == "list":
                if name.isdigit() and int(name) < len(base.items):
                    return base.items[int(name)]
                return Of(base, name, line)
            return several("any", [self.attr(i, name, line, frame) for i in base.items])
        if isinstance(base, In):
            return self.sent(base, name, line, frame)
        if isinstance(base, Par):
            return self.requested(base, name, line, frame)
        if isinstance(base, Lib):
            return self.library(base, name, line, frame)
        if isinstance(base, Rec):
            return self.stored(base, name, line)
        if isinstance(base, Obj):
            return self.entry(base, name, line, frame)
        if isinstance(base, Without):
            return (
                None if name in base.names else self.attr(base.base, name, line, frame)
            )
        if isinstance(base, Session):
            return Session(name, base.rec)
        if isinstance(base, (Cls, Inst)):
            return self.member(base, name, line, frame)
        if isinstance(base, Kept):
            cls = getattr(base.model, "cls", None)
            if cls is not None and (name in cls.kind.methods):
                return self.member(cls, name, line, frame)
            here = self.values.get(base.model.path)
            given = here.names.get(name) if here else None
            if given and given[0] == "func" and here.bodies[given[1]].exported:
                # module.exports = model("User", schema); module.exports.create = ...
                return self.read(given, self.module(base.model.path))
            return Of(base, name, line)
        if isinstance(base, Of) and base.name in ("request", "req"):
            root = base.base
            if (
                isinstance(root, Par)
                and root.name in CONTEXTS
                and name not in READS_BODY
            ):
                return self.of_request(name, line, frame, root)
        return Of(base, name, line)

    def entry(self, base, name, line, frame):
        """One entry of an object. Objects made from each other are asked only once."""
        key = id(base), name, line, id(frame)
        if key in self.entries:
            return self.entries[key][2]
        if self.spent():
            self.cut = True
            return None
        found = self.looked_up(base, name, line, frame)
        if not self.cut:
            self.entries[key] = base, frame, found
        return found

    def looked_up(self, base, name, line, frame):
        found = []
        for key, value in reversed(base.pairs):
            if key == name:
                found.append(value)
                break
            if key is None:
                inner = self.attr(value, name, line, frame)
                if inner is not None:
                    found.append(inner)
                    if isinstance(value, (Rec, Obj)):
                        break
            elif key == "*" and value is not None:
                some = value.items if isinstance(value, Many) else (value,)
                found += [i for i in some if not holds_record(i)]
        return several("any", found)

    def sent(self, base, name, line, frame):
        if name == "length" or not base.allows(name) and name not in COPIES:
            return None
        if models.protects(name) == models.SECRET:
            self.touched.add((base.file, base.line, base.label))
        return replace(
            base,
            base=base,
            path=(*base.path, name),
            allow=None,
            loose=False,
            drop=frozenset(),
            file=frame.file if frame and line else base.file,
            line=line or base.line,
        )

    def stored(self, base, name, line):
        if name in ("_doc", "dataValues", "__dict__"):
            return replace(base, plain=True)
        if name in base.joined:
            return base.joined[name]
        if name.isdigit() or name in ("rows", "row", "0", "items"):
            return base
        found = base.model.find(name)
        if found is None:
            return Of(base, name, line)
        if name in base.drop or base.only is not None and name not in base.only:
            return None
        if found.relation:
            other = self.models.find(found.relation, base.model.path)
            return Rec(other, base.file, base.line) if other else None
        return FieldOf(base, name, line)

    def requested(self, base, name, line, frame):
        low = base.name.lower()
        kind = base.type if isinstance(base.type, str) else ""
        if low in REQUESTS or REQUEST_TYPES.fullmatch(kind):
            return self.of_request(name, line, frame, base)
        if low == "event" and name == "body":
            return In("body", frame.file if frame else base.file, line)
        if low in CONTEXTS and name in ("session", "user", "auth", "currentUser"):
            self.signed.add((base.file, base.body.number))
            return Session(name)
        return Of(base, name, line)

    def of_request(self, name, line, frame, root):
        kinds = {
            "body": "body",
            "POST": "body",
            "data": "body",
            "json": "body",
            "form": "body",
            "validated_data": "body",
            "query": "query",
            "GET": "query",
            "query_params": "query",
            "args": "query",
            "params": "path",
            "file": "file",
            "files": "file",
            "FILES": "file",
            "cookies": "cookie",
            "headers": "header",
        }
        if name in READS_BODY or name in ("valid", "bodyParser"):
            return Of(root, name, line)
        file = frame.file if frame else getattr(root, "file", "")
        if name in kinds and (file.endswith(".py") or name not in PYTHON_ONLY):
            return In(kinds[name], file, line)
        if name in ("user", "session", "auth", "userId", "currentUser", "admin", "id"):
            if isinstance(root, Par):
                self.signed.add((root.file, root.body.number))
            return Session(name)
        if name in ("request", "req"):
            return root
        return Of(root, name, line)

    def library(self, base, name, line, frame):
        full = f"{base.name}.{name}"
        if base.name == "flask.request" and frame:
            if name in ("json", "form", "values"):
                return In("body", frame.file, line, form=name == "form")
            if name in ("args", "files", "headers", "cookies"):
                kind = {"args": "query", "files": "file", "headers": "header"}
                return In(kind.get(name, "cookie"), frame.file, line)
        if base.name == "trpc.ctx" and name in ("session", "user", "auth", "userId"):
            return Session(name)
        if base.name == "flask.g":
            if CONNECTION.fullmatch(name):
                return Of(base, name, line)
            return self.in_g(name)
        if base.name in ("flask_login.current_user", "flask.session"):
            return Session(name)
        if base.name == "flask_login.current_user" or base.name == "flask.current_user":
            return Session(name)
        return Lib(full)

    def in_g(self, name):
        """What g.name = ... keeps for one request: often the record of who signed in."""
        if self.g is None:
            self.g = {}
            for path, values in self.values.items():
                for body in values.bodies:
                    for does in body.does:
                        if does.kind == "set" and does.name and does.value:
                            kept = self.read(does.value, self.module(path))
                            if isinstance(kept, Lib) and kept.name == "flask.g":
                                self.g.setdefault(does.name, []).append((path, does))
        if name not in self.g_records:
            self.g_records[name] = None  # g.a = g.a or ...
            some = (
                one(self.read(does.new, Frame(path)), Rec)
                for path, does in self.g.get(name, ())[:8]
            )
            self.g_records[name] = next((rec for rec in some if rec), None)
        rec = self.g_records[name]
        if rec is None:
            return Session(name)
        return Session("", rec) if models.person(rec.model) else rec

    def member(self, base, name, line, frame):
        """A method, or a field that the class gives to its objects."""
        cls = base if isinstance(base, Cls) else base.cls
        this = base if isinstance(base, Inst) else None
        here = cls
        for _ in range(6):
            if name in here.kind.methods:
                body = self.values[here.file].bodies[here.kind.methods[name]]
                return Fun(here.file, body, self.module(here.file), this)
            if name in here.kind.fields and not isinstance(
                here.kind.fields[name], type(None)
            ):
                value = here.kind.fields[name]
                if isinstance(value, tuple) and this is None:
                    return self.read(value, self.module(here.file))
            following = [self.class_named(b, here.file) for b in here.kind.bases]
            following = [
                f for f in following if isinstance(f, Cls) and f.kind is not here.kind
            ]
            if not following:
                break
            here = following[0]
        if this is not None:
            if (model := self.models.at(cls.file, cls.kind.name)) and model.find(name):
                return FieldOf(Rec(model, cls.file, cls.kind.line), name, line)
            stored = self.held.get(cls.file, {}).get(name)
            if stored:
                kept = self.class_named(stored, cls.file)
                if kept is None:
                    model = self.models.find(
                        re.sub(r"(?:Document|Entity)$", "", stored)
                    )
                    kept = Kept(model) if model else None
                if isinstance(kept, Kept):
                    return kept
            kind = cls.kind.types.get(name)
            if kind:
                found = self.class_named(kind, cls.file)
                if isinstance(found, Cls):
                    return Inst(found)
            guess = name[:1].upper() + name[1:]
            some = self.classes.get(guess.lstrip("_"), ())
            if len(some) == 1 and some[0].kind.methods:
                return Inst(some[0])
            inside = this.given
            if isinstance(inside, Obj) and (
                value := self.entry(inside, name, line, frame)
            ):
                return value
        return Of(base, name, line)

    # Calls

    def call(self, what, args, named, file, line):
        if isinstance(what, Many) and what.kind == "any":
            some = [self.call(i, args, named, file, line) for i in what.items[:6]]
            return several("any", some)
        plain = Res(what, args, named, file, line)
        if isinstance(what, In):
            # What looked like an entry is a method: body.items() or body.get("role")
            if what.base is None:
                return None
            what = Of(what.base, what.path[-1], what.line)
            found = self.method(what, plain, file, line)
            return found if found is not None else plain
        if isinstance(what, Fun):
            return self.returned(what, args, named)
        if isinstance(what, Cls):
            return self.construct(what, args, named, file, line)
        if isinstance(what, Kept):
            return self.record(what.model, args, named, file, line)
        if isinstance(what, Lib):
            return self.known(what.name, plain, file, line)
        if isinstance(what, Of):
            found = self.method(what, plain, file, line)
            if found is not None:
                return found
            text = dotted(what)
            if text and SESSION.fullmatch(text):
                return Session()
        return plain

    def construct(self, cls, args, named, file, line):
        """Class(...) of the project: a schema, a data class or a service."""
        if None in named and not args[:-1]:
            shape = self.shape(cls)
            whole = one(named[None], In)
            if whole is not None and shape:
                return self.narrow(whole, shape)
        pairs = [(k, v) for k, v in named.items() if k is not None]
        if None in named:
            pairs.insert(0, (None, named[None]))
        return Inst(cls, Obj(tuple(pairs)))

    def record(self, model, args, named, file, line):
        """new User({...}) and User(name=...): a record that is about to be stored."""
        return Rec(model, file, line, made=True)

    def narrow(self, whole, names):
        """An input of which only these names go on: {name: allowed values or None}."""
        allow = names if whole.loose else self.both(whole.allow, names)
        return replace(whole, allow=allow, loose=False)

    @staticmethod
    def both(old, new):
        if isinstance(old, dict) and isinstance(new, dict):
            return {k: v or new[k] for k, v in old.items() if k in new}
        return new if new is not None else old

    def returned(self, function, args, named):
        """What a function of the project gives back for these arguments."""
        body = function.body
        key = function.file, body.number
        if self.depth >= MAX_CALLS or key in self.running:
            self.stopped += 1
            return None
        same = (
            *key,
            id(function.frame),
            sign(function.this, self.signs),
            *(sign(value, self.signs) for value in args),
            *((name, sign(value, self.signs)) for name, value in named.items()),
        )
        if same in self.results:
            return self.results[same][0]
        stopped = self.stopped
        frame = self.enter(function, args, named)
        self.running.add(key)
        self.depth += 1
        try:
            found = [
                self.read(d.value, frame)
                for d in body.does
                if d.kind == "return" and not nothing(d.value, d.guards)
            ]
        finally:
            self.running.discard(key)
            self.depth -= 1
        found = several("any", found)
        if not self.cut and stopped == self.stopped:
            # What the key was made from is kept, so that no id is used again.
            self.results[same] = found, function, args, named
        return found

    def enter(self, function, args, named, blank=False):
        """A Frame for a call of a function."""
        body = function.body
        frame = Frame(function.file, function.frame, function.this)
        parameters = body.parameters
        start = 0
        if parameters and parameters[0][0] in ("self", "cls") and body.owner:
            start = 1
            if function.this is not None:
                frame.given[function.file, body.number, 0] = function.this
        plain = [a for a in args]
        for position in range(start, len(parameters)):
            name, _ = parameters[position]
            value = None
            if position - start < len(plain):
                value = plain[position - start]
            elif name in named:
                value = named[name]
            elif position in body.defaults:
                value = self.read(body.defaults[position], self.module(function.file))
            if value is not None:
                frame.given[function.file, body.number, position] = value
        return frame

    def apply(self, function, *args):
        """The result of a callback."""
        if isinstance(function, Fun):
            return self.returned(function, args, {})
        return None

    def known(self, name, plain, file, line):
        """Calls of libraries and builtins by name."""
        args, named = plain.args, plain.named
        first = args[0] if args else None
        last = name.rpartition(".")[2]
        if name == "Object.fromEntries" and (made := self.from_pairs(first)):
            return made
        if name in CONVERTS or last in ("jsonable_encoder",):
            return first
        if name in MERGES or name == "Object.assign":
            return Obj(tuple((None, a) for a in args))
        if name in ("Object.entries", "Object.keys") and first is not None:
            if isinstance(first, In):
                return (
                    first  # Its entries stand for the names as well as for the values.
                )
            if name == "Object.entries":
                return several("list", [several("list", [None, self.item(first)])])
        if last in ("getTableColumns", "getColumns") and isinstance(first, Kept):
            fields = first.model.fields.values()
            return Obj(tuple((f.name, Of(first, f.name, line)) for f in fields))
        if last in ("pick", "omit") and len(args) > 1:
            names = [
                i.value for i in leaves(several("list", args[1:])) if isinstance(i, Lit)
            ]
            names = [str(n) for n in names]
            if last == "omit":
                return self.less(first, names)
            whole = one(first, In)
            if whole is not None:
                return self.narrow(whole, dict.fromkeys(names))
            stored = one(first, Rec)
            if stored is not None:
                return replace(stored, only=frozenset(names))
            return None
        if name in ("flask.request.get_json", "flask.request.form.to_dict"):
            return In("body", file, line, form="form" in name)
        if last == "matchedData":
            return In("body", file, line, allow=UNKNOWN_SCHEMA)
        if last in ("readBody", "readValidatedBody"):
            allow = UNKNOWN_SCHEMA if "Valid" in last else None
            return In("body", file, line, allow=allow)
        if name in (
            "flask.jsonify",
            "Promise.all",
            "vars",
            "dataclasses.asdict",
            "asdict",
        ):
            if name == "Promise.all" or len(args) == 1:
                return first
            return Obj(tuple(named.items()))
        if last == "model_to_dict" and args:
            stored = one(first, Rec)
            return replace(stored, plain=True) if stored else None
        if name in ("getattr",) and len(args) > 1 and isinstance(args[1], Lit):
            return self.attr(first, str(args[1].value), line, self.module(file))
        if SESSION.fullmatch(name):
            return Session()
        if last in ("get_object_or_404", "get_list_or_404") and (
            kept := one(first, Kept)
        ):
            return Rec(kept.model, file, line)
        found = self.database(plain, file, line)
        return found if found is not None else plain

    def from_pairs(self, pairs):
        """Object.fromEntries(FIELDS.map((name) => [name, body[name]]))"""
        if not isinstance(pairs, Many) or pairs.kind != "list" or len(pairs.items) != 1:
            return None
        pair = pairs.items[0]
        if not isinstance(pair, Many) or pair.kind != "list" or len(pair.items) != 2:
            return None
        names = leaves(pair.items[0])
        if not names or not all(isinstance(i, Lit) for i in names):
            return None
        value = one(pair.items[1], In)
        if value is None or value.path[-1:] != ("[]",) or value.base is None:
            return None
        return self.narrow(value.base, dict.fromkeys(str(i.value) for i in names))

    def method(self, what, plain, file, line):
        """A method of a value that is known at least in part."""
        base, name, args = what.base, what.name, plain.args
        first = args[0] if args else None
        if isinstance(base, Many) and base.kind == "any":
            found = [
                self.call(Of(i, name, what.line), args, plain.named, file, line)
                for i in base.items
                if i is not None
            ]
            return several("any", found)
        if isinstance(base, Par):
            low = base.name.lower()
            kind = base.type if isinstance(base.type, str) else ""
            if low in REQUESTS or REQUEST_TYPES.fullmatch(kind) or low in CONTEXTS:
                if name in READS_BODY:
                    if low not in CONTEXTS:
                        return In("body", file, line, form="orm" in name)
                if name == "valid":
                    return In("body", file, line, allow=UNKNOWN_SCHEMA)
        if (
            isinstance(base, Of)
            and isinstance(base.base, Par)
            and base.name in ("req", "request")
        ):
            if name in READS_BODY:
                return In("body", file, line, form="orm" in name)
            if name == "valid":
                return In("body", file, line, allow=UNKNOWN_SCHEMA)
        if name in (
            "parse",
            "parseAsync",
            "safeParse",
            "safeParseAsync",
            "validate",
            "validateAsync",
            "validateSync",
            "cast",
            "model_validate",
            "parse_obj",
            "load",
            "validated",
        ):
            found = self.checked(base, name, first)
            if found is not None:
                return found
        if name in ("get", "pop", "getAll", "getlist", "getOne") and isinstance(
            first, Lit
        ):
            if isinstance(base, (In, Obj)) and isinstance(first.value, str):
                return self.attr(base, first.value, line, Frame(file))
        if name in ("map", "flatMap") and isinstance(first, Fun):
            return several("list", [self.apply(first, self.item(base))])
        if name == "reduce" and isinstance(first, Fun):
            result = self.returned(first, (None, self.item(base)), {})
            return several("mix", (result, args[1] if len(args) > 1 else None))
        if name == "then" and isinstance(first, Fun):
            return self.apply(first, base)
        if isinstance(base, Rec):
            return self.on_record(base, name, plain)
        if isinstance(base, In) and name == "filter" and isinstance(first, Fun):
            return self.filtered(base, first)
        if isinstance(base, In):
            if name in SAME or name in (
                "dict",
                "model_dump",
                "to_dict",
                "items",
                "entries",
                "values",
                "replace",
                "split",
                "concat",
                "format",
            ):
                return (
                    self.dumped(base, plain) if "du" in name or name == "dict" else base
                )
            return self.item(base) if name in ONE_OF else None
        if isinstance(base, Inst) and name in ("dict", "model_dump", "to_dict"):
            return base.given
        if isinstance(base, Many) and base.kind == "list":
            if name in ONE_OF:
                return self.item(base)
            if name in SAME or name == "concat":
                return base
        if name == "slice" and isinstance(base, (Lib, FieldOf, Session)):
            return Of(plain, "part")  # key.slice(0, 4) does not give the key away.
        if isinstance(base, Obj) and name in SAME:
            return base
        found = self.database(plain, file, line)
        if found is not None:
            return found
        if isinstance(base, Lib) and base.name in ("_", "lodash"):
            return self.known(f"_.{name}", plain, file, line)
        return None

    def filtered(self, base, function):
        """Object.keys(body).filter((name) => allowed.includes(name))"""
        for test in leaves(self.apply(function, self.item(base))):
            what = test.what if isinstance(test, Res) else None
            if isinstance(what, Of) and what.name in ("includes", "has"):
                names = [str(i.value) for i in leaves(what.base) if isinstance(i, Lit)]
                if isinstance(what.base, Res) and what.base.args:  # new Set([...])
                    names = [
                        str(i.value)
                        for i in leaves(what.base.args[0])
                        if isinstance(i, Lit)
                    ]
                allow = dict.fromkeys(names) if names else UNKNOWN_SCHEMA
                return replace(base, allow=allow, loose=False)
        return base

    def dumped(self, base, plain):
        """model_dump(include={...}, exclude={...})"""
        taken = plain.named.get("exclude")
        kept = plain.named.get("include")
        names = (
            [str(i.value) for i in leaves(taken) if isinstance(i, Lit)] if taken else ()
        )
        base = self.less(base, names) if names else base
        if kept:
            names = [str(i.value) for i in leaves(kept) if isinstance(i, Lit)]
            base = self.narrow(base, dict.fromkeys(names))
        return base

    # Schemas

    def checked(self, schema, name, given):
        """What a schema lets through. A schema nobody can read may let anything through."""
        whole = one(given, In)
        if whole is None:
            return given if one(given, Rec) is None and given is not None else None
        shape = self.shape(schema)
        if shape is None:
            known = whole.allow is not None and not whole.loose
            allow = whole.allow if known else UNKNOWN_SCHEMA
            found = replace(whole, allow=allow, loose=False)
        else:
            found = self.narrow(whole, shape)
        if name.startswith("safeParse"):
            return Obj((("data", found),))
        if name == "validate":
            return Obj((("value", found), (None, found)))
        return found

    def shape(self, schema, level=0):
        """{name: allowed values or None} of a schema, or None."""
        if schema is None or level > 12:
            return None
        if isinstance(schema, Shape):
            return schema.fields
        if isinstance(schema, Many):
            found = [self.shape(i, level + 1) for i in schema.items]
            found = [f for f in found if f is not None]
            return {k: v for f in found for k, v in f.items()} if found else None
        if isinstance(schema, (Cls, Inst)):
            return self.class_shape(schema if isinstance(schema, Cls) else schema.cls)
        if isinstance(schema, Obj):
            return self.json_shape(schema)
        if not isinstance(schema, Res):
            return None
        what = schema.what
        name = what.name if isinstance(what, (Of, Lib)) else ""
        last = name.rpartition(".")[2]
        base = what.base if isinstance(what, Of) else None
        first = schema.args[0] if schema.args else None
        if last in (
            "object",
            "strictObject",
            "interface",
            "shape",
            "keys",
        ) and isinstance(first, Obj):
            found = (
                dict(self.shape(base, level + 1) or {})
                if last in ("shape", "keys")
                else {}
            )
            for key, value in first.pairs:
                if key is None:
                    found.update(self.shape(value, level + 1) or {})
                else:
                    found[key] = self.choices(value)
            return found
        if last in ("createInsertSchema", "createUpdateSchema", "createSelectSchema"):
            kept = one(first, Kept)
            return dict.fromkeys(kept.model.fields) if kept else None
        if base is None:
            return None
        if last in ("passthrough", "loose", "catchall"):
            return None
        inner = self.shape(base, level + 1)
        if inner is None:
            return None
        if last in ("pick", "omit") and isinstance(first, Obj):
            names = {key for key, _ in first.pairs}
            return {k: v for k, v in inner.items() if (k in names) == (last == "pick")}
        if (
            last in ("extend", "merge", "augment", "safeExtend", "and")
            and first is not None
        ):
            more = self.shape(first, level + 1)
            if more is None and isinstance(first, Obj):
                more = {k: self.choices(v) for k, v in first.pairs if k}
            return {**inner, **(more or {})}
        return inner

    def json_shape(self, schema):
        """A JSON schema that lets only its own properties through, or None."""
        properties = self.entry(schema, "properties", 0, None)
        if not isinstance(properties, Obj):
            return None
        if not is_false(self.entry(schema, "additionalProperties", 0, None)):
            return None
        found = {}
        for key, value in properties.pairs:
            allowed = (
                self.entry(value, "enum", 0, None) if isinstance(value, Obj) else None
            )
            texts = [str(i.value) for i in leaves(allowed) if isinstance(i, Lit)]
            found[key] = tuple(texts) or None
        return found

    def choices(self, schema, level=0):
        """The values that z.enum([...]) and z.literal(...) allow, or None for any."""
        if not isinstance(schema, Res) or level > 12:
            return None
        what = schema.what
        last = (what.name if isinstance(what, (Of, Lib)) else "").rpartition(".")[2]
        if last in ("enum", "literal", "oneOf", "valid", "nativeEnum"):
            found = [
                i.value
                for i in leaves(several("list", schema.args))
                if isinstance(i, Lit)
            ]
            return tuple(str(v) for v in found) or ("?",)
        if isinstance(what, Of):
            return self.choices(what.base, level + 1)
        return None

    def class_shape(self, cls):
        """Fields of a pydantic model, with those of its bases."""
        found, here = {}, cls
        for _ in range(6):
            for name in self.declared.get(here.file, {}).get(here.kind.name, ()):
                found.setdefault(name, None)
            for name in (*here.kind.types, *here.kind.fields):
                if name not in ("Config", "Meta", "model_config"):
                    found.setdefault(name, None)
            following = [self.class_named(b, here.file) for b in here.kind.bases]
            following = [f for f in following if isinstance(f, Cls)]
            if not following:
                break
            here = following[0]
        return found

    # Records

    def on_record(self, base, name, plain):
        args = plain.args
        if (own := self.own_method(base, name)) is not None:
            found = self.returned(own, args, plain.named)
            for item in within(found):
                if isinstance(item, Of) and item.name in ("__table__", "__mapper__"):
                    # Goes over all columns
                    return self.left_out(replace(base, plain=True), own.body, plain)
            return found
        if name in SERIALIZES and base.model.path.endswith(".py"):
            return self.left_out(base, self.inherited(base, name), plain)
        if name in ("lean", "toObject", "to_dict", "toJSON"):
            if name == "toObject":
                return replace(base, plain=True, drop=base.drop | base.model.cleaned)
            return replace(base, plain=name == "lean" or base.plain)
        if name in SAME or name in ("save", "json", "get", "update"):
            return base
        if name == "select":
            return self.mongoose_select(base, args)
        if name == "populate":
            return self.populated(base, args)
        if name in ONE_OF or name in ("refetch",):
            return base
        if name == "validate_password":
            return None
        return None

    def own_method(self, base, name):
        """A method such as to_dict() that the class of a record in Python has itself."""
        here = self.values.get(base.model.path)
        kind = here.classes.get(base.model.name) if here else None
        if (
            kind is None
            or name not in kind.methods
            or not base.model.path.endswith(".py")
        ):
            return None
        body = here.bodies[kind.methods[name]]
        return Fun(base.model.path, body, self.module(base.model.path), base)

    def kinds(self, base):
        """The class of a record in Python and all that it is made from."""
        waiting, seen = [(base.model.path, base.model.name)], []
        while waiting and len(seen) < 20:
            path, name = waiting.pop(0)
            here = self.values.get(path)
            kind = here.classes.get(name) if here else None
            if kind is None or (path, kind) in seen:
                continue
            seen.append((path, kind))
            for other in kind.bases:
                found = self.class_named(other, path)
                if isinstance(found, Cls):
                    waiting.append((found.file, found.kind.name))
                elif isinstance(found, Kept):
                    waiting.append((found.model.path, found.model.name))
        return seen

    def inherited(self, base, name):
        """The body of a method that the class of a record has from another class."""
        for path, kind in self.kinds(base):
            if name in kind.methods:
                return self.values[path].bodies[kind.methods[name]]
        return None

    def left_out(self, base, body, plain):
        """A record without the names that its class or the call says to leave out."""
        names = set()
        for given in (*plain.args, *plain.named.values()):
            names |= {str(i.value) for i in leaves(given) if isinstance(i, Lit)}
        for _, kind in self.kinds(base):
            for field_, value in kind.fields.items():
                if LEAVES_OUT.fullmatch(field_):
                    names |= {t.lstrip("-") for t in fixed_texts(value)}
        if body is not None:
            for does in body.does:
                for part in (
                    does.value,
                    does.new,
                    does.key,
                    *(g[0] for g in does.guards),
                ):
                    names |= fixed_texts(part)
        drop = {n for n in names if n in base.model.fields}
        if not drop and (body is None or any(does.guards for does in body.does)):
            drop = {"*"}  # What it leaves out could not be read.
        return replace(base, drop=base.drop | drop)

    def mongoose_select(self, base, args):
        text = " ".join(
            i.value
            for i in leaves(several("list", args))
            if isinstance(i, Lit) and isinstance(i.value, str)
        )
        if isinstance(args[0] if args else None, Obj):
            pairs = [(k, v.value) for k, v in args[0].pairs if k and isinstance(v, Lit)]
            text = " ".join(f"-{k}" if not v else k for k, v in pairs)
        names = text.split()
        if not names:
            return base
        minus = frozenset(n[1:] for n in names if n.startswith("-"))
        chosen = frozenset(n for n in names if n[0] not in "+-")
        if minus and not chosen:
            return replace(base, drop=base.drop | minus)
        plus = [n[1:] for n in names if n.startswith("+")]
        if plus:
            return replace(
                base, plain=base.plain, joined=base.joined, made=True, only=None
            )
        return replace(base, only=chosen)

    def populated(self, base, args):
        """populate("user"), populate("user", "name email") and populate({path, select})"""
        joined = dict(base.joined)
        first = args[0] if args else None
        chosen = args[1] if len(args) > 1 else None
        entries = first.items if isinstance(first, Many) else (first,)
        for entry in entries:
            select = chosen
            if isinstance(entry, Obj):
                pairs = dict(p for p in entry.pairs if p[0])
                select, entry = pairs.get("select"), pairs.get("path")
            if not isinstance(entry, Lit) or not isinstance(entry.value, str):
                continue
            for name in entry.value.split():
                found = base.model.find(name)
                other = (
                    found
                    and found.relation
                    and self.models.find(found.relation, base.model.path)
                )
                if other:
                    record = Rec(other, base.file, base.line)
                    if select is not None:
                        record = self.mongoose_select(record, (select,))
                    joined[name] = record
        return replace(base, joined=joined)

    def database(self, plain, file, line):
        """The record that a call of a database library returns, or None."""
        found = self.operation(plain, file, line)
        return found[0] if found else None

    def written(self, plain, file, line):
        """The Write that a call does, or None."""
        found = self.operation(plain, file, line)
        return found[1] if found else None

    def operation(self, plain, file, line):
        root, parts = chain(plain)
        if not parts or parts[-1][1] is None:
            return None
        for look in (
            self.prisma,
            self.drizzle,
            self.kept,
            self.table,
            self.repository,
            self.raw,
        ):
            found = look(root, parts, file, line)
            if found and (found[0] is not None or found[1] is not None):
                return found
        return None

    def prisma(self, root, parts, file, line):
        name, args, _ = parts[-1]
        if name not in PRISMA_READS and name not in PRISMA_WRITES or len(args) > 1:
            return None
        if len(parts) > 1 and parts[-2][1] is None:
            owner = parts[-2][0]
        elif isinstance(root, Lib) and "." in root.name and len(parts) == 1:
            owner = root.name.rpartition(".")[2]
        else:
            return None
        model = self.models.find(owner, file, ("prisma",))
        if model is None:
            return None
        options = args[0] if args and isinstance(args[0], Obj) else Obj(())
        get = dict(p for p in options.pairs if p[0])
        record = self.chosen(model, get, file, line)
        write = None
        if name in PRISMA_WRITES:
            data = [get.get(k) for k in ("data", "create", "update") if k in get]
            data += [
                self.entry(v, "data", line, None)
                for k, v in options.pairs
                if k is None and isinstance(v, Obj)
            ]
            op = "create" if name.startswith("create") else "update"
            write = Write(model, tuple(data), op, f"prisma.{name}", line, file)
        gives = None if name in ("createMany", "updateMany") else record
        return gives, write

    def chosen(self, model, get, file, line):
        """select, include and omit of Prisma."""
        record = Rec(model, file, line)
        select, include, omit = get.get("select"), get.get("include"), get.get("omit")
        if isinstance(omit, Obj):
            record.drop = frozenset(k for k, v in omit.pairs if k and not is_false(v))
        for asked, limits in ((select, True), (include, False)):
            if not isinstance(asked, Obj):
                if asked is not None and limits:
                    record.only = frozenset()
                continue
            names = [k for k, v in asked.pairs if k and not is_false(v)]
            if limits:
                record.only = frozenset(names)
            for key, value in asked.pairs:
                entry = key and model.find(key)
                other = (
                    entry
                    and entry.relation
                    and self.models.find(entry.relation, model.path, ("prisma",))
                )
                if other and not is_false(value):
                    # user: id ? {select: {name: true}} : false
                    some = value.items if isinstance(value, Many) else (value,)
                    asked = [i for i in some if isinstance(i, Obj)]
                    if not asked or any(is_true(i) for i in some):
                        asked.append(Obj(()))
                    record.joined[key] = several(
                        "any",
                        [
                            self.chosen(
                                other, dict(p for p in i.pairs if p[0]), file, line
                            )
                            for i in asked
                        ],
                    )
        return record

    def drizzle(self, root, parts, file, line):
        names = [p[0] for p in parts]
        for index, (name, args, _) in enumerate(parts):
            if name in ("insert", "update", "delete", "from") and args:
                kept = one(args[0], Kept)
                if kept is None or kept.model.source != "drizzle":
                    continue
                record = Rec(kept.model, file, line)
                if name == "from":
                    before = parts[index - 1] if index else ("", (), {})
                    if before[0] in ("select", "selectDistinct") and before[1]:
                        record.only = self.columns(before[1][0], kept.model)
                    return record, None
                last, given, _ = parts[-1]
                write = None
                if last in ("values", "set", "onConflictDoUpdate") and given:
                    data = given[0]
                    if last == "onConflictDoUpdate" and isinstance(data, Obj):
                        data = self.entry(data, "set", line, None)
                    op = "create" if name == "insert" else "update"
                    write = Write(
                        kept.model, (data,), op, f"drizzle.{name}", line, file
                    )
                if "returning" in names:
                    given = parts[names.index("returning")][1]
                    if given:
                        record.only = self.columns(given[0], kept.model)
                    return record, write
                return (None, write) if write else None
        if names[-1] in ("findFirst", "findMany") and "query" in names[:-1]:
            model = self.models.find(names[-2], file, ("drizzle",))
            if model is None:
                return None
            record = Rec(model, file, line)
            options = parts[-1][1][0] if parts[-1][1] else None
            if isinstance(options, Obj):
                asked = self.entry(options, "columns", line, None)
                if isinstance(asked, Obj):
                    yes = [k for k, v in asked.pairs if k and not is_false(v)]
                    no = [k for k, v in asked.pairs if k and is_false(v)]
                    record.only = frozenset(yes) if yes else None
                    record.drop = frozenset(no)
                wanted = self.entry(options, "with", line, None)
                for key, value in wanted.pairs if isinstance(wanted, Obj) else ():
                    other = key and (
                        self.models.find(key, file, ("drizzle",))
                        or self.models.find(key + "s", file, ("drizzle",))
                    )
                    if other and not is_false(value):
                        inner = Rec(other, file, line)
                        if isinstance(value, Obj) and isinstance(
                            self.entry(value, "columns", line, None), Obj
                        ):
                            asked = self.entry(value, "columns", line, None)
                            yes = [k for k, v in asked.pairs if k and not is_false(v)]
                            inner.only = frozenset(yes) if yes else None
                            inner.drop = frozenset(
                                k for k, v in asked.pairs if k and is_false(v)
                            )
                        record.joined[key] = inner
            return record, None
        return None

    def columns(self, asked, model):
        """select({id: users.id, user: users}): the columns, or all if a table is in it."""
        if isinstance(asked, Many) and asked.kind == "any":
            some = [self.columns(item, model) for item in asked.items]
            return None if None in some else frozenset().union(*some)
        if not isinstance(asked, Obj):
            return frozenset() if isinstance(asked, Lit) else None
        found = set()
        for key, value in asked.pairs:
            if isinstance(value, Kept):
                return None
            if key is None:
                inner = self.columns(value, model)
                if inner is None:
                    return None
                found |= inner
            if (
                isinstance(value, Of)
                and isinstance(value.base, Kept)
                and value.base.model is model
            ):
                found.add(value.name)
        return frozenset(found)

    def kept(self, root, parts, file, line):
        """User.findOne(...), User.objects.get(...), User.query.filter_by(...).first()"""
        if not isinstance(root, Kept):
            return self.queried(root, parts, file, line)
        model = root.model
        name, args, named = parts[-1]
        if parts[0][0] in ("objects", "query", "_default_manager") and len(parts) > 1:
            if name in (
                "create",
                "get_or_create",
                "update_or_create",
                "update",
                "insert",
            ):
                pairs = [(k, v) for k, v in named.items()]
                op = "update" if name == "update" else "create"
                api = "django." if model.source == "django" else "sqlalchemy."
                data = Obj(tuple(pairs))
                record = Rec(model, file, line, made=True)
                return record, Write(model, (data,), op, api + name, line, file)
            if name in ("count", "exists", "delete", "aggregate"):
                return None
            if name in ("values", "only", "values_list"):
                wanted = [i.value for i in args if isinstance(i, Lit)]
                only = frozenset(wanted) if wanted else None
                return Rec(model, file, line, only=only, plain=True), None
            return Rec(model, file, line), None
        if len(parts) > 1:
            return None
        if name in MONGO_READS:
            record = Rec(model, file, line)
            if args and isinstance(args[-1], Obj):
                record = self.attributes(record, args[-1])
            if name in ("find", "findOne", "findById") and len(args) > 1:
                record = (
                    self.mongoose_select(record, (args[1],))
                    if model.source == "mongoose"
                    else record
                )
            return record, None
        if name in MONGO_WRITES:
            return self.changed(model, model.source, name, args, file, line)
        return None

    def attributes(self, record, options):
        """attributes: [...] and {exclude: [...]} of Sequelize, select of TypeORM."""
        asked = self.entry(options, "attributes", 0, None) or self.entry(
            options, "select", 0, None
        )
        if isinstance(asked, Obj):
            taken = self.entry(asked, "exclude", 0, None)
            if taken is not None:
                names = [i.value for i in leaves(taken) if isinstance(i, Lit)]
                return replace(record, drop=frozenset(names))
            return replace(
                record,
                only=frozenset(k for k, v in asked.pairs if k and not is_false(v)),
            )
        if isinstance(asked, Many):
            names = [i.value for i in asked.items if isinstance(i, Lit)]
            return replace(record, only=frozenset(names)) if names else record
        return record

    def changed(self, model, source, name, args, file, line):
        position = MONGO_WRITES[name]
        if position is None:
            position = (
                0 if source in ("sequelize",) else len(args) - 1 if len(args) < 3 else 1
            )
        data = args[position] if 0 <= position < len(args) else None
        if data is None:
            return None
        if isinstance(data, Obj):
            pairs = []
            for key, value in data.pairs:
                if key in ("$set", "$setOnInsert"):
                    pairs.append((None, value))
                elif not (key or "").startswith("$"):
                    pairs.append((key, value))
            data = Obj(tuple(pairs))
        options = args[position + 1] if len(args) > position + 1 else None
        if source == "sequelize" and isinstance(options, Obj):
            chosen = self.entry(options, "fields", line, None)
            names = [str(i.value) for i in leaves(chosen) if isinstance(i, Lit)]
            if names and isinstance(data, In):
                data = replace(data, allow=self.both(data.allow, dict.fromkeys(names)))
        op = (
            "update"
            if "pdate" in name or name in ("replaceOne", "merge", "preload")
            else "create"
        )
        write = Write(model, (data,), op, f"{source}.{name}", line, file)
        record = (
            Rec(model, file, line, made=op == "create")
            if name in GIVES_RECORD
            else None
        )
        if name == "save" and holds_record(data):
            record = data  # save(user) gives back what was loaded, and not more.
        return record, write

    def queried(self, root, parts, file, line):
        """session.query(User).first(), session.execute(select(User)), session.get(User, 1)"""
        name, args, named = parts[-1]
        for index, (step, given, _) in enumerate(parts):
            if step == "query" and given and (kept := one(given[0], Kept)):
                if name == "update" and args and index < len(parts) - 1:
                    write = Write(
                        kept.model,
                        (args[0],),
                        "update",
                        "sqlalchemy.update",
                        line,
                        file,
                    )
                    return None, write
                if name in ("count", "delete", "exists"):
                    return None
                return Rec(kept.model, file, line), None
            if (
                step == "get"
                and len(given or ()) == 2
                and (kept := one(given[0], Kept))
            ):
                return Rec(kept.model, file, line), None
        if isinstance(root, Lib) and len(parts) == 1 and not parts[0][0]:
            last = root.name.rpartition(".")[2]
            if last == "select" and args and (kept := one(args[0], Kept)):
                return Rec(kept.model, file, line), None
        first = parts[0]
        if isinstance(root, Lib) and first[1] and not first[0]:
            last = root.name.rpartition(".")[2]
            if last in ("select", "insert", "update") and (
                kept := one(first[1][0], Kept)
            ):
                if name == "values" and last != "select":
                    pairs = [(k, v) for k, v in named.items()] or [
                        (None, args[0] if args else None)
                    ]
                    op = "create" if last == "insert" else "update"
                    api = f"sqlalchemy.{last}"
                    return None, Write(
                        kept.model, (Obj(tuple(pairs)),), op, api, line, file
                    )
                return (Rec(kept.model, file, line), None) if last == "select" else None
        if (
            name in ("execute", "scalar", "scalars", "exec", "fetch_one", "fetch_all")
            and args
        ):
            stored = one(args[0], Rec)
            if stored is not None:
                return stored, None
        return None

    def table(self, root, parts, file, line):
        """supabase.from("users") and knex("users")"""
        for index, (step, given, _) in enumerate(parts):
            named = given and len(given) == 1 and isinstance(given[0], Lit)
            if (
                step not in ("from", "table", "into", "", "from_", "collection")
                or not named
            ):
                continue
            table = given[0].value
            if not isinstance(table, str) or not re.fullmatch(r"[\w.-]{1,100}", table):
                continue
            if step == "" and not re.search(
                r"(?i)knex|db|database|trx", dotted(root) or ""
            ):
                continue
            if "storage" in dotted(root) or any(
                p[0] == "storage" for p in parts[:index]
            ):
                return None
            model = self.models.find(table, file, ("sql", "supabase", "mongoose"))
            if model is None:
                model = models.Model(table, "unknown", file, line, open=True)
            after = parts[index + 1 :]
            supabase = step.startswith("from")
            record = Rec(model, file, line)
            write = None
            asked = False
            for name, args, _ in after:
                if name == "select" and args is not None:
                    asked = True
                    if args:
                        record = self.selected(record, args, file)
                elif (
                    name in ("insert", "upsert", "update", "insertOne", "updateOne")
                    and args
                ):
                    # update(id, {...}) of PocketBase and update(filter, {...}) of MongoDB
                    second = name == "updateOne" or step == "collection"
                    second = second and name.startswith("update") and len(args) > 1
                    data = args[1] if second else args[0]
                    op = "update" if name.startswith("update") else "create"
                    api = ("supabase." if supabase else "database.") + name
                    if after[-1][0] == name:
                        write = Write(model, (data,), op, api, line, file)
                    asked = asked or False
                elif name == "returning":
                    asked = True
                elif name in ("find", "findOne", "first"):
                    asked = True
            if not after:
                return None
            if supabase:
                gives = Obj((("data", record if asked else None), ("error", None)))
                return gives, write
            return (record if asked else None), write
        return None

    def selected(self, record, args, file):
        """select("id, name, profiles(*)") of Supabase"""
        text = args[0].value if isinstance(args[0], Lit) else None
        if not isinstance(text, str):
            return replace(record, only=frozenset())
        joined, only, everything = {}, set(), False
        for part in split(text):
            name, bracket, inside = part.partition("(")
            name = name.strip()
            alias, _, table = name.rpartition(":")
            table = table.split("!")[0]
            if bracket:
                other = self.models.find(table, file, ("sql", "supabase"))
                if other:
                    inner = Rec(other, record.file, record.line)
                    joined[alias or table] = self.selected(
                        inner, (Lit(inside.rstrip(") ")),), file
                    )
            elif name == "*":
                everything = True
            else:
                only.add(table.strip())
        return replace(
            record, only=None if everything else frozenset(only), joined=joined
        )

    def repository(self, root, parts, file, line):
        """userRepository.save(dto), userModel.create(dto), getRepository(User).find()"""
        name, args, _ = parts[-1]
        if name not in MONGO_READS and name not in MONGO_WRITES:
            return None
        before = parts[-2] if len(parts) > 1 else None
        model = None
        if before and before[0] in ("getRepository", "") and before[1]:
            kept = one(before[1][0], Kept)
            model = kept.model if kept else None
        else:
            label = before[0] if before and before[1] is None else ""
            if not before:
                label = (
                    root.name.rpartition(".")[2] if isinstance(root, (Lib, Par)) else ""
                )
            found = re.fullmatch(
                r"_?(\w+?)_?(?:Repository|Repo|Model|repository|repo|model)", label
            )
            if found:
                model = self.models.find(
                    found[1], file, ("typeorm", "mongoose", "sequelize")
                )
        if model is None:
            return None
        if name in MONGO_READS:
            record = Rec(model, file, line)
            if args and isinstance(args[-1], Obj):
                record = self.attributes(record, args[-1])
            return record, None
        return self.changed(model, model.source, name, args, file, line)

    def raw(self, root, parts, file, line):
        """pool.query("INSERT INTO users (role) VALUES ($1)", [role])"""
        name, args, _ = parts[-1]
        if len(parts) > 1 and parts[-2][0] == "prepare" and parts[-2][1]:
            args = (parts[-2][1][0], *args)
        if (
            name
            not in (
                "query",
                "execute",
                "run",
                "get",
                "all",
                "one",
                "oneOrNone",
                "any",
                "none",
                "prepare",
                "fetchrow",
                "fetch",
            )
            or not args
        ):
            return None
        text = args[0]
        inner = text.items if isinstance(text, Many) and text.kind == "mix" else ()
        if inner:
            # What was put into the text itself keeps its number.
            parts_ = enumerate(inner)
            text = Lit(
                "".join(
                    str(v.value) if isinstance(v, Lit) else f"\x01{i}\x01"
                    for i, v in parts_
                )
            )
        if not isinstance(text, Lit) or not isinstance(text.value, str):
            return None
        text = text.value
        given = args[1] if len(args) > 1 else None
        values = (
            given.items
            if isinstance(given, Many) and given.kind == "list"
            else args[1:]
        )

        def find(table):
            found = self.models.find(table, file, ("sql", "sqlalchemy"))
            return found or models.Model(table, "unknown", file, line, open=True)

        if found := SQL_READ.match(text):
            record = Rec(find(found["table"]), file, line, plain=True)
            columns = [
                c.strip().rpartition(".")[2] for c in found["columns"].split(",")
            ]
            if "*" not in columns:
                record.only = frozenset(columns)
            return record, None
        pairs = []
        if found := SQL_INSERT.match(text):
            names = [c.strip(' "\x60\n\t') for c in found["columns"].split(",")]
            marks = [v.strip() for v in found["values"].split(",")]
            op = "create"
        elif found := SQL_UPDATE.match(text):
            sets = [part.partition("=") for part in found["sets"].split(",")]
            names = [s[0].strip(' "\x60\n\t') for s in sets]
            for name in names:
                if made := INSERTED.fullmatch(name):
                    # SET ${name} = ?: the visitor names the column.
                    pairs += [
                        (None, whole_of(i))
                        for i in within(inner[int(made[1])])
                        if isinstance(i, In)
                    ][:1]
            marks = [s[2].strip() for s in sets]
            op = "update"
        else:
            return None
        position = 0
        for column, mark in zip(names, marks, strict=False):
            value = None
            if number := re.fullmatch(r"\$(\d{1,3})(?:::\w+)?", mark):
                index = int(number[1]) - 1
                value = values[index] if 0 <= index < len(values) else None
            elif made := INSERTED.fullmatch(mark.strip("'")):
                value = inner[int(made[1])]
            elif mark in ("?", "%s"):
                value = values[position] if position < len(values) else None
                position += 1
            pairs.append((column, value))
        write = Write(
            find(found["table"]), (Obj(tuple(pairs)),), op, "sql." + op, line, file
        )
        return None, write


def nothing(value, guards):
    """Whether a value is known to be empty: if (!found) return found"""
    for test, holds in guards:
        while test and test[0] == "mix" and len(test[1]) == 1:
            test = test[1][0]
        while test and test[0] == "test" and test[1] == "not":
            test, holds = test[2][0], not holds
        if test and test == value and not holds:
            return True
    return False


INSERTED = re.compile("\x01([0-9]+)\x01")


def whole_of(sent):
    """The object that an entry with a name unknown to us, such as body[name], is from."""
    while (
        sent.path and (sent.path[-1] == "[]" or sent.path[-1].isdigit()) and sent.base
    ):
        sent = sent.base
    return sent


def sign(meaning, seen, level=0):
    """The same for two values only if a function does the same with both.

    seen: what was found for a value before, with the value, so that its id stays its own.
    """
    if meaning is None:
        return None
    if isinstance(meaning, Lit):
        return type(meaning.value), meaning.value
    if isinstance(meaning, Lib):
        return Lib, meaning.name
    if isinstance(meaning, Session):
        return Session, meaning.name, id(meaning.rec)
    if isinstance(meaning, Par):
        return Par, meaning.file, meaning.body.number, meaning.name
    if isinstance(meaning, Inst) and meaning.given is None:
        return Inst, meaning.cls.file, meaning.cls.kind.name
    if isinstance(meaning, In):
        shape = id(meaning.allow) if isinstance(meaning.allow, dict) else meaning.allow
        place = meaning.kind, meaning.file, meaning.line, meaning.path, meaning.drop
        return In, *place, shape, meaning.loose, meaning.label, meaning.form
    if level >= 5:
        return id(meaning)
    key = id(meaning), level
    if key not in seen:
        seen[key] = meaning, signed(meaning, seen, level + 1)
    return seen[key][1]


def signed(meaning, seen, deeper):
    """The same for two values that are made of others in the same way."""
    if isinstance(meaning, Of):
        return Of, sign(meaning.base, seen, deeper), meaning.name
    if isinstance(meaning, FieldOf):
        return FieldOf, sign(meaning.rec, seen, deeper), meaning.name
    if isinstance(meaning, Rec) and not meaning.joined:
        place = id(meaning.model), meaning.file, meaning.line, meaning.only
        return Rec, *place, meaning.drop, meaning.made, meaning.plain
    if isinstance(meaning, Fun):
        around = id(meaning.frame), sign(meaning.this, seen, deeper)
        return Fun, meaning.file, meaning.body.number, *around
    if isinstance(meaning, (Many, Test)) and len(meaning.items) <= 8:
        kind = meaning.kind if isinstance(meaning, Many) else meaning.operator
        return type(meaning), kind, *(sign(i, seen, deeper) for i in meaning.items)
    if isinstance(meaning, Obj) and len(meaning.pairs) <= 16:
        return Obj, *((k, sign(v, seen, deeper)) for k, v in meaning.pairs)
    if isinstance(meaning, Res) and len(meaning.args) + len(meaning.named) <= 8:
        named = ((k, sign(v, seen, deeper)) for k, v in meaning.named.items())
        args = (sign(a, seen, deeper) for a in meaning.args)
        return (
            Res,
            meaning.file,
            meaning.line,
            sign(meaning.what, seen, deeper),
            *args,
            *named,
        )
    return id(meaning)


def within(meaning, limit=300):
    """Everything in a value, also what went through calls and tests."""
    waiting, found = [meaning], []
    while waiting and len(found) < limit:
        item = waiting.pop()
        if item is None:
            continue
        found.append(item)
        waiting += inside(item)
    return found


def inside(item):
    """The parts that a value is made of, one step deep."""
    if isinstance(item, (Many, Test)):
        return item.items
    if isinstance(item, Obj):
        return [value for _, value in item.pairs]
    if isinstance(item, Res):
        return [item.what, *item.args, *item.named.values()]
    if isinstance(item, (Of, Without)):
        return (item.base,)
    return ()


def is_true(meaning):
    return isinstance(meaning, Lit) and meaning.value is True


def is_false(meaning):
    if isinstance(meaning, Many) and meaning.kind == "any":
        return all(is_false(item) for item in meaning.items)
    return isinstance(meaning, Lit) and meaning.value in (False, 0, None)


def split(text):
    """Parts between commas that stand outside brackets."""
    depth, first, found = 0, 0, []
    for i, char in enumerate(text[:2000]):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "," and depth == 0:
            found.append(text[first:i])
            first = i + 1
    return [part.strip() for part in [*found, text[first:2000]] if part.strip()]


def replace_class(model, cls):
    model.cls = cls
    return model
