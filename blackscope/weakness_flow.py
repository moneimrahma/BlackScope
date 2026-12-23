"""Follow input through the functions and files of a project to dangerous calls.

read turns each file into units (see weakness_units). connect then works out for each
unit what it returns, what it does to its arguments and which of them reach a dangerous
call, again and again until nothing changes. A caller uses this summary of the function
with its own arguments, so two callers do not mix.
"""

import re
import time
from collections import defaultdict
from dataclasses import replace
from functools import partial
from heapq import heappop, heappush
from itertools import takewhile

from . import (
    crypto_registry,
    stopping,
    weakness_code,
    weakness_registry,
    weakness_templates,
    weakness_units,
)
from .crypto_analysis import FAILED
from .crypto_brief import shown
from .weakness import CHECK, FOUND, MAX_STEPS, Step, Weakness
from .weakness_rules import (
    ANY,
    FOLDER,
    GIVEN,
    HOST,
    PASSED,
    START,
    TAGS,
    TEXT,
    WHOLE,
    WORDED,
    Clean,
    Rules,
    Source,
)
from .weakness_units import (
    BEGINS,
    DOUBT,
    DOUBTS,
    EVERY,
    FIELDS,
    HANDLED,
    HOSTED,
    KEYS,
    LISTED,
    MADE,
    MODEL,
    NO_DOTS,
    NOTHING,
    OAUTH,
    OPAQUE,
    PLACES,
    POSTED,
    SERVER_MADE,
    SIGNED,
    SUPPOSED,
    UNKNOWN,
    UNSURE,
    WITHIN,
    WORKED_OUT,
    cleaned,
    doubted,
    entry,
    led,
)

NAME = "flow"
MAX_VALUE = 36
MAX_KNOWN = 24
MAX_WAYS = 3  # with different checks, to the same place
BUNDLED = 300  # functions in one file of JavaScript
MAX_TURNS = 12
MAX_TARGETS = 24
MAX_DEPTH = 32
MAX_TESTS = 12
MAX_CHAIN = 3
# What only those who build or run the project start. They choose the values themselves.
OWN = re.compile(
    r"(?i)(?:^|/)(?:migrations?|alembic|scripts?|tools?|bin|hack|dev|ci|build|benchmarks?|"
    r"commands|vendors?|libs?/js|js/libs?|third_party|examples?|docs?|gulp|\.[a-z][^/]*)/|"
    r"(?:^|/)(?:setup|conftest|fabfile|noxfile|tasks|release)\.py$|\.stories\.[jt]sx?$|"
    r"(?:^|/)(?:gruntfile|gulpfile|build|[\w-]+\.config)\.[cm]?[jt]s$|\.min\.js$"
)
# Times and numbers, which hold no text of a visitor
COUNTED = re.compile(
    r"(?:\.toISOString|\.toJSON|\.getTime|\.toFixed|\.isoformat|\.now|\.randomUUID|\.uuid4)"
    r"\(\)$"
)
UNSEEN = "A value arrives here, and the code does not show from where"
COMMAND = re.compile(
    r"[\s(]*(?:select|insert\s+(?:into|or|ignore)|update|delete\s+from|with\s+\w+|"
    r"replace\s+into|(?:create|drop|alter|truncate)\s+\w+|merge\s+into|call|exec)\s",
    re.IGNORECASE,
)
WHO = "Who can set this value? If it is not only you, it has to be checked or escaped."
ASKED = {
    "sql-injection": "A value becomes part of the text of an SQL command",
    "command-injection": "A value becomes part of a shell command",
    "code-injection": "A value becomes part of code that is run",
    "xss": "A value becomes part of markup without escaping",
    "unsafe-deserialization": "A value is loaded with a loader that can run code",
}
LOADS = "unsafe-deserialization"  # all of the value counts, and not a part of a text
MAX_NAMED = 5  # other places in the note of one question
MAX_LATE = 100  # the same for places that the time ended for
# Which of these places the one question about them stands at
WORST = (
    "command-injection code-injection unsafe-deserialization sql-injection "
    "path-traversal ssrf xss open-redirect"
).split()
# The scan stops a detector after 90. What was found until then is kept. Reading the
# units of all files is part of both.
SECONDS = 84
FIRST = 66  # for the first turn, after which the results so far are worked out again
READING = 30  # for reading alone, so that time is left to follow what was read
# With more functions than this, those that nothing asks for are left aside.
MANY = 4000
MAX_SAME = 4  # methods of one name that a call may stand for when names alone decide
COMMON = frozenset("document files query params search values router headers".split())
MEMORY = crypto_registry.MEMORY * 3 // 4
INPUT = "Input arrives here"
VAGUE = "vague"
THROUGH = "Can the input still do harm here, after all that happens to it on its way?"
PARTNER = (
    "A signature or a secret is checked first. Can its holder be trusted with this?"
)
READER = "Can this model read text of other people, such as pages or messages?"
BEFORE = "Does the check that runs before this let only safe values through?"
NO_TIME = (
    "There was no time to work this out a second time. Is the input checked on its way?"
)
KEPT = (
    "A library made this object of the input. Is this field still what was sent? Then "
    "it has to be checked."
)
PERMITTED = (
    "A setting seems to permit this. Can only whoever runs the server switch it on, and "
    "may every visitor who gets here do this then?"
)
STORED = "Who can write this record? If it is not only you, check or escape the value."
ADMIN = (
    "The scan saw a check of a role on the way here. Whom does it let in, and may each of "
    "them reach every address, file or command of this server?"
)
# What is often made for administrators on purpose, such as the address of a server.
ADMIN_MAY = frozenset(("ssrf", "path-traversal", "code-injection"))
ADMINS = frozenset(("admin", "admins", "administrator", "superuser", "staff"))
# Words beside it in a name that lets only these in, and in one that does something else.
LETS_IN = frozenset(
    "require required requires is get current only role roles permission permissions "
    "member user users access has check ensure verify need needs must allowed test "
    "depends security".split()
)
OTHERWISE = frozenset(
    "deny no non not log without except skip exclude notify or any either optional".split()
)
# Beside an administrator, these name nobody else.
SIGNED_IN = frozenset("authenticated active true false login signed in fresh".split())
MAX_KINDS = 6
MAX_SHAPED = 5000  # models that are looked at for one value
CLIENT = "Is this compared with the addresses that the client registered?"
LEADS = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/?#\\]+[/?#]")
# Reads one entry of what it is called on.
READS = frozenset(("get", "pop", "getlist", "get_all", "getAll"))
TABLE = READS | {"keys", "values", "items", "copy", "update", "setdefault"}
LOOKUP = re.compile(
    r"_?(?:get|find|fetch|load|look|query|select|search|read|retrieve|list|count|has|is|"
    r"check|validate|save|add|delete|update|remove|create|insert|filter|open)(?:_|$)"
)
WRITTEN = ("const", "unit", "class", "new", "name", "schema", "pattern", "module")
CARRIES = frozenset(("input", "param", "unit"))
CLEAN = Clean()
# x.startsWith("/") && !x.startsWith("//")
# Text behind # or ?, and the page before, to which only that page can send a visitor
OWN_SIGN = re.compile(r"\.(?:hash|search)$|^document\.referrer$")
PARTNERS = ("redirect_uri",), ("redirectUri",)  # what OAuth calls it
SLASHED = frozenset(("raw", "query", "body", "field", "input"))
# What these make of a value is known. It can do the same harm.
KEEPS = frozenset(
    "sub re.sub re.subn urllib.parse.urlunsplit json.dumps json.loads markdown.markdown markdown2.markdown copy.copy "
    "copy.deepcopy urllib.parse.unquote urllib.parse.unquote_plus base64.b64decode "
    "yaml.safe_load collections.namedtuple JSON.parse JSON.stringify decodeURIComponent "
    "decodeURI atob Buffer.from structuredClone marked marked.parse marked.marked "
    "querystring.parse qs.parse".split()
)
CHECKS = re.compile(
    r"(?i)(?:^|[._])(?:is|are|has|can|may|should|must)(?:_|(?-i:[A-Z]))|valid|safe|allow|"
    r"check|verif|sanit|permit|trust|assert|ensure|guard|within|inside|contain|den(?:y|ied)|"
    r"block|forbid|reject|refuse|restrict|secur|legal|whitelist|accept|protect|require|"
    r"(?:^|_)ok(?:_|$)|(?-i:[a-z]O[kK]$)"
)
# These say what a value is, and not whether it may be used.
KINDS = re.compile(
    r"(?i)(?:is|has)_?(?:not_?)?(?:instance|array|string|str|nan|number|integer|finite|object|function|"
    r"file|dir|directory|empty|null|none|undefined|defined|digit|alpha|absolute|"
    r"authenticated|admin|logged_?in|callable|subclass|nil|set|blank|present|text|length)$|hasattr$|"
    r"hasown\w*$"
)
# What comes with JavaScript, Node.js and the browser, or only moves values around.
BUILT_IN = re.compile(
    r"(?:node:)?(?:String|Object|Array|JSON|Promise|URL|URLSearchParams|Buffer|Number|"
    r"Boolean|Map|Set|Date|Error|Request|Response|Headers|FormData|Blob|Function|RegExp|"
    r"TextEncoder|TextDecoder|path|url|querystring|qs|util|fs|child_process|stream|events|"
    r"window|document|location|globalThis|global|self|history|console|process|"
    r"lodash|underscore|_|react|next|vue|express|koa|fastify|hono|axios|"
    r"(?:en|de)codeURI(?:Component)?|escape|unescape|atob|btoa|structuredClone|fetch|"
    r"parseInt|parseFloat|require|import|setTimeout|Symbol|Reflect|Proxy|Intl|Math)"
    r"(?:$|[./(@])"
)
SEARCHES = frozenset(("test", "match", "fullmatch", "exec", "search"))
VALIDATES = re.compile(r"(?i)valid|schema|sanit|use_?(?:args|kwargs)|expects")
UNPROVEN = (
    "A function checks this value first, but the scan could not tell what it refuses. "
    "Does it stop every value that could do harm here?"
)
CHANGED = (
    "A library works on this value first, and the scan does not know its result. "
    "Can the result still do harm here?"
)
UNREAD = (
    "The scan did not finish a file on this way. Is the value checked or cleaned there?"
)
# At most 3 of 23 such questions on real projects were worth a look.
ASKS_UNSEEN = False
CALLED = "()"  # in the path of a parameter: what it gives if it is called
# Parts of an address in which a framework lets no other text through.
NUMBERS = frozenset(("int", "float", "uuid", "any"))
# Between two slashes there is no slash, but there can be two dots.
SEGMENT = "segment"
SLASHES = frozenset(("begins with /", "does not begin with //"))
# "/srv/files/../x" begins with the folder as well, so its two dots must be gone.
INSIDE = frozenset(("in a folder", "without dots"))


def wants(path, head):
    """weakness_registry gives it every file of a known language as well."""
    return weakness_templates.wants(path)


# Tests have no visitors, unless they have a server of their own. What only lies in a
# folder for tests can still be used by other code.
SERVES = re.compile(
    rb"@(?!mock|pytest)[\w.]+\.(?:route|get|post|put|patch|delete|websocket|api_route)\(|"
    rb"def \w+\((?:self, )?request\b|"
    rb"\b(?:app|router|server|fastify)\.(?:get|post|put|patch|delete|all|use|route)\(|"
    rb"\((?:req|request)(?:: \w+)?[,)]|@(?:Get|Post|Put|Patch|Delete)\(|"
    rb"export (?:async )?function (?:GET|POST|PUT|PATCH|DELETE)\b"
)


NAMED = re.compile(
    r"(?:.*/)?(?:test_[^/]*|[^/]*_test\.py|tests\.py|conftest\.py|"
    r"[^/]*\.(?:test|spec)\.[cm]?[jt]sx?|__tests__/.*)"
)


def read(file):
    if weakness_templates.wants(file.path):
        return weakness_templates.read_page(file.content)
    if file.language not in rules():
        return None
    if file.test and NAMED.fullmatch(file.path) and not SERVES.search(file.content):
        return None
    if file.language in weakness_code.LINK:
        return file.code()
    return weakness_units.build(file.path, file.code())


def rules():
    """{language: Rules}, with what detectors add in EXTRA."""
    from .weakness_javascript import RULES as JAVASCRIPT
    from .weakness_python_rules import RULES as PYTHON

    found = {PYTHON.language: PYTHON, JAVASCRIPT.language: JAVASCRIPT}
    found["typescript"] = JAVASCRIPT
    for detector in weakness_registry.DETECTORS:
        for language, more in getattr(detector, "EXTRA", {}).items():
            found[language] = together(found.get(language, Rules(language)), more)
    return found


def together(first, second):
    def tables(name):
        return {**getattr(first, name), **getattr(second, name)}

    names = (
        *("sources", "cleaners", "guards", "kinds", "handlers", "params", "gives"),
        *("special", "proofs", "hands", "views", "promises"),
    )
    merged = Rules(first.language, **{name: tables(name) for name in names})
    for name in ("sinks", "assigned"):
        table = defaultdict(tuple)
        for part in (getattr(first, name), getattr(second, name)):
            for key, sinks in part.items():
                table[key] += tuple(s for s in sinks if s not in table[key])
        setattr(merged, name, dict(table))
    merged.drops = first.drops | second.drops
    merged.plain = first.plain | second.plain
    merged.passes = first.passes | second.passes
    merged.refuses = first.refuses | second.refuses
    merged.proves = first.proves or second.proves
    merged.member = first.member or second.member
    merged.says = first.says or second.says
    merged.doubts = first.doubts or second.doubts
    merged.idle = first.idle or second.idle
    merged.serves = first.serves or second.serves
    merged.settles = first.settles or second.settles
    merged.excused = first.excused or second.excused
    merged.weighed = first.weighed or second.weighed
    merged.wonders = first.wonders or second.wonders
    merged.asks = first.asks or second.asks
    merged.weighs = first.weighs or second.weighs
    merged.builders = first.builders + second.builders
    merged.starts = first.starts or second.starts
    merged.validators = first.validators | second.validators
    merged.apart = first.apart or second.apart
    merged.closed = first.closed or second.closed
    merged.shared = first.shared or second.shared
    merged.vague = first.vague or second.vague
    merged.keeps = first.keeps | second.keeps
    merged.texts = first.texts + second.texts
    merged.carries = first.carries if second.carries is None else second.carries
    return merged


def connect(project):
    return Flow(project).run()


def part(path):
    """Files of which no value gets into those of another part, as a name. Each part can
    be followed in a process of its own."""
    language = weakness_code.language(path)
    if language in (weakness_code.JAVASCRIPT, weakness_code.TYPESCRIPT):
        return weakness_code.JAVASCRIPT
    return language if language in weakness_code.LINK else weakness_code.PYTHON


def address(args, name):
    """The type of a parameter in the address: <int:id>, {id:int}, or "text"."""
    texts = [i[1][1] for v, _ in args[:1] for i in v if i[1][0] == "const"]
    for text in texts:
        if isinstance(text, str):
            pattern = rf"<(?:(\w+)(?:\([^)]*\))?:)?{re.escape(name)}>"
            found = re.search(pattern, text)
            found = found or re.search(rf"\{{{re.escape(name)}(?::(\w+))?\}}", text)
            if found:
                return found[1] or "text"
    return None


def written(args):
    """Whether the whole address is a text that was written there."""
    value = args[0][0] if args else ()
    return bool(value) and all(e[1][0] == "const" for e in value)


class Hit:
    """A way from a parameter of a unit to a dangerous call further on."""

    __slots__ = ("sink", "place", "steps")

    def __init__(self, sink, place, steps):
        self.sink, self.place, self.steps = sink, place, steps


def add(found, key, trail):
    """Keep the shortest way for each entry."""
    known = found.get(key)
    if known is None:
        if key[5] and (*key[:5], NOTHING) in found:
            return  # the same without a check can do all that this can
        most = MAX_VALUE if key[1][0] in ("input", "param") else MAX_KNOWN
        if len(found) >= most:
            # Room for input is worth more than one more thing a value can be. The
            # fields of an object do not take the room of what the value itself can be.
            if key[0]:
                return
            kept = type(found) is Value
            if kept and found.full >= most:
                return
            plain = sum(not at for at, *_ in found)
            if plain >= most:
                if kept:
                    found.full = plain
                return
        found[key] = trail
    elif len(trail) < len(known):
        found[key] = trail


class Value(dict):
    """What a value can be, while it is worked out. Nothing is taken out of it."""

    __slots__ = ("full",)

    def __init__(self):
        self.full = 0  # entries that are no fields, once there is no room for more


class Table(dict):
    """The entries of a value that several units read. Of the ways in which the same
    input gets there, only those stay that have fewer checks than others."""

    __slots__ = ("times", "ways", "wide")

    def __init__(self):
        self.wide = set()  # entries whose one way stands for all others
        self.ways = {}  # {entry without its labels: [labels]}
        self.times = 0  # it changed

    def put(self, key, trail):
        """Whether this says something new."""
        if key in self:
            if len(trail) < len(self[key]):
                self[key] = trail
            return False
        same, clean = key[:5], key[5]
        ways = self.ways.get(same)
        if ways is None:
            add(self, key, trail)
            if key not in self:
                return False
            self.ways[same] = [clean]
        else:
            if "*" in clean or any(way <= clean for way in ways):
                return False
            if same in self.wide and ways[0] - DOUBTS - {DOUBT} <= clean:
                if not clean < ways[0] or DOUBT in clean or clean & DOUBTS:
                    return False
            left = [way for way in ways if not (clean < way or "*" in way)]
            if len(left) >= MAX_WAYS or left and same in self.wide:
                left, clean = [], weakest([*left, clean])
                self.wide.add(same)
            for way in ways:
                if way not in left:
                    del self[(*same, way)]
            self[(*same, clean)] = trail
            self.ways[same] = [*left, clean]
        self.times += 1
        return True

    def drop(self, key):
        del self[key]
        self.ways[key[:5]].remove(key[5])
        if not self.ways[key[:5]]:
            del self.ways[key[:5]]
            self.wide.discard(key[:5])


def weakest(ways):
    """What holds on each of these ways, and a doubt if there is one on any."""
    found = frozenset().union(*ways)
    doubts = found & DOUBTS
    kept = frozenset.intersection(*map(frozenset, ways)) | found & {DOUBT}
    return kept - DOUBTS | {max(doubts)} if doubts else kept


def naming(first, entries):
    """The first one of these entries, with a note that says where the others are."""
    others = {(e.path, e.line) for e in entries} - {(first.path, first.line)}
    if not others:
        return first
    note = "The same value gets into such a call at "
    if first.question in (UNPROVEN, CHANGED, ADMIN):
        note = "The same question stands at "
    more = len(others)
    note += "one other place" if more == 1 else f"{more} other places"
    # The note also goes to coding assistants, so an unusual name is only counted.
    named = [f"{name}:{n}" for p, n in sorted(others) if (name := shown(p))]
    if named := named[:MAX_NAMED]:
        note += f": {', '.join(named)}"
        note += f" and {more - len(named)} more" if more > len(named) else ""
    return replace(first, note=f"{note}.")


def bundled(path, found):
    """Whether this looks like a library that was copied into the project."""
    *folders, name = path.lower().split("/")
    if not name.endswith((".js", ".cjs", ".mjs")):
        return False
    return "libs" in folders or len(found.units) > BUNDLED


def longer(trail, *steps):
    trail = (*trail, *(s for s in steps if not trail or s != trail[-1]))
    if len(trail) <= MAX_STEPS - 1:
        return trail
    return (*trail[:4], *trail[-(MAX_STEPS - 5) :])


class Flow:
    def __init__(self, project):
        self.project = project
        self.rules = rules()
        self.start, self.limit = time.process_time(), SECONDS
        self.used, self.looks, self.full_up = crypto_registry._memory(), 0, False
        self.files, self.linked, self.pages = {}, {}, {}
        for path, found in project.facts(NAME).items():
            if isinstance(found, weakness_templates.Page):
                self.pages[path] = found
            elif found.language not in weakness_code.LINK:
                self.files[path] = found
        for language in weakness_code.LINK:
            if (whole := project.linked(language)) is not None:
                self.linked[language] = whole.names
                for path, code in whole.trees():
                    if time.process_time() - self.start > READING:
                        project.partial(path, "too-complex")
                        continue
                    try:
                        self.files[path] = weakness_units.build(path, code)
                    except RecursionError:
                        project.partial(path, "too-complex")
        self.units = {u.id: u for f in self.files.values() for u in f.units}
        self.results = defaultdict(Table)
        self.returns = defaultdict(Table)
        self.effects = defaultdict(Table)
        self.sinks = defaultdict(dict)
        self.fewest = defaultdict(set)  # the labels of each entry of sinks, by the rest
        self.facts = defaultdict(Table)  # what callers hand over, apart from input
        self.fields = defaultdict(Table)
        self.readers = defaultdict(set)
        self.turns = defaultdict(int)
        self.queue, self.queued = [], set()
        self.aside = set()  # units that nothing needed yet
        self.nested, self.named_by = defaultdict(list), {}
        self.order, self.now = {}, (0, -1)
        self.unread = set()  # files that were not worked on to the end
        self.doubtful = {}  # {unit: name of a decorator}, whose input a framework checks in a way unknown
        self.lateness = {}  # {path: 1 for tests, 2 for libraries}, after all others
        self.found = {}
        self.callers = defaultdict(set)  # {unit: (unit, number) of each call}
        self.dependencies = set()  # units that a framework calls for a parameter
        self.harmless = set()  # parameters of handlers that hold no text of a visitor
        self.reporters = set()  # units in which input met a dangerous call
        self.writers = defaultdict(set)  # {field: units that put something into it}
        self.unit = None
        self.views = {}  # {unit: Sink} for what it gives back to the visitor
        self.inserted = {}  # {unit: Sink} for what a template takes from it
        self.full = {}
        self.known = {}  # names of libraries, which stay the same
        self.memo = {}  # values that cannot change while one unit is worked on
        # What the value under work was made from and since when it holds, and the same
        # for each kept value.
        self.trace, self.since, self.memo_from, self.tests_from = set(), 0, {}, {}
        # When entries of the tables changed, and {unit: {call: (when, what it read)}}.
        self.clock, self.when, self.looked = 0, {}, {}
        self.received = None  # (call under work, value before its dot)
        self.sets, self.sets_from, self.testing = {}, {}, 0  # what labels say together
        self.partly = {}  # the same, while a value that needs them is worked out
        self.short = False  # whether something was left out of the last value
        self.tests = {}  # what a label means, while one unit is worked on
        # Variables that are worked out, what they were made from, and those under way.
        self.variables, self.made_of = {}, defaultdict(set)
        self.open, self.deps, self.cycle = {}, set(), MAX_DEPTH * 99
        self.half = {}  # {variable in a circle: (value so far, where it leads back to)}
        self.notes = {}  # what rules want to remember about a unit
        self.ancestry, self.heirs = {}, None
        self.models = 0  # that were looked at for the value under way
        self.later = None  # {units to work on after those that input can get to}
        self.inputs = self.entries()
        for start in {r.starts for r in self.rules.values() if r.starts}:
            self.inputs |= start(self)

    # Order of work

    def run(self):
        for path, found in self.files.items():
            if found.cut:
                self.partial(path, "too-complex")
        # Code outside functions comes first, as every function can use its values. Tests
        # come last, so that they are what is left out if the time ends.
        test = {path: self.project.is_test(path) for path in self.files}
        units = sorted(self.sorted(), key=lambda key: (test[key[0]], key[1] > 0))
        self.order = {key: number for number, key in enumerate(units)}
        self.limit, done, rest = FIRST, True, units
        self.lateness = {path: 1 for path in test if test[path]}
        self.lateness |= {p: 2 for p, one in self.files.items() if bundled(p, one)}
        if len(units) > MANY:
            near = {
                u for u in self.reached() | {(p, 0) for p in test} if not test[u[0]]
            }
            self.later, self.aside = self.first_needed(), set(units) - near
            done = self.settle([unit for unit in units if unit in near])
            rest = [u for u in units if u in self.later and u in self.aside]
            self.later = None
            self.aside.difference_update(rest)
        reached = done
        if done:
            done = self.settle(rest)
            reached = done or len(units) > MANY
        else:
            for path in sorted({unit[0] for unit in rest}):
                self.partial(path, "too-complex")
        self.limit, self.aside = SECONDS, set()
        if done and ASKS_UNSEEN:
            self.reporters |= {entry[0].id for entry in self.unclear()}
        if self.reporters and not self.full_up:
            needed, before = self.behind_results(), self.found
            self.forget()
            # Every function was looked at if the first turn is done. This one only
            # weighs the checks, so what it does not get to is no gap.
            again = self.settle([u for u in units if u in needed], gaps=not done)
            if not done:
                # What appears only now rests on functions that were not worked on.
                self.found = {k: v for k, v in self.found.items() if k in before}
            if not again:
                self.found = {**self.unsure(before), **self.found}
            elif done and ASKS_UNSEEN:
                self.ask()
        if not reached:
            self.found = self.unsure(self.found)
        found = [self.sure(self.found[key]) for key in sorted(self.found, key=repr)]
        return self.grouped(self.once([self.weighed(one) for one in found]))

    def weighed(self, one):
        """A result that is certain so far becomes a question if the language has one."""
        facts = self.files.get(one.path)
        weighs = facts and self.rules[facts.language].weighs
        if not weighs or one.question or not one.steps:
            return one
        question = NO_TIME
        if time.process_time() - self.start < SECONDS + 2:
            known = facts.language in weakness_code.LINK
            linked = self.project.linked(facts.language) if known else None
            question = weighs(linked, one.steps)
        return replace(one, certainty=CHECK, question=question) if question else one

    def once(self, results):
        """Ask once about an input that reaches several calls, for the shortest way."""
        asked, same, dropped = {}, defaultdict(list), set()
        for one in results:
            facts = self.files.get(one.path)  # None for a template
            if one.question and facts and self.rules[facts.language].asks:
                dropped.add(id(one))
                key = one.rule, one.question, one.steps[0].path, one.steps[0].line
                same[key].append(one)
                known = asked.setdefault(key, one)
                if len(one.steps) < len(known.steps):
                    asked[key] = one
        kept = {id(one): naming(one, same[key]) for key, one in asked.items()}
        dropped -= kept.keys()
        return [kept.get(id(one), one) for one in results if id(one) not in dropped]

    def sure(self, entry):
        """What was not worked on to the end is a question."""
        paths = {entry.path, *(step.path for step in entry.steps)}
        if entry.certainty != FOUND or paths.isdisjoint(
            self.unread | self.project.unread.keys()
        ):
            return entry
        return replace(entry, certainty=CHECK, question=UNREAD)

    def partial(self, path, reason):
        self.unread.add(path)
        self.project.partial(path, reason)

    def by_admins(self, key, depth=0):
        """@admin_required, user=Depends(get_admin_user), @roles_required("admin")

        Never for JavaScript and TypeScript: whether such a check stands in front of a
        route, and whom it lets in, is decided in other places there.
        """
        if self.files[key[0]].language in weakness_units.SCRIPTS:
            return False
        callers = {caller for caller, _ in self.callers[key]} if depth < 4 else ()
        if 0 < len(callers) < 20 and all(
            self.by_admins(one, depth + 1) for one in callers
        ):
            return True
        while key is not None:
            unit = self.units[key]
            made = [[e for e in v if e[1][0] == "call"] for v in unit.defaults.values()]
            for value in (*unit.decorators, *made):
                words = {*self.told(value)}
                if words & OTHERWISE or not words & LETS_IN:
                    continue
                if words & ADMINS and not self.lets_others(value):
                    return True
            key = unit.outer
        return False

    def lets_others(self, value, depth=0):
        """Whether a role that is no administrator stands beside one: roles("a", "admin")"""
        for base in [e[1] for e in value if e[1][0] == "call" and depth < 4]:
            if base[1] not in self.units:
                continue
            site, texts = self.units[base[1]].sites[base[2]], []
            for some in (*(v for v, _ in site.args), *site.named.values()):
                if self.lets_others(some, depth + 1):
                    return True
                for item in some:
                    if item[1][0] in ("const", "name") and not item[0][1:]:
                        texts.append({*self.told(frozenset((item,)))} - SIGNED_IN)
            if any(t & ADMINS for t in texts) and any(
                t and not t & ADMINS for t in texts
            ):
                return True
        return False

    def told(self, value, depth=0):
        """The words in the names of the functions that are called or handed over.

        Neither an address nor the name of a group of routes says who is let in.
        """
        for _, base, path, *_ in value:
            name = path[-1] if path else base[1]
            if base[0] == "unit" and not path:
                name = self.units[base[1]].name
            elif base[0] == "call" and not path:
                if base[1] not in self.units or depth > 3:
                    continue
                site = self.units[base[1]].sites[base[2]]
                yield from self.told(site.func, 4)
                for some in (*(v for v, _ in site.args), *site.named.values()):
                    yield from self.told(some, depth + 1)
                continue
            if isinstance(name, str) and "/" not in name and len(name) < 200:
                name = name.removesuffix("()").rpartition(".")[2]
                yield from map(str.lower, weakness_units.PARTS.findall(name))

    @staticmethod
    def grouped(found):
        """One question for each stored value, check or library that is not known, one
        for all behind a check of a role and one for all that the time ended for."""
        kept, same, late = [], defaultdict(list), []
        for one in found:
            key = one.rule, one.subject, one.question
            if one.question == NO_TIME:
                late.append(one)
            elif one.question == ADMIN:
                same[one.rule, None, ADMIN].append(one)
            else:
                (same[key] if one.subject else kept).append(one)
        for entries in same.values():
            first = min(entries, key=lambda e: (len(e.steps), e.path, e.line, e.column))
            kept.append(naming(first, entries))
        return [*kept, *late_ones(late)]

    @staticmethod
    def unsure(found):
        """Results for which the time ended before every check on the way was seen."""
        return {
            key: replace(one, certainty=CHECK, question=one.question or NO_TIME)
            for key, one in found.items()
        }

    # Large projects

    def reached(self):
        """Functions that input can get to, as far as names tell. They come first, so
        that what is left out if the time ends holds no input."""
        named = defaultdict(list)
        for key, unit in self.units.items():
            named[unit.name.rpartition(".")[2]].append(key)
        marks = {name: self.arriving(rules) for name, rules in self.rules.items()}
        found, ways = {key[0] for key in self.inputs}, {}
        for key, unit in self.units.items():
            words, out = set(), set(self.called(unit))
            if unit.outer and unit.outer[1]:
                out.add(unit.outer)
            values = [*unit.vars.values()]
            for site in unit.sites:
                values += (site.func, *(v for v, _ in site.args), *site.named.values())
                for _, _, path, *_ in site.func:
                    if path and len(known := named.get(path[-1], ())) <= MAX_SAME:
                        out.update(known)
            for value in values:
                words |= self.words(value)
                for _, base, path, *_ in value:
                    out |= self.standing(unit, base, path)
            if not words.isdisjoint(marks.get(self.files[key[0]].language, ())):
                found.add(key)
            ways[key] = out
        waiting = [*found]
        while waiting:
            new = {key for key in ways.get(waiting.pop(), ()) if key in self.units}
            waiting += new - found
            found |= new
        return found

    def standing(self, unit, base, path):
        """The functions that a name stands for, or a variable that holds them."""
        value = NOTHING
        if base[0] == "unit":
            return {base[1]}
        if base[0] == "var":
            value = self.units[base[1]].vars.get(base[2], NOTHING)
        elif base[0] == "name" and isinstance(base[1], str):
            target = self.resolve(unit, ".".join((base[1], *path)))
            facts = target and target.path and self.files.get(target.path)
            if facts and target.name in facts.names:
                return {(target.path, facts.names[target.name])}
            if facts:
                name = target.name.partition(".")[0]
                value = facts.units[0].vars.get(name, NOTHING)
        return {one[1][1] for one in value if one[1][0] == "unit"}

    @staticmethod
    def arriving(rules):
        """Words of the names under which input comes, apart from very common ones."""
        found = {"addEventListener"}
        for name in rules.sources:
            if name[0] != "~":
                found.update(re.split(r"[./]", name.replace("()", "")))
        return {word for word in found if len(word) > 4 and word not in COMMON}

    def first_needed(self):
        """Files outside functions, and functions where input or a dangerous call is.

        The others are taken in when one of these depends on them.
        """
        words = {name: self.telling(rules) for name, rules in self.rules.items()}
        found = {key[0] for key in self.inputs} | {*self.inserted}
        self.named_by = defaultdict(set)
        for unit in self.units.values():
            if unit.outer:
                self.nested[unit.outer].append(unit.id)
            called, known = set(), set()
            for site in unit.sites:
                for _, base, path, *_ in site.func:
                    if path or base[0] == "name":
                        called.add(path[-1] if path else base[1].rpartition(".")[2])
                values = [site.func, *(value for value, _ in site.args)]
                for value in (*values, *site.named.values()):
                    known |= self.words(value)
            for value in (unit.returns, *(value for *_, value in unit.effects)):
                known |= self.words(value)
            for name in called:
                self.named_by[name].add(unit.id)
            known |= called
            for kinds in unit.types.values():
                known |= {kind.rpartition(".")[2] for kind in kinds}
            wanted = words.get(self.files[unit.id[0]].language, NOTHING)
            if not unit.id[1] or unit.decorators or not known.isdisjoint(wanted):
                found.add(unit.id)
        return found

    @staticmethod
    def words(value):
        """Every part of the names in a value."""
        found = set()
        for _, base, path, *_ in value:
            found.update(path)
            if base[0] == "name":
                found.update(base[1].split("."))
        return found

    @staticmethod
    def telling(rules):
        """The last words of names from which input comes, and of dangerous calls."""
        made = {v.lstrip("~") for v in rules.kinds.values()}
        found = {
            kind
            for kind, short in rules.kinds.items()
            if any(name.startswith(short.lstrip("~")) for name in rules.sources)
        }
        found |= {n for n in rules.sources if n.lstrip("~").split(".")[0] not in made}
        found |= {*rules.hands}
        for table in (rules.sinks, rules.assigned):
            found |= {
                name
                for name, sinks in table.items()
                if any(sink.rule in ASKED for sink in sinks)
            }
        return {name.rpartition(".")[2].replace("()", "") for name in found} - {"*"}

    def wake(self, key):
        if key in self.aside:
            self.aside.discard(key)
            self.enqueue(key)

    def wake_for(self, key):
        """Something depends on this entry of a table."""
        kind, first, *rest = key
        if kind in ("returns", "sinks", "effects", "call"):
            self.wake(first)
        elif kind == "field":
            known = self.files[first].classes.get(rest[0]) if first in self.files else 0
            for number in known.methods.values() if known else ():
                unit = number if isinstance(number, tuple) else (first, number)
                if unit in self.units and self.units[unit].effects:
                    self.wake(unit)

    def callers_of(self, key):
        """A dangerous call depends on a parameter, so whoever calls this matters."""
        unit = self.units[key]
        for one in self.named_by.get(unit.name.rpartition(".")[2], ()):
            if self.later is None:
                self.wake(one)
            else:
                self.later.add(one)

    # Text for a dangerous call made of a value that nobody can see arrive

    def unclear(self):
        """(unit, item, hit) where a parameter becomes part of a command or markup, and
        no caller shows what it is."""
        for key in sorted(self.sinks, key=repr):
            unit = self.units[key]
            if self.language(unit).closed:
                continue
            if self.spent():
                self.partial(key[0], "too-complex")
                continue
            if self.project.is_test(key[0]) or OWN.search(key[0]):
                continue
            for (item, sink, _), hit in self.sinks[key].items():
                _, base, path, _, lead, clean = item
                front = lead.replace(UNKNOWN, "").strip(" \"'`(")
                if (
                    CALLED in path
                    or path[-1:] == ("stack",)  # of an error: nobody sets it
                    or sink.check
                    or sink.part not in (ANY, WORDED)
                    or not reaches(sink.part, True, lead)
                    or clean & {SIGNED, HANDLED}
                    or not front
                    and sink.rule != LOADS
                ):
                    continue
                if sink.rule not in ASKED or sink.rule == "xss" and "<" not in lead:
                    continue
                if self.unseen(unit, base[2], path):
                    yield unit, item, hit

    def unseen(self, unit, number, path):
        if (unit.id, number) in self.inputs or (unit.id, number) in self.harmless:
            return False
        if unit.owner and not unit.plain and number == 0:
            return False
        rules, kinds = self.language(unit), unit.types.get(number, ())
        if kinds and all(self.plain(unit, kind, rules) for kind in kinds):
            return False
        callers = self.callers.get(unit.id, ())
        if unit.name.endswith((".__init__", ".constructor")):
            return False  # whoever makes the object is not followed here
        if not callers:
            return True
        for owner, place in sorted(callers):
            maker = self.units[owner]
            self.unit = owner
            self.memo.clear()
            self.tests.clear()
            self.sets.clear()
            for value in self.handed_by(maker, maker.sites[place], unit, number):
                outer = (), None, path, True, "", NOTHING
                parts = [one for item in value for one in self.compose(outer, item)]
                if not parts and KEYS in path and (value or number == unit.more):
                    continue  # the names of the arguments, as the program wrote them
                if not parts or any(
                    e[1][0] == "name"
                    and "()" in str(e[1][1])
                    and not COUNTED.search(e[1][1])
                    for e in parts
                ):
                    return True
        return False

    def chosen(self, base):
        """Whether a visitor chooses this parameter, as far as calls of it show."""
        key = "chosen", base
        if key not in self.memo:
            self.traced(
                self.memo_from, key, lambda: self.chosen_by_calls(base), self.memo
            )
        else:
            self.again(self.memo_from[key])
        return self.memo[key]

    def again(self, kept):
        """A kept value is used, with all that it was made from."""
        since, read = kept
        self.trace |= read
        if since < self.since:
            self.since = since

    def traced(self, table, key, make, values):
        """Keep a value together with what it was made from."""
        before = self.trace, self.since
        self.trace, self.since = set(), self.clock
        try:
            values[key] = make()
        finally:
            table[key] = inside = self.since, self.trace
            self.trace, self.since = before
            self.again(inside)

    def chosen_by_calls(self, base):
        waiting, seen = [base], {base}
        while waiting and len(seen) < MAX_KNOWN:
            _, target, number = waiting.pop()
            self.use("callers", target)
            for caller, place in sorted(self.callers.get(target, ()), key=repr):
                maker = self.units[caller]
                site = maker.sites[place]
                for value in self.handed_by(maker, site, self.units[target], number):
                    bases = {item[1] for item in value}
                    if any(one[0] == "input" for one in bases):
                        return True
                    more = {one for one in bases if one[0] == "param"} - seen
                    seen |= more
                    waiting += sorted(more, key=repr)
        return False

    def handed_by(self, maker, site, unit, number):
        """What one call gives for a parameter."""
        args = [(self.solve(maker, value), spread) for value, spread in site.args]
        named = {name: self.solve(maker, value) for name, value in site.named.items()}
        for target, receiver in self.targets(maker, site):
            if target == ("unit", unit.id):
                before = None if receiver is None else {receiver: ()}
                bound = self.bind(unit, before, args, named)
                if number in bound or number not in unit.defaults:
                    yield bound.get(number, {})

    def ask(self):
        """A person has to say who can set such a value."""
        found = {}
        for unit, item, hit in self.unclear():
            sink, (end, column) = hit.sink, hit.place
            key = sink.rule, end.path, end.line, column
            way = (Step(unit.id[0], unit.line, UNSEEN), *hit.steps)
            known = found.get(key)
            if key in self.found or known and len(known.steps) <= len(way):
                continue
            found[key] = Weakness(
                rule=sink.rule,
                path=end.path,
                line=end.line,
                certainty=CHECK,
                what=ASKED[sink.rule],
                api=sink.api,
                column=max(1, column),
                steps=longer((), *way),
                question=WHO,
                framework=sink.framework,
                cwe=sink.cwe,
                key=sink.api,
            )
        self.found.update(found)

    def behind_results(self):
        """Units that a unit with a result depends on, however far away."""
        reads = defaultdict(set)
        for key, units in self.readers.items():
            if key[0] == "facts":
                continue
            makers = self.writers[key[1:]] if key[0] == "field" else {key[1]}
            for unit in units:
                reads[unit] |= makers
        found, waiting = set(), [*self.reporters]
        while waiting:
            unit = waiting.pop()
            if unit not in found:
                found.add(unit)
                waiting += reads[unit]
        return found

    def forget(self):
        """Keep what every name stands for, and drop where input goes.

        Whether a test cleans a value depends on what its names stand for. That was not
        known from the start, so some input was taken for more dangerous than it is.
        """
        for table in (self.results, self.returns, self.effects, self.fields):
            for value in table.values():
                for item in [e for e in value if e[1][0] in ("input", "param")]:
                    value.drop(item)
        self.sinks.clear()
        self.looked.clear()
        self.fewest.clear()
        self.variables.clear()
        self.made_of.clear()
        self.found = {}
        self.turns.clear()

    def spent(self):
        """Whether time or memory is used up. What was found until then is kept."""
        self.looks += 1
        if self.looks % 256 == 0 and crypto_registry._memory() > self.used + MEMORY:
            self.full_up = True
        return self.full_up or self.elapsed() > self.limit

    def elapsed(self):
        return time.process_time() - self.start

    def leave(self, gaps=True):
        """Stop with what is still waiting."""
        for path in sorted({key[0] for key in self.queued if gaps}):
            self.partial(path, "too-complex")
        self.queue.clear()
        self.queued.clear()

    def settle(self, units, gaps=True):
        """Work on units until nothing changes. Returns whether the time was enough."""
        self.now = 0, -1
        for unit in units:
            self.enqueue(unit)
        while self.queue:
            stopping.check()
            if self.spent():
                self.leave(gaps)
                return False
            if self.queue[0][0] == 2 and self.elapsed() > self.limit * 2 / 3:
                self.leave(gaps)  # the rest of the time is for the project's own code
                break
            _, turn, number, key = heappop(self.queue)
            self.now = turn, number
            self.queued.discard(key)
            self.turns[key] += 1
            if self.turns[key] == 1:
                self.changed(("turns", key))
            if self.turns[key] > MAX_TURNS:
                continue
            self.unit, cut = key, False
            try:
                cut = self.examine(self.units[key])
            except MemoryError:
                raise
            except Exception:  # what one function brings up costs only its file
                self.partial(key[0], FAILED)
            if cut:
                if gaps:
                    self.partial(key[0], "too-complex")
                self.leave(gaps)
                return False
        for path in sorted({k[0] for k, n in self.turns.items() if n > MAX_TURNS}):
            self.partial(path, "too-complex")
        return True

    def sorted(self):
        """Functions before those that call them, as far as their names show it."""
        found, seen = [], set()
        for start in self.units:
            waiting = [(start, False)]
            while waiting:
                key, done = waiting.pop()
                if done:
                    found.append(key)
                    continue
                if key in seen:
                    continue
                seen.add(key)
                waiting.append((key, True))
                waiting += [(other, False) for other in self.called(self.units[key])]
        return found

    def called(self, unit):
        """Units that a unit names in its calls, without following any value."""
        found = []
        for site in unit.sites:
            for aim in site.aims:
                facts = self.files.get(aim.path) if aim.path else None
                if facts and aim.name in facts.names:
                    found.append((aim.path, facts.names[aim.name]))
            for _, base, path, *_ in () if site.aims else site.func:
                if base[0] == "unit" and not path:
                    found.append(base[1])
                elif base[0] == "name":
                    target = self.resolve(unit, ".".join((base[1], *path)))
                    facts = target and target.path and self.files.get(target.path)
                    if not facts:
                        continue
                    names = target.name, f"{target.name}.__init__"
                    found += [
                        (target.path, facts.names[n]) for n in names if n in facts.names
                    ]
        return [key for key in found if key in self.units]

    def enqueue(self, key):
        """In this round if its place in the order is still to come, else in the next."""
        if key not in self.queued:
            self.queued.add(key)
            turn, now = self.now
            number = self.order[key]
            late = self.lateness.get(key[0], 0)
            heappush(self.queue, (late, turn + (number <= now), number, key))

    def use(self, *key):
        """The unit that is worked on depends on this."""
        self.trace.add(key)
        if self.unit is not None:
            self.readers[key].add(self.unit)
        if self.aside:
            self.wake_for(key)
        if self.open:
            self.deps.add(key)

    def grow(self, table, key, value, *name):
        """Add to a table. Units that read this entry are looked at again."""
        known = table[key]
        if any([known.put(item, trail) for item, trail in value.items()]):
            self.changed(name)

    def changed(self, key):
        waiting = [key]
        self.clock += 1
        while waiting:
            key = waiting.pop()
            self.when[key] = self.clock
            for unit in self.readers.get(key, ()):
                self.enqueue(unit)
            for other in self.made_of.pop(key, ()):
                if self.variables.pop(other, None) is not None:
                    waiting.append(other)

    def variable(self, unit, name, depth):
        """The value of a variable that other functions or files see."""
        key = "var", unit.id, name
        self.use(*key)
        known = self.variables.get(key)
        if known is not None:
            return known
        if key in self.half:
            # Worked out within the same circle. The way into it has all of it.
            found, cycle, deps = self.half[key]
            self.trace |= deps
            self.cycle = min(self.cycle, cycle)
            return found
        level = len(self.open)
        if key in self.open:
            self.cycle = min(self.cycle, self.open[key])
            return {}
        outside = self.deps, self.cycle
        self.open[key], self.deps, self.cycle = level, set(), MAX_DEPTH * 99
        found = self.solve(unit, unit.vars.get(name, NOTHING), depth + 1)
        del self.open[key]
        deps, cycle = self.deps, self.cycle
        self.deps, self.cycle = outside
        self.deps.add(key)
        if cycle >= level:
            self.half = {k: v for k, v in self.half.items() if v[1] < level}
        if cycle >= level and depth < MAX_DEPTH // 2:
            self.variables[key] = found
            for one in deps:
                self.made_of[one].add(key)
        else:
            self.deps |= deps
            self.half[key] = found, cycle, deps
        if not level:
            self.half = {}
            self.cycle = min(self.cycle, cycle if cycle < level else self.cycle)
        return found

    def resolve(self, unit, name):
        names = self.linked.get(self.files[unit.id[0]].language)
        if names is not None:
            return names.get(name)
        target = self.project.resolve(unit.id[0], name)
        path = target and target.path
        if path and path not in self.files and NAMED.fullmatch(path):
            if self.project.is_test(path) and not self.project.is_test(unit.id[0]):
                self.partial(path, "too-complex")  # read() left it out
        return target

    # Where input arrives

    def entries(self):
        found = {}
        for route in self.project.routes:
            facts = self.files.get(route.path)
            if facts is None:
                continue
            number = facts.names.get(route.name)
            for unit in facts.units:
                if number == unit.id[1] or (not route.name and unit.line == route.line):
                    for name in route.inputs:
                        if name in unit.params:
                            key = unit.id, unit.params.index(name)
                            found[key] = Source(INPUT)
        return found

    def handler(self, unit, rules):
        """Parameters of a function that a framework calls with input."""
        for mark in unit.decorators:
            args, named = [], {}
            for base in [e[1] for e in mark if e[1][0] == "call"]:
                maker, site = self.units[base[1]], self.units[base[1]].sites[base[2]]
                args = [(self.solve(maker, v), spread) for v, spread in site.args]
                named = {k: self.solve(maker, v) for k, v in site.named.items()}
            made = [e[1] for e in self.solve(self.maker(unit), mark)]
            for base in [e[1] for e in mark if e[1][0] == "call"]:
                func = self.units[base[1]].sites[base[2]].func
                made += [e[1] for e in self.solve(self.units[base[1]], func)]
            if names := sorted(filter(None, map(self.validates, made))):
                self.doubtful[unit.id] = names[0]
            for _, base, path, *_ in self.solve(self.maker(unit), mark):
                if base[0] != "name":
                    continue
                name = self.named(rules, base[1].removesuffix("()"), path)
                view = rules.views.get(name)
                if view and self.applies(view[0], args, named):
                    self.views[unit.id] = view
                if source := rules.handlers.get(name):
                    self.fed(unit, source, args, rules)

    def validates(self, base):
        """The name of a decorator, if it says that this checks what comes in."""
        name = base[1] if base[0] == "name" else ""
        if base[0] == "unit":
            name = self.units[base[1]].name
        name = name.removesuffix("()").rpartition(".")[2]
        return name if VALIDATES.search(name) else None

    def fed(self, unit, source, args, rules):
        """The parameters of this function are what a visitor sends."""
        for number in range(
            unit.owner is not None and not unit.plain, len(unit.params)
        ):
            part = address(args, unit.params[number])
            self.harmless.add((unit.id, number))
            if part is None and source.kind == "query" and written(args):
                continue  # the program gives it, as in defaults={"kind": "page"}
            if part in NUMBERS:
                self.inputs.pop((unit.id, number), None)
                continue
            kinds = unit.types.get(number, ())
            given = number in unit.defaults and self.given(unit, number, rules)
            if given:
                for kind in (
                    () if given.args or given.named else kinds
                ):  # page: Page = Depends()
                    target = self.resolve(unit, kind)
                    if target and target.path:
                        made = self.method((target.path, target.name), "__init__")
                        self.depended(made, source, rules)
                continue
            if kinds and all(self.plain(unit, k, rules) for k in kinds):
                continue
            if part and part != "path":
                clean = source.clean | {SEGMENT}
                one = Source(source.what, source.kind, clean)
                self.inputs[unit.id, number] = one
                continue
            self.inputs[unit.id, number] = source

    def depended(self, target, source, rules):
        """A framework calls this function itself, with what a visitor sends."""
        unit = self.units.get(target)
        if unit is None or target in self.dependencies:
            return
        self.dependencies.add(target)
        self.fed(unit, source, [], rules)
        self.looked.pop(target, None)
        self.enqueue(target)

    def given(self, unit, number, rules):
        """The call in the default which says that the framework makes the value."""
        return self.made(unit.defaults[number], rules)

    def made(self, value, rules):
        for base in [e[1] for e in value if e[1][0] == "call"]:
            site = self.units[base[1]].sites[base[2]]
            for e in self.solve(self.units[base[1]], site.func):
                if (
                    e[1][0] == "name"
                    and self.named(rules, e[1][1], e[2]) in rules.gives
                ):
                    return site
        return None

    def plain(self, unit, kind, rules):
        target = self.resolve(unit, kind)
        if target is None:
            return kind in rules.plain
        if target.path is None:
            return target.name in rules.plain or target.name in rules.params
        facts = self.files.get(target.path)
        if facts is None:
            return False
        if target.name in facts.classes:
            # One of a few fixed values.
            bases = facts.classes[target.name].bases
            return any(b.endswith(("Enum", "Request", "Session")) for b in bases)
        value = facts.units[0].vars.get(target.name, NOTHING)
        if self.made(value, rules):
            return True
        written = {".".join((e[1][1], *e[2])) for e in value if e[1][0] == "name"}
        if written and all(re.match(r"(?:\w+\.)?Literal\b", one) for one in written):
            return "typing.Literal" in rules.plain  # Field = Literal["name", "date"]
        names = [n for e in value if e[1][0] == "name" for n in [e[1][1]]]
        return bool(names) and all(
            n.endswith("()")
            and "." not in n
            and self.plain(facts.units[0], n[:-2], rules)
            for n in names
        )

    def maker(self, unit):
        """Decorators belong to the unit around the function."""
        return self.units[unit.id[0], 0]

    # Values

    def language(self, unit):
        return self.rules[self.files[unit.id[0]].language]

    def solve(self, unit, value, depth=0):
        """{entry: trail} with calls, variables and names replaced by what they are."""
        found = Value()
        if depth > MAX_DEPTH:
            self.short = True
            return found
        for one in value:
            at, base, path, exact, lead, clean = one
            clean = self.labels(unit, clean, depth)
            if base[0] == "const":
                add(found, one, ())
                continue
            some = self.behind(unit, base, path, depth)
            if exact and not at and not lead and not clean:
                for last, trail in some.items():
                    add(found, last, trail)
                continue
            outer = at, None, (), exact, lead, clean
            for key, trail in (some if exact else self.whole(some)).items():
                for last in self.compose(outer, key):
                    add(found, last, trail)
        return found

    def behind(self, unit, base, path, depth):
        """{entry: trail} of what a path reads from a base."""
        key = unit.id[0], base, path
        # The results of this unit can still grow. Everything else stays as it is.
        if self.open:
            # A variable for several units notes what it depends on.
            found = Value()
            self.read_base(unit, base, path, depth, found)
            return found
        if base[0] == "call" and base[1] == self.unit:
            known = self.results.get((base[1], base[2]))
            key = *key, known.times if known else 0
        return self.remember(
            key, lambda found: self.read_base(unit, base, path, depth, found)
        )

    def remember(self, key, make):
        """Work a value out once. Variables can depend on each other in a circle.

        What is found inside such a circle can lack something. It is only kept until
        the value that led into the circle is complete.
        """
        if key in self.memo:
            self.again(self.memo_from[key])
            return self.memo[key]
        if key in self.partly:
            self.short = True
            return dict(self.partly[key])
        first, before, self.short = not self.partly, self.short, False
        self.partly[key] = found = Value()
        outside = self.trace, self.since
        self.trace, self.since = set(), self.clock
        try:
            make(found)
        finally:
            inside = self.since, self.trace
            self.trace, self.since = outside
            self.again(inside)
        if first or not self.short:
            self.memo[key], self.memo_from[key] = found, inside
            del self.partly[key]
        if first:
            self.partly.clear()
            self.short = False
        self.short = self.short or before
        return found

    def read_base(self, unit, base, path, depth, found):
        outer = (), None, path, True, "", NOTHING
        for inner, trail in self.based(unit, base, depth).items():
            for item in self.compose(outer, inner) if path else (inner,):
                if item[1][0] in ("name", "new", "module"):
                    for last in self.normal(unit, item, depth):
                        add(found, last, trail)
                else:
                    add(found, item, trail)

    @staticmethod
    def compose(outer, inner):
        """What outer reads from a value of which inner is one entry."""
        at, _, path, exact, lead, clean = outer
        if not path:
            at2, base, path2, exact2, lead2, clean2 = inner
            if clean and at2 and not at:
                if ("not", at2[0]) in clean:
                    return  # something else was put there since
                clean = frozenset(x for x in clean if x[0] != "not")
            if exact:
                if at2 and clean and ("not", at2[0]) in clean:
                    return  # outer has something else at this key
                yield (
                    (*at, *at2)[: weakness_units.MAX_PATH] if at else at2,
                    base,
                    path2,
                    exact2,
                    led(lead, lead2) if lead else lead2,
                    weakness_units.joined(clean2, clean) if clean else clean2,
                )
                return
        values = (inner,)
        for key in path:
            values = weakness_units.read(values, key)
        for at2, base, path2, exact2, lead2, clean2 in values:
            if at2 and ("not", at2[0]) in clean:
                continue
            place = (*at, *at2)[: weakness_units.MAX_PATH] if exact else at
            if not exact and base[0] in ("unit", "class"):
                continue
            yield (
                place,
                base,
                path2,
                exact and exact2,
                led(lead, lead2),
                weakness_units.joined(clean2, clean),
            )

    def based(self, unit, base, depth):
        kind = base[0]
        if kind == "call":
            if base[1] != self.unit:
                self.use("call", base[1], base[2])
            else:
                self.trace.add(base)
            return self.results.get((base[1], base[2]), {})
        if kind == "put":
            self.use("call", base[1], base[2:])
            return self.results.get((base[1], base[2:]), {})
        if kind == "var":
            return self.variable(self.units[base[1]], base[2], depth)
        if kind == "param":
            return self.parameter(base, depth)
        if kind == "name":
            return {entry(base): ()}
        return {entry(base): ()}

    def parameter(self, base, depth):
        found = {entry(base): ()}
        owner, number = self.units[base[1]], base[2]
        source = self.inputs.get((base[1], number))
        line = owner.line
        if isinstance(source, str):
            return {entry(("name", source)): ()}
        if source is not None:
            step = Step(owner.id[0], line, source.what)
            base = "input", source.kind, owner.id[0], line
            value = frozenset((entry(base, clean=source.clean),))
            for kind in owner.types.get(number, ()):
                value = self.shaped(owner, kind, value)
            if number in owner.defaults:
                labels = self.promised(owner, owner.defaults[number])
                value = weakness_units.cleaned(value, labels)
            return dict.fromkeys(value, (step,))
        for kind in owner.types.get(number, ()):
            for item, trail in self.typed(owner, kind).items():
                add(found, item, trail)
        if number in owner.defaults:
            maker = self.units[owner.id[0], 0]
            value = self.solve(maker, owner.defaults[number], depth + 1)
            for item, trail in value.items():
                if item[1][0] in WRITTEN or item[1][0] in ("input", "new"):
                    add(found, item, trail)
        if owner.owner and not owner.plain and number == 0:
            add(found, entry(("new", *owner.owner)), ())
        named = self.language(owner).params.get(owner.params[number])
        if named and self.imports(owner.id[0], named[0]):
            add(found, entry(("name", named[1])), ())
        return found

    def shaped(self, unit, kind, value, depth=0):
        """Input without the fields that can only hold numbers and the like."""
        target = self.resolve(unit, kind)
        facts = target and target.path and self.files.get(target.path)
        known = facts.classes.get(target.name) if facts else None
        self.models = self.models + 1 if depth else 0
        if self.models > MAX_SHAPED:
            self.partial(unit.id[0], "too-complex")
            return value
        if depth > 8 or facts is None:
            return value
        maker, rules = facts.units[0], self.language(unit)
        if known is None:  # Slug = Annotated[str, Field(pattern="[a-z]+")]
            labels = self.promised(maker, maker.vars.get(target.name, ()))
            return weakness_units.cleaned(value, labels)
        for base in known.bases:
            value = self.shaped(maker, base, value, depth + 1)
        for name, kinds in known.types.items():
            if kinds and all(self.plain(maker, one, rules) for one in kinds):
                value = weakness_units.put(value, name, NOTHING)
            elif len(kinds) == 1 and rules.promises:
                some = weakness_units.read(value, name)
                same = self.shaped(maker, kinds[0], some, depth + 1)
                if same != some:
                    value = weakness_units.put(value, name, same)
        for name, labels in self.checked(facts, known):
            if name is None:
                value = weakness_units.cleaned(value, labels)
                continue
            some = weakness_units.read(value, name)
            some = weakness_units.cleaned(some, labels)
            value = weakness_units.put(value, name, some)
        return value

    def checked(self, facts, kind):
        """(field, rules) that a model checks: name = Field(pattern=...), and those of a
        method such as @field_validator."""
        maker, rules = facts.units[0], self.language(facts.units[0])
        for target, path, value in maker.effects if rules.promises else ():
            if len(path) == 1 and any(
                e[1] == ("class", maker.id[0], kind.name) for e in target
            ):
                if labels := self.promised(maker, value):
                    yield path[0], labels
        for unit, site in self.validators(facts, kind):
            labels = self.labels(unit, unit.done.get(1, NOTHING), 1)
            name = unit.name.rpartition(".")[2]
            texts = [t for v, _ in site.args for t in weakness_units.constants(v)]
            if not labels and self.throws(unit):
                labels = {
                    doubted(UNSURE, name)
                }  # it refuses something, and nobody knows what
            for text in (texts or [None]) if labels else ():
                yield text, labels  # None: every field

    def validators(self, facts, kind):
        """The methods of a model that a library calls to check it: (unit, call that
        marks it)."""
        maker, rules = facts.units[0], self.language(facts.units[0])
        for number in kind.methods.values() if rules.validators else ():
            unit = facts.units[number[1] if isinstance(number, tuple) else number]
            for one in [e for mark in unit.decorators for e in mark]:
                if one[1][0] != "call":
                    continue
                site = self.units[one[1][1]].sites[one[1][2]]
                names = {
                    e[1][1] for e in self.solve(maker, site.func) if e[1][0] == "name"
                }
                if names & rules.validators:
                    yield unit, site

    def throws(self, unit):
        """raise ValueError("..."), raise HTTPException(400)"""
        return any(
            str(path[-1] if path else base[-1]).endswith(("Error", "Exception"))
            for site in unit.sites
            for _, base, path, *_ in site.func
        )

    def vetted(self, kind, result, depth=0):
        """The fields of a new object, with what its class makes sure of."""
        facts = self.files.get(kind[0])
        known = facts.classes.get(kind[1]) if facts else None
        if known is None or depth > 8 or not self.language(facts.units[0]).validators:
            return result
        for base in known.bases:
            target = self.project.resolve(kind[0], base)
            if target and target.path:
                result = self.vetted((target.path, target.name), result, depth + 1)
        for name, labels in self.checked(facts, known):
            result = {
                (*i[:5], i[5] | labels) if name in (None, *i[0][:1]) else i: trail
                for i, trail in result.items()
            }
        return result

    def promised(self, unit, value):
        """The rules for which a written description makes input safe."""
        rules, found = self.language(unit), set()
        for one in value if rules.promises else ():
            if one[1][0] != "call" or one[0] or one[2]:
                continue
            maker = self.units[one[1][1]]
            site = maker.sites[one[1][2]]
            names = {e[1][1] for e in self.solve(maker, site.func) if e[1][0] == "name"}
            if names & rules.promises.keys():
                found |= rules.promises[min(names)](self, maker, site)
        return frozenset(found)

    def imports(self, path, library):
        module = self.project.names.modules.get(path)
        return module is not None and any(
            source.partition(".")[0] == library
            for source, _ in module.imported.values()
        )

    def typed(self, unit, kind):
        target = self.resolve(unit, kind)
        if target is None:
            return {}
        if target.path is None:
            return {entry(("name", target.name + "()")): ()}
        facts = self.files.get(target.path)
        if facts and target.name in {*facts.units[0].vars} - {*facts.classes}:
            maker = facts.units[0]
            if self.made(maker.vars[target.name], self.language(unit)):
                return self.solve(maker, maker.vars[target.name], 1)
            return self.behind(unit, ("name", kind), (), 1)
        return {entry(("new", target.path, target.name)): ()}

    def normal(self, unit, item, depth):
        """Look up names, and fields of objects of the project."""
        at, base, path, exact, lead, clean = item
        if base[0] == "name":
            outer = at, None, (), exact, lead, clean
            for inner in self.name(unit, base[1], path, depth):
                yield from self.compose(outer, inner)
                if inner[1][0] == "class" and inner[2] and self.language(unit).member:
                    for one in [*self.field(unit, inner[1], inner[2], depth)]:
                        yield from self.compose(outer, one)
            return
        if base[0] == "module" and exact:
            names = [*takewhile(str.isidentifier, path)]
            target = self.project.names.exported(base[1], ".".join(names))
            if target is not None and target.path is None:
                rules = self.language(unit)
                full = self.named(rules, target.name, path[len(names) :])
                yield at, self.source(rules, full, unit), (), exact, lead, clean
            elif target is not None and target.name:
                for inner in self.own(target, path[len(names) :], False, depth):
                    yield from self.compose((at, None, (), exact, lead, clean), inner)
            else:
                yield item
            return
        if base[0] == "new" and path and exact:
            outer = at, None, (), exact, lead, clean
            for inner in self.members(unit, base, path, depth):
                yield from self.compose(outer, inner)
        yield item

    def members(self, unit, base, path, depth):
        """What a field of an object of the project holds, or has from a library."""
        member = self.language(unit).member
        if member and self.method(base[1:], path[0]) is None:
            found = member(self, unit, base[1:], path)
            if found is not None:
                return [*found]
        return [*self.field(unit, base, path, depth)]

    def libraries(self, kind):
        """Full names of the library classes that a class of the project is based on."""
        if kind in self.ancestry:
            return self.ancestry[kind]
        facts = self.files.get(kind[0])
        known = facts.classes.get(kind[1]) if facts else None
        self.ancestry[kind] = found = []  # a class that is based on itself
        sure = True
        for base in known.bases if known else ():
            first, *rest = base.split(".")
            behind = [*self.name(facts.units[0], first, tuple(rest), 0)]
            sure = sure and bool(behind)
            for _, own, path, *_ in behind:
                if own[0] == "class" and not path and own[1:] != kind:
                    found += self.libraries(own[1:])
                elif own[0] == "name" and not path:
                    found.append(own[1])
        found[:] = dict.fromkeys(found)
        if not sure:  # not known yet
            del self.ancestry[kind]
        return found

    def field(self, unit, base, path, depth):
        """What methods of the class put into a field, looked up once for each unit."""
        key = unit.id[0], base, path, "field"
        return self.remember(
            key, lambda found: self.read_field(unit, base, path, depth, found)
        )

    def read_field(self, unit, base, path, depth, found):
        if self.method(base[1:], path[0]) is not None:
            return
        self.use("field", base[1], base[2], path[0])
        outer = (), None, path[1:], True, "", NOTHING
        poured = self.fields.get((base[1], base[2], weakness_units.NAMES), {})
        if poured:
            self.use("field", base[1], base[2], weakness_units.NAMES)
        poured = [((weakness_units.NAMES, *e[0]), *e[1:]) for e in poured]
        rows = [(outer, e) for e in self.fields.get((*base[1:3], path[0]), {})]
        rows += [((*outer[:2], path, *outer[3:]), e) for e in poured]
        for outer, inner in rows:
            for item in self.compose(outer, inner):
                if item[1][0] not in ("new", "name") or not item[2]:
                    add(found, item, ())
                elif depth < MAX_DEPTH:
                    for last in self.normal(unit, item, depth + 4):
                        add(found, last, ())
                else:
                    self.short = True

    def name(self, unit, name, path, depth):
        """The entries that a written name with a path stands for."""
        key = unit.id[0], name, path
        if key in self.known:
            yield self.known[key]
            return
        rules = self.language(unit)
        known = self.linked.get(rules.language, {}).get(name)
        if known is not None and known.path is not None:
            yield from self.own(known, path, False, depth)
            return
        if name.startswith("library:"):
            full = self.named(rules, name[8:], path)
            yield self.arrival(rules, full, unit)
            return
        whole = [name]
        for key in path:
            if not key.isidentifier():
                break
            whole.append(key)
        rest = path[len(whole) - 1 :]
        text = ".".join(whole)
        called = text.endswith("()")
        target = self.resolve(unit, text.removesuffix("()"))
        if target is None and path and self.at_home(unit.id[0], name):
            # The file it comes from does not say what this part of it is.
            target, found = self.resolve(unit, name), False
            for item in self.own(target, path, called, depth) if target else ():
                found = True
                yield item
            if not found:
                yield entry(("name", "?." + path[-1]))
        elif target is None:
            yield self.outside(unit, key, self.named(rules, name, path))
        elif target.path is None:
            full = self.named(rules, target.name + "()" * called, rest)
            yield self.outside(unit, key, full)
        else:
            yield from self.own(target, rest, called, depth)

    def outside(self, unit, key, full):
        """A name that is not from the project stays the same, whatever is learned."""
        found = self.arrival(self.language(unit), full, unit)
        if found[1][0] == "name":
            self.known[key] = found
        return found

    def arrival(self, rules, full, unit):
        base, clean = self.source(rules, full, unit), NOTHING
        if base[0] == "input" and rules.settles:
            clean = rules.settles(self, unit, full)
        return entry(base, clean=clean)

    def at_home(self, path, name):
        """Whether a name is imported from another file of the project."""
        module = self.project.names.modules.get(path)
        if module is None or name not in module.imported:
            return False
        return self.project.names.locate(path, module.imported[name][0]) is not None

    def own(self, target, rest, called, depth):
        """A definition of the project: a function, a class, a method or a variable."""
        facts = self.files.get(target.path)
        if facts is None:
            return
        first, _, inner = target.name.partition(".")
        path = (*(inner.split(".") if inner else ()), *rest)
        if target.name in facts.names and not rest and "." in target.name:
            yield entry(("unit", (target.path, facts.names[target.name])))
        elif first in facts.classes:
            kind = "new" if called else "class"
            yield entry((kind, target.path, first), path)
        elif first in facts.names and first not in facts.units[0].vars:
            yield entry(("unit", (target.path, facts.names[first])), path)
        elif first in facts.units[0].vars and depth < MAX_DEPTH:
            module = facts.units[0]
            value = self.variable(module, first, depth)
            for item in value:
                for found in self.compose(((), None, path, True, "", NOTHING), item):
                    if found[3] and found[1][0] != "param" or found[1][0] == "input":
                        yield self.read_name(module, found)

    def read_name(self, unit, item):
        at, base, path, exact, lead, clean = item
        if base[0] == "name" and path:
            rules = self.language(unit)
            base = self.source(rules, self.named(rules, base[1], path), unit)
            return at, base, (), exact, lead, clean
        return item

    def named(self, rules, name, path):
        """The full name of what a path reads, with the short names of kinds."""
        key = rules.language, name, path
        if key not in self.full:
            first, *rest = name.split(".")
            name = rules.kinds.get(first, first)
            for part in (*rest, *path):
                name = f"{name}.{part}"
                name = rules.kinds.get(name, name)
            self.full[key] = name
        return self.full[key]

    def source(self, rules, name, unit):
        found = name
        while found:
            known = rules.sources.get(found)
            if known is not None:
                behind = name[len(found) + 1 :].split(".")
                if known.kind == "file" and not SERVER_MADE.isdisjoint(behind):
                    return "name", "?.made by the server"
                return ("input", known.kind, known.what, found)
            found = found.rpartition(".")[0]
        return "name", name

    def labels(self, unit, clean, depth):
        """Replace tests by the rules for which they make a value safe."""
        if clean in self.sets:
            self.again(self.sets_from[clean])
            return self.sets[clean]
        if all(isinstance(label, str) for label in clean):
            return clean
        if self.testing:  # a test that is under way can lack something
            return self.labels_of(unit, clean, depth)
        make = partial(self.labels_of, unit, clean, depth)
        self.traced(self.sets_from, clean, make, self.sets)
        return self.sets[clean]

    def labels_of(self, unit, clean, depth):
        found = set()
        for label in sorted(clean, key=repr) if len(clean) > 1 else clean:
            if isinstance(label, str) or label[0] == "not":
                found.add(label)
            elif label[0] == "item":  # of a list, which is itself no address
                some = self.labels(unit, frozenset(label[1:]), depth)
                some = {one for one in some if not unsure(one)}
                found |= some - {LISTED, *PLACES} if LISTED in some else some
            elif label[0] == "both":
                ways = [self.labels(unit, frozenset(way), depth) for way in label[1:]]
                found |= frozenset.intersection(*map(frozenset, ways))
                if all(not DOUBTS.isdisjoint(way) for way in ways):
                    found |= ways[0] & DOUBTS
            elif label in self.tests:
                self.again(self.tests_from[label])
                found |= self.tests[label]
            elif depth < MAX_TESTS:
                # A test that depends on itself says nothing.
                self.tests[label] = NOTHING
                self.tests_from[label] = self.clock, NOTHING
                make = partial(self.tested, label, depth + 1)
                self.testing += 1
                try:
                    self.traced(self.tests_from, label, make, self.tests)
                finally:
                    self.testing -= 1
                found |= self.tests[label]
        if len(doubts := found & DOUBTS) > 1:
            found -= doubts - {max(doubts)}  # one is enough for a question
        return frozenset(found)

    def tested(self, label, depth):
        kind, owner, number, argument, *holds = label
        unit, ways = self.units[owner], []
        site, rules = unit.sites[number], self.language(unit)
        for target, receiver in self.targets(unit, site, depth):
            found = set()
            ways.append(found)
            if not rules.vague and (asked := self.doubts(target, rules, kind)):
                found.add(doubted(UNSURE, asked))
            if target[0] == "unit":
                callee = self.units[target[1]]
                if receiver and receiver[1][0] == "param" and not callee.owner:
                    receiver = None  # it was handed over, and has no object
                if rules.proves:
                    found |= rules.proves(self, callee, kind, *holds)
                if isinstance(argument, tuple):
                    first, field = argument
                    if isinstance(first, str):
                        if first not in callee.params:
                            continue
                        first = callee.params.index(first)
                    else:
                        first += receiver is not None
                    index = first, field
                elif isinstance(argument, str):
                    if argument not in callee.params:
                        continue
                    index = callee.params.index(argument)
                else:
                    index = argument + (receiver is not None and argument >= 0)
                    index = 0 if argument < 0 else index
                known = callee.done if kind == "done" else callee.holds
                key = index if kind == "done" else (index, holds[0])
                some = known.get(key, NOTHING)
                found |= self.labels(callee, some, depth + 1)
            elif target[0] == "name":
                holds = holds or [True]
                if rules.doubts and argument != -1 and kind == "test":
                    found |= rules.doubts(target[1], *holds)
                for name in (target[1], "*." + target[1].rpartition(".")[2]):
                    if kind == "done" and name not in rules.refuses:
                        continue
                    proof = rules.proofs.get(name)
                    if proof:
                        found |= proof(self, unit, site, argument, holds[0], depth)
                    guard = rules.guards.get(name)
                    fits = guard and argument in (guard.arg, guard.name)
                    if guard and guard.rules == {VAGUE} and isinstance(argument, tuple):
                        fits = argument[0] == guard.arg  # a field of what it looks at
                    if fits and guard.holds == holds[0]:
                        found |= guard.rules
                        break
        # Which of them it is depends on the caller, so all of them have to say it.
        asked = {label for found in ways for label in found if unsure(label)}
        return set.intersection(*ways) | asked if ways else set()

    def doubts(self, target, rules, kind):
        """The name of a call that may refuse bad values in a way nobody followed."""
        name = target[-1]  # of a library, or of a class: ("class", path, name)
        if target[0] == "unit":
            name = self.units[target[1]].name
            if rules.idle and rules.idle(self.units[target[1]]):
                return None
        elif not isinstance(name, str):
            return None
        last = name.rpartition(".")[2]
        if target[0] == "name" and kind == "test" and name.startswith("?"):
            if last in SEARCHES:  # a pattern that is put together elsewhere
                return last
        if any(n in rules.guards or n in rules.proofs for n in (name, "*." + last)):
            return None
        return last if CHECKS.search(last) and not KINDS.search(last) else None

    # Calls

    def method(self, kind, name, depth=0):
        """The unit of a method, also from a class that it is based on."""
        path, own = kind
        facts = self.files.get(path)
        known = facts.classes.get(own) if facts else None
        if known is None or depth > 8:
            return None
        if name in known.methods:
            return known.methods[name]
        for base in known.bases:
            target = self.project.resolve(path, base)
            if target and target.path:
                found = self.method((target.path, target.name), name, depth + 1)
                if found:
                    return found
        return None

    def methods(self, kind, name):
        """The unit of a method. Where a class only names it, those of its heirs."""
        found = self.method(kind, name)
        if found is None:
            return self.of_heirs(kind, name) if self.language_of(kind).member else []
        unit = self.units[found]
        marks = {
            e[1][1].rpartition(".")[2]
            for m in unit.decorators
            for e in m
            if e[1][0] == "name"
        }
        if "abstractmethod" not in marks and (
            unit.sites
            or unit.returns
            or unit.effects
            or self.language(unit).member is None
        ):
            return [found]
        return self.of_heirs(unit.owner or kind, name, found) or [found]

    def language_of(self, kind):
        facts = self.files.get(
            kind[0]
        )  # not there for a test file that starts no server
        return self.rules[facts.language if facts else weakness_code.language(kind[0])]

    def of_heirs(self, kind, name, found=None):
        """The methods of this name in the classes that are based on a class."""
        made, waiting, seen = {}, [kind], set()
        while waiting and len(made) < MAX_KINDS:
            one = waiting.pop(0)
            if one in seen:
                continue
            seen.add(one)
            facts = self.files.get(one[0])
            own = facts and facts.classes.get(one[1])
            own = own and own.methods.get(name)
            if own and own != found:
                made[own] = None
            waiting += self.inherit(one)
        if waiting:
            self.partial(kind[0], "too-complex")
        return [*made]

    def inherit(self, kind):
        """The classes that are based on a class of the project."""
        if self.heirs is None:
            self.heirs = defaultdict(list)
            for path, facts in self.files.items():
                for name, known in facts.classes.items():
                    for base in known.bases:
                        target = self.project.resolve(path, base)
                        if (
                            target
                            and target.path
                            and (target.path, target.name) != (path, name)
                        ):
                            self.heirs[target.path, target.name].append((path, name))
        return self.heirs.get(kind, [])

    def targets(self, unit, site, depth=0):
        """What a call reaches: (("unit", id) or ("name", name) or ("class", ...),
        entry of the object before the dot)."""
        found = {}
        for aim in site.aims:
            if aim.path is None:
                found["name", aim.name] = None
            elif aim.path in self.files:
                number = self.files[aim.path].names.get(aim.name)
                if number is not None:
                    found["unit", (aim.path, number)] = None
        if site.aims:
            return [*found.items()]
        plain = tuple((*e[:5], NOTHING) for e in site.func)
        keeps = self.language(unit).keeps
        table = self.looked_up(unit, site, depth)
        for item in [*self.solve(unit, plain, depth)]:
            at, base, path, exact, lead, clean = item
            if at or not exact:
                if not at and base[0] in ("input", "param"):
                    name = "?." + (path[-1] if path else self.last(site))
                    found.setdefault(
                        ("name", name), (at, base, path, exact, lead, clean)
                    )
                elif not at and base[0] == "name" and base[1] in keeps:
                    found["name", f"{base[1]}.{self.last(site)}"] = None
                continue
            before = (at, base, path[:-1], exact, lead, clean)
            if table and not path and base[0] in ("unit", "class", "new"):
                continue
            if base[0] == "unit" and not path:
                found[base] = None
            elif base[0] == "class":
                if not path:
                    found[base] = None
                elif method := self.method(base[1:], path[0]):
                    found["unit", method] = entry(base)
                else:
                    found["name", "?." + path[-1]] = before
            elif base[0] == "new":
                name = path[0] if path else "__call__"
                methods = self.methods(base[1:], name) if len(path) < 2 else []
                for method in methods:
                    found["unit", method] = before
                if not methods and len(path) == 1:
                    found["name", "?." + path[-1]] = before
            elif base[0] == "param":
                # callback(x) has no object before the dot, callbacks.done(x) has one.
                # In JavaScript every callback would then get to every other one.
                own = path or self.language(unit).language != "go"
                for target in self.handed(base, path):
                    found.setdefault(target, before if own else None)
                name = "?." + path[-1] if path else "?"
                found.setdefault(("name", name), before)
            elif base[0] == "input":
                if site.kind == "set" and isinstance(base[3], str):
                    found["name", base[3]] = None  # location.href = x
                    continue
                found["name", "?." + self.last(site)] = item
            elif base[0] == "name":
                found[base] = None
            elif base[0] == "pattern" and path:
                found["name", "~pattern." + path[-1]] = before
        if not found and site.name:
            found["name", "?." + site.name] = None
        for target in found:
            if target[0] == "unit" and self.units[target[1]].plain:
                found[target] = None
        known = [t for t in found if t[0] != "name" or not t[1].startswith("?")]
        if known:
            found = {t: found[t] for t in known}
        return [*found.items()][:MAX_TARGETS]

    def looked_up(self, unit, site, depth):
        """TOOLS.get(name) in Python asks the table and calls none of its entries."""
        if not self.language(unit).serves or self.last(site) not in TABLE:
            return False
        before = self.solve(unit, self.object(site), depth)
        return any(e[0][:1] == (EVERY,) for e in before)

    @staticmethod
    def last(site):
        if site.name:
            return site.name
        return next((e[2][-1] for e in sorted(site.func, key=repr) if e[2]), "")

    def handed(self, base, path):
        """What callers hand over as this parameter decides which method it is."""
        self.use("facts", base[1], base[2])
        unit = self.units[base[1]]
        rules = self.language(unit)
        itself = unit.owner and not unit.plain and base[2] == 0
        name = unit.name.rpartition(".")[2]
        for item in [*self.facts.get((base[1], base[2]), {})]:
            if itself and (
                item[1][0] != "new" or self.method(item[1][1:], name) != unit.id
            ):
                continue  # not an object that has this method
            for found, _ in self.opened(((), None, path, True, "", NOTHING), item):
                at, own, inner, exact, *_ = found
                if at or not exact:
                    continue
                if own[0] == "name":
                    yield "name", self.named(rules, own[1], inner)
                elif own[0] == "unit" and not inner:
                    yield own
                elif own[0] == "new" and len(inner) == 1:
                    for method in self.methods(own[1:], inner[0]):
                        yield "unit", method

    def examine(self, unit):
        """Returns whether the time ended before the end of the unit."""
        rules = self.language(unit)
        self.tests.clear()
        self.sets.clear()
        self.memo.clear()
        looked = self.looked.setdefault(unit.id, {})
        if self.stale(looked, "handler"):
            looked.clear()  # it says which parameters are input
            self.look(looked, "handler", partial(self.handler, unit, rules))
        for _ in range(2 if unit.again else 1):
            for number, site in enumerate(unit.sites):
                if number % 16 == 15 and self.spent():
                    return True
                if self.stale(looked, number):
                    make = partial(self.call, unit, number, site, rules)
                    self.look(looked, number, make)
        if self.aside and unit.id[1]:
            for one in self.nested[unit.id]:
                self.wake(one)
        if self.stale(looked, "end"):
            self.look(looked, "end", partial(self.end, unit))

    def stale(self, looked, part):
        """Whether something that this part of a unit read has changed since."""
        if part not in looked:
            return True
        time, read = looked[part]
        return any(self.when.get(key, 0) > time for key in read)

    def look(self, looked, part, make):
        self.trace, self.since, self.received = set(), self.clock, None
        make()
        looked[part] = self.since, self.trace

    def end(self, unit):
        """What a unit gives back, and what it puts into objects of others."""
        line = unit.lines.get(unit.id, unit.line)
        given = self.solve(unit, unit.returns)
        for sink in self.inserted.get(unit.id, ()):
            place = Step(unit.id[0], line, sink.what)
            for item, trail in given.items():
                self.hit(item, sink, (place, 0), trail, (place,))
        value = {
            item: longer(trail, Step(unit.id[0], line, GIVEN)) if trail else ()
            for item, trail in given.items()
        }
        self.grow(self.returns, unit.id, value, "returns", unit.id)
        for target, path, value in unit.effects:
            self.effect(unit, target, path, self.solve(unit, value))
        return False

    def effect(self, unit, target, path, value, last=False):
        """Something was put into an object that others may see. last: the function ends
        here, so that only its caller can still see it, and those who see all objects of
        a class."""
        own = self.language(unit).apart
        for item in self.solve(unit, target):
            at, base, inner, exact, *_ = item
            if at or not exact:
                continue
            place = (*inner, *path)[: weakness_units.MAX_PATH]
            if base[0] in ("new", "class") and not (last and own is True):
                key = base[1], base[2], place[0]
                apart = own
                if callable(apart):
                    apart = apart(self, base[1:])
                left = ("param", "input") if apart else ("param",)
                put = {
                    ((*place[1:], *e[0])[: weakness_units.MAX_PATH], *e[1:]): trail
                    for e, trail in value.items()
                    if e[1][0] not in left
                }
                self.writers[key].add(self.unit)
                self.grow(self.fields, key, put, "field", *key)
            if base[0] == "param":
                # What an inner function keeps of its request is for later requests.
                later = base[1] != unit.id and self.language(unit).serves
                if later:
                    self.use("callers", unit.id)
                    later = not self.callers[unit.id]
                put = {
                    ((*place, *e[0])[: weakness_units.MAX_PATH], *e[1:]): t
                    for e, t in value.items()
                    if not (later and e[1][0] == "input")
                }
                key = base[1], base[2]
                self.grow(self.effects, key, put, "effects", base[1])
        for one in () if last else target:
            if one[1][0] == "call" and one[1][1] == unit.id and not one[0]:
                place = (*one[2], *path)[: weakness_units.MAX_PATH]
                put = {
                    ((*place, *e[0])[: weakness_units.MAX_PATH], *e[1:]): t
                    for e, t in value.items()
                }
                key = one[1][1], one[1][2]
                self.grow(self.results, key, put, "call", *key)

    def call(self, unit, number, site, rules):
        if site.kind == "return":
            if unit.id in self.views:
                args = [(self.solve(unit, site.args[0][0]), False)]
                self.sink(unit, site, self.views[unit.id], args, {}, True)
            return
        args = [(self.solve(unit, value), spread) for value, spread in site.args]
        named = {name: self.solve(unit, value) for name, value in site.named.items()}
        result = Value()
        for target, receiver in self.targets(unit, site):
            if target[0] == "unit":
                known = self.callers[target[1]]
                if (unit.id, number) not in known:
                    known.add((unit.id, number))
                    self.changed(("callers", target[1]))
                before = None
                if receiver is not None:
                    before = self.same(unit, site, target[1]) or {receiver: ()}
                own = self.called_back(unit, site, target, receiver)
                some = self.enter(unit, site, target[1], before, args, named, own)
                self.filled(unit, number, site, target[1], before, args, named)
                proven = rules.proves and rules.proves(self, self.units[target[1]], "")
                if proven:
                    some = {(*i[:5], i[5] | proven): t for i, t in some.items()}
            elif target[0] == "class":
                some = self.make(unit, site, target, args, named)
            else:
                some = self.library(unit, site, target[1], receiver, args, named, rules)
            for item, trail in some.items():
                add(result, item, trail)
        key = unit.id, number
        self.grow(self.results, key, result, "call", *key)

    def same(self, unit, site, target):
        """The object of a call, without those that have another method of that name."""
        found, name = {}, self.last(site)
        for item, trail in self.receiving(unit, site).items():
            if item[1][0] in ("new", "class") and not item[0] and not item[2]:
                if target not in self.methods(item[1][1:], name):
                    continue
            found[item] = trail
        return found

    def called_back(self, unit, site, target, receiver):
        """The entry for what a function gives that this one got as a parameter. Only
        who handed it over knows that, as for fn in retry(fn)."""
        if site.aims or self.units[target[1]].owner:
            return None
        for item in self.solve(unit, site.func):
            at, base, path, exact, *_ = item
            if base[:2] != ("param", unit.id) or not exact or at:
                continue
            if receiver is not None and base != receiver[1]:
                continue
            if target in self.handed(base, path):
                return entry(base, (*path, CALLED)[: weakness_units.MAX_PATH])
        return None

    def opened(self, outer, inner, depth=0):
        """(entry, way): compose, and what a function gives that was handed over."""
        at, _, path, exact, lead, clean = outer
        if CALLED not in path:
            for one in self.compose(outer, inner):
                yield one, ()
            return
        cut = path.index(CALLED)
        for one in self.compose(((), None, path[:cut], True, "", NOTHING), inner):
            if one[1][0] in ("param", "input"):
                for found in self.compose((at, None, path[cut:], *outer[3:]), one):
                    yield found, ()
            elif one[1][0] == "unit" and not one[0] and not one[2] and depth < 4:
                made, rest = one[1][1], (at, None, path[cut + 1 :], *outer[3:])
                self.use("returns", made)
                for known, trail in [*self.returns.get(made, {}).items()]:
                    if known[1][:2] != ("param", made):
                        for found, way in self.opened(rest, known, depth + 1):
                            yield found, way or trail

    def bind(self, callee, receiver, args, named):
        """{number of the parameter: value}"""
        found, position = defaultdict(dict), 0
        sure = True  # whether no list of unknown length came before
        if receiver is not None:
            found[0].update(receiver)
            position = 1
        for value, spread in args:
            if spread:
                end = len(callee.params) if callee.rest is None else callee.rest + 1
                for number in range(min(position, max(0, end - 1)), end):
                    if number < position and number != callee.rest:
                        continue
                    if callee.params[number] in named:
                        continue
                    if sure and number == callee.rest == position:
                        some = value  # one list becomes the other
                    elif number == callee.rest:
                        some = self.remaining(value, number - position)
                        if not sure:
                            some = self.listed(self.inside(some), EVERY)
                    elif sure:
                        some = self.inside(value, str(number - position))
                    else:
                        some = self.inside(value)
                    for item, trail in some.items():
                        add(found[number], item, trail)
                sure = sure and self.length(value) > 0
                position += self.length(value)
                continue
            number, lead = min(position, max(0, len(callee.params) - 1)), ()
            if callee.rest is not None and position >= callee.rest:
                key = str(position - callee.rest) if sure else EVERY
                number, lead = callee.rest, (key,)
            for item, trail in value.items() if callee.params else ():
                item = ((*lead, *item[0])[: weakness_units.MAX_PATH], *item[1:])
                add(found[number], item, trail)
            position += 1
        for name, value in named.items():
            if name in callee.params:
                found[callee.params.index(name)].update(value)
            elif callee.more is not None and name != weakness_units.NAMES:
                for item, trail in value.items():
                    item = ((name, *item[0])[: weakness_units.MAX_PATH], *item[1:])
                    add(found[callee.more], item, trail)
        if whole := named.get(weakness_units.NAMES):
            self.poured(callee, position, named, whole, found)
        return found

    @staticmethod
    def poured(callee, position, named, whole, found):
        """f(**whole): each parameter that is still free gets its own field."""
        for number, name in enumerate(callee.params):
            if number < position or number == callee.rest or name in named:
                continue
            if number == 0 and callee.owner and not callee.plain:
                continue  # the object itself has no name for whoever calls
            for item, trail in whole.items():
                if number == callee.more:
                    if not item[0] or item[0][0] not in callee.params:
                        add(found[number], item, trail)
                    continue
                for part in weakness_units.read(frozenset((item,)), name):
                    add(found[number], part, trail)

    @staticmethod
    def whole(value):
        """A parsed address as text is its href, and not what else can be read of it."""
        if not {("href",), ("searchParams",)} <= {e[0] for e in value}:
            return value  # an object with a field of that name
        parts = weakness_units.BEHIND_HOST
        return {e: t for e, t in value.items() if not e[0] or e[0][0] not in parts}

    @classmethod
    def inside(cls, value, key=EVERY):
        found = {}
        for item, trail in cls.whole(value).items():
            for part in weakness_units.read(frozenset((item,)), key):
                add(found, part, trail)
        return found

    @staticmethod
    def listed(value, key):
        return {((key, *i[0])[:5], *i[1:]): trail for i, trail in value.items()}

    @classmethod
    def remaining(cls, value, place):
        """The rest of a list, from one place on."""
        found = {}
        for item, trail in cls.whole(value).items():
            if not (item[0] and item[0][0].isdecimal()):
                for part in weakness_units.read(frozenset((item,)), EVERY):
                    add(found, ((EVERY, *part[0]), *part[1:]), trail)
            elif int(item[0][0]) >= place:
                at = str(int(item[0][0]) - place), *item[0][1:]
                add(found, (at, *item[1:]), trail)
        return found

    @staticmethod
    def length(value):
        """How many places a list has that was written out. 0 if nobody knows."""
        places = [item[0][0] if item[0] else EVERY for item in value]
        if not places or not all(place.isdecimal() for place in places):
            return 0
        return max(map(int, places)) + 1

    def enter(self, unit, site, target, receiver, args, named, own=None):
        """A call of a function of the project. own: the entry that stands for its
        result, except for what it makes of the arguments."""
        callee = self.units[target]
        if receiver is None and callee.owner and args and callee.params:
            receiver = None  # Class.method(object, ...)
        bound = self.bind(callee, receiver, args, named)
        step = Step(unit.id[0], site.line, PASSED)
        for number, value in bound.items():
            facts = {
                item: ()
                for given in value
                for item in (given, *self.handed_on(given))
                if item[1][0] in WRITTEN and item[1][0] != "const" and item[3]
                # request.params is input of this call only
                if all(one[1][0] != "input" for one in self.normal_name(item))
            }
            self.grow(self.facts, (target, number), facts, "facts", target, number)
        self.use("returns", target)
        self.use("sinks", target)
        self.use("effects", target)
        for key, hit in [*self.sinks.get(target, {}).items()]:
            outer = key[0]
            for item, trail in self.replaced(target, outer, bound).items():
                if item[0]:
                    continue  # only a field of what goes into the dangerous call
                self.hit(item, hit.sink, hit.place, longer(trail, step), hit.steps)
        result = {own: ()} if own else {}
        for item, trail in [*self.returns.get(target, {}).items()]:
            if own and item[1][0] in CARRIES and item[1][:2] != ("param", target):
                continue
            for found, before in self.replaced(target, item, bound).items():
                way = longer(before, step, *trail) if before else trail
                add(result, found, way)
        if callee.gives and not any(
            i[1][0] in ("new", "name") and not i[0] for i in result
        ):
            for kind in callee.gives:
                for item in self.written(callee, kind):
                    add(result, item, ())
        return result

    def written(self, unit, kind):
        """What a function gives back by its written type, if that says something."""
        for item in self.typed(unit, kind):
            base = item[1]
            if base[0] == "new":
                yield item
            elif base[0] == "name":
                full = self.named(self.language(unit), base[1], item[2])
                if full != base[1]:
                    yield entry(("name", full))

    def handed_on(self, item):
        """What the callers of this function gave for a parameter that goes on."""
        at, base, path, exact, *_ = item
        if base[0] != "param" or not exact or at:
            return
        self.use("facts", base[1], base[2])
        for known in [*self.facts.get((base[1], base[2]), {})]:
            yield from self.compose(((), None, path, True, "", NOTHING), known)

    def filled(self, unit, number, site, target, receiver, args, named):
        """What a function puts into the objects that it was given."""
        callee, shift = self.units[target], int(receiver is not None)
        found = [n for n in range(len(callee.params)) if self.effects.get((target, n))]
        if not found:
            return
        bound = self.bind(callee, receiver, args, named)
        step = Step(unit.id[0], site.line, PASSED)
        for place in found:
            index = place - shift
            if index < 0:
                given = self.object(site)
            elif index < len(site.args):
                given = site.args[index][0]
            else:
                given = site.named.get(callee.params[place], NOTHING)
            if self.shared(unit, given):
                continue
            put = {}
            for item, trail in [*self.effects[target, place].items()]:
                if item[0] and item[1][0] in ("input", "param"):
                    for one, before in self.replaced(target, item, bound).items():
                        if one[0] and one[1][0] in ("input", "param"):
                            add(put, one, longer(before, step, *trail))
            fields = defaultdict(dict)
            for (at, *rest), trail in put.items():
                fields[at[:1]][(at[1:], *rest)] = trail
            for field, value in fields.items():
                self.effect(unit, given, field, value, site.last)
            if site.last:
                continue
            key = unit.id, (number, index)
            self.grow(self.results, key, put, "call", *key)

    def shared(self, unit, value):
        shared = self.language(unit).shared
        for _, base, *_ in value if shared else ():
            if base[0] == "call" and base[1] == unit.id:
                aims = unit.sites[base[2]].aims
                if aims and aims[0].path and shared(aims[0].name):
                    return True
        return False

    def replaced(self, target, item, bound):
        """An entry in terms of the callee, in terms of the caller."""
        base = item[1]
        if base[0] != "param" or base[1] != target:
            return {item: ()}
        found = Value()
        for inner, trail in bound.get(base[2], {}).items():
            for one, way in self.opened(item, inner):
                for last in self.normal_name(one):
                    add(found, last, trail or way)
        return found

    def normal_name(self, item):
        """A name got longer by what the callee read from it."""
        at, base, path, exact, lead, clean = item
        if base[0] == "name" and path:
            rules = self.language(self.units[self.unit])
            full = self.named(rules, base[1], path)
            base, _, _, _, known = self.arrival(rules, full, self.units[self.unit])[1:]
            item = at, base, (), exact, lead, clean | known
        elif base[0] == "new" and path and exact:
            unit = self.units[self.unit]
            for inner in self.members(unit, base, path, 0):
                yield from self.compose((at, None, (), exact, lead, clean), inner)
        yield item

    def make(self, unit, site, kind, args, named):
        """An object of a class, with the fields that its constructor sets."""
        base = "new", kind[1], kind[2]
        result = {entry(base): ()}
        for name in ("__init__", "constructor"):
            target = self.method(kind[1:], name)
            if target is None:
                continue
            self.enter(unit, site, target, {entry(base): ()}, args, named)
            bound = self.bind(self.units[target], {}, args, named)
            step = Step(unit.id[0], site.line, PASSED)
            for item, trail in [*self.effects.get((target, 0), {}).items()]:
                for found, before in self.replaced(target, item, bound).items():
                    if found[1][0] != "param" or found[1][1] != target:
                        add(result, found, longer(before, step) if before else trail)
            break
        return self.vetted(kind[1:], result)

    def library(self, unit, site, name, receiver, args, named, rules):
        """A call that leaves the project."""
        last = name.rpartition(".")[2]
        unknown = name.startswith("?")
        names = ["*." + last] if unknown else [name, "*." + last]
        if site.kind == "set":
            self.sink(unit, site, self.first(rules.assigned, names), args, named)
            return {}
        sinks = self.first(rules.sinks, names)
        self.sink(unit, site, sinks, args, named)
        special = self.first(rules.special, names)
        some = special and special(self, unit, site, receiver, args, named)
        if some is not None:
            return some
        hands = self.first(rules.hands, names)
        if hands:
            return self.handed_over(unit, site, args, hands)
        cleaner = None
        if special or self.matters(unit, site, args, named):
            cleaner = self.first(rules.cleaners, names)
        elif name not in rules.gives:
            cleaner = CLEAN  # nothing goes in that could come out
        own = None if unknown else rules.kinds.get(name + "()", name + "()")
        if own and own.count("()") > MAX_CHAIN and own not in rules.kinds.values():
            own = None  # x.a().b().c() would get longer with every turn
        result = Value()
        if own:
            base = self.source(rules, own, unit)
            trail = ()
            if base[0] == "input":
                trail = (Step(unit.id[0], site.line, base[2]),)
            result[entry(base)] = trail
        if not unknown and name in rules.gives:
            for value, _ in args[rules.gives[name] :][:1]:
                for item in [*value]:
                    source = rules.handlers.get(name)
                    if item[1][0] == "unit" and not item[2]:
                        if source:
                            self.depended(item[1][1], source, rules)
                        some = self.enter(unit, site, item[1][1], None, [], {})
                        for one, trail in some.items():
                            at = one[0][1:] if one[0][:1] == (EVERY,) else one[0]
                            add(result, (at, *one[1:]), trail)  # it can yield it
                    elif item[1][0] == "new" and not item[2]:
                        made = self.method(item[1][1:], "__call__")
                        if source and made:
                            self.depended(made, source, rules)
                            own = {entry(item[1]): ()}
                            some = self.enter(unit, site, made, own, [], {})
                            result.update(some)
                    elif item[1][0] == "class":
                        made = self.method(item[1][1:], "__init__")
                        if source and made:
                            self.depended(made, source, rules)
                        result[entry(("new", *item[1][1:]))] = ()
        if name.startswith(rules.builders):
            return result
        if sinks or not unknown and name in rules.drops or "*." + last in rules.drops:
            return result
        if cleaner is not None and "*" in cleaner.rules:
            return result
        labels = cleaner.rules if cleaner else NOTHING
        if cleaner is None and rules.vague and rules.vague(name):
            labels = frozenset((VAGUE,))
        self.through(unit, site, name, receiver, args, named, labels, result)
        return result

    def matters(self, unit, site, args, named):
        """Whether input, a parameter or a function goes into a call."""
        for value in (*(v for v, _ in args), *named.values()):
            for item in value:
                if item[1][0] in CARRIES:
                    return True
        before = self.receiving(unit, site)
        return any(item[1][0] in CARRIES for item in before)

    def through(self, unit, site, name, receiver, args, named, labels, result):
        """Input that goes into an unknown call comes out of it."""
        rules, last = self.language(unit), name.rpartition(".")[2]
        unknown = name.startswith("?")
        if rules.says:
            labels = labels | rules.says(last)
        kept = rules.passes and last not in rules.passes
        stored = name.startswith(("globalThis.", "global."))  # by the app itself
        kept = kept and (site.awaited or "()" in name or name[:1] in "~?" or stored)
        before = dict(self.receiving(unit, site))
        if last == "toString":
            before = self.whole(before)
        visitors = ("input", "param")
        # The receiver was found without what is known about it.
        if receiver and not any(e[1][0] in visitors for e in before):
            before[receiver] = ()
        texts = [e[1][1] for e in before if e[1][0] == "const" and not e[0]]
        known = any(e[1][0] == "name" and not e[0] for e in before)
        keys = [*args[0][0]] if last in READS and args else ()
        keys = [str(e[1][1]) for e in keys if e[1][0] == "const" and not e[0]]
        if len(keys) != 1 or len(args[0][0]) != 1:
            keys = ()
        for item, trail in before.items():
            at, base, path, exact, lead, clean = item
            if base[0] not in visitors:
                continue
            if keys and exact:  # values.get("name") is values["name"]
                for part in weakness_units.read(frozenset((item,)), keys[0]):
                    if not part[0] or not known:
                        add(result, (*part[:5], part[5] - {FIELDS} | labels), trail)
                continue
            if at and known and last not in READS:
                continue  # request.POST is input, request.get_full_path() is not
            clean -= {FIELDS}
            keeps = exact and last in READS
            place = at[1:] if keeps else ()
            clean = weakness_units.joined(clean, labels)
            item = place, base, path, keeps, lead, clean
            add(result, item, trail)
        front = ""
        if last == "format" and len(texts) == 1 and isinstance(texts[0], str):
            front = texts[0].partition("{")[0]
        given = [value for value, _ in args] + [*named.values()]
        own = any(e[1][0] in ("input", "const") for e in before)
        carries = rules.carries
        text = carries is None or last in carries or name.startswith(rules.texts)
        if unknown and any(e[1][0] == "new" and not e[0] for e in before):
            before = {}  # a method from a library, of an object of the project
        if unknown and not text:
            # Nobody knows what a method makes of an object that a library made.
            before = {i: t for i, t in before.items() if HANDLED not in i[5]}
        if not text:
            labels = labels | {HANDLED}
        known = name in KEEPS or text and carries is not None
        if carries is None:  # such as JavaScript, where nobody says what a method keeps
            known = known or name[:1] in "?~" or BUILT_IN.match(name)
        if rules.vague:  # the language has a say of its own about unknown calls
            known = True
        opaque = NOTHING if known else frozenset((doubted(OPAQUE, last),))
        if last in READS and carries is not None:
            handed = given[1:]  # the first one is only the key
        elif not text and LOOKUP.match(last):
            handed = []  # what is found is not what was looked for
        else:
            handed = given if text or own or not unknown else []
        for number, value in enumerate(handed if not kept else ()):
            for item, trail in self.whole(value).items():
                _, base, path, _, lead, clean = item
                if base[0] in ("input", "param"):
                    clean -= {FIELDS}
                    ahead = front + (UNKNOWN if front and number else "")
                    clean = weakness_units.joined(clean, labels | opaque)
                    item = (), base, path, False, ahead + lead, clean
                    add(result, item, trail)
        self.callbacks(unit, site, before, given, result, not kept)

    def compiled(self, unit, value, depth):
        """What re.compile got, for a value that holds the pattern object."""
        waiting, seen = [(unit, value)], set()
        while waiting and len(seen) < 20:
            owner, value = waiting.pop()
            for _, base, path, *_ in value:
                if (owner.id, base) in seen or path:
                    continue
                seen.add((owner.id, base))
                if base[0] == "call":
                    made = self.units[base[1]]
                    known = made.sites[base[2]]
                    if known.args:
                        yield self.solve(made, known.args[0][0], depth + 1)
                elif base[0] == "var":
                    made = self.units[base[1]]
                    waiting.append((made, made.vars.get(base[2], NOTHING)))
                elif base[0] == "name":
                    target = self.project.resolve(owner.id[0], base[1])
                    facts = target and target.path and self.files.get(target.path)
                    if facts and target.name in facts.units[0].vars:
                        made = facts.units[0]
                        waiting.append((made, made.vars[target.name]))

    def receiving(self, unit, site):
        """The value before the dot. All targets of a call ask for it."""
        if self.received is None or self.received[0] is not site:
            self.received = site, self.solve(unit, self.object(site))
        return self.received[1]

    @staticmethod
    def object(site):
        """The value before the dot of a call."""
        if site.before is not None:
            return site.before
        return tuple(
            (at, base, path[:-1], exact, lead, clean)
            for at, base, path, exact, lead, clean in site.func
            if path
        )

    def callbacks(self, unit, site, before, given, result, passes=True):
        """A function that a library calls gets what the library got."""
        units = {
            item[1][1]
            for value in given
            for item in value
            if item[1][0] == "unit" and not item[0] and not item[2]
        }
        if not units:
            return
        value = self.inside(before)
        for some in given if passes else ():
            for item, trail in self.inside(some).items():
                if item[1][0] in ("input", "param"):
                    add(value, item, trail)
        value = {i: t for i, t in value.items() if i[1][0] in ("input", "param")}
        for target in sorted(units):
            count = len(self.units[target].params)
            some = self.enter(unit, site, target, None, [(value, False)] * count, {})
            for item, trail in some.items():
                if item[1][0] in ("input", "param"):
                    add(result, item, trail)

    def handed_over(self, unit, site, args, hands):
        """A library calls the function it was given with objects of its own."""
        given, result = [], {}
        for one in hands:
            source = one if isinstance(one, tuple) else ("name", one)
            given.append(({entry(source): ()} if one else {}, False))
        for value, _ in args:
            for item in [*value]:
                if item[1][0] == "unit" and not item[0] and not item[2]:
                    some = self.enter(unit, site, item[1][1], None, given, {})
                    result.update(some)
        return result

    @staticmethod
    def first(table, names):
        return next((table[name] for name in names if name in table), None)

    # Dangerous calls

    def sink(self, unit, site, sinks, args, named, sure=False):
        if sinks and (weighed := self.language(unit).weighed):
            sinks = [one for sink in sinks for one in weighed(sink, args)]
        for sink in sinks or ():
            if "this" in sink.args:
                named = {**named, "this": self.receiving(unit, site)}
            if not sure and not self.applies(sink, args, named):
                continue
            excused = self.language(unit).excused
            said = excused and excused(self, unit, site, sink)
            if isinstance(said, str):
                sink = replace(sink, check=said)
            elif said:
                continue
            if sink.rule in site.allowed:
                sink = replace(sink, check=sink.check or PERMITTED)
            place = Step(unit.id[0], site.line, sink.what)
            for spec in sink.args:
                for item, trail in self.argument(sink, spec, args, named).items():
                    self.hit(item, sink, (place, site.column), trail, (place,))

    def applies(self, sink, args, named):
        def written(key):
            if isinstance(key, str) and key[0].isdigit():
                value = {
                    ((), *i[1:]): t
                    for i, t in self.argument(sink, key, args, named).items()
                }
            elif isinstance(key, int):
                value = args[key][0] if key < len(args) else {}
            else:
                value = named.get(key)
                if value is None:
                    rows = [v for v, _ in args] + [named.get(weakness_units.NAMES, {})]
                    value = {}
                    for row in rows:
                        value |= {
                            (i[0][1:], *i[1:]): t
                            for i, t in row.items()
                            if i[0][:1] == (key,)
                        }
            return {
                i[1][1] if i[1][0] == "const" else i[1][1:]
                for i in value
                if not i[0] and i[1][0] in ("const", "name")
            }

        def fits(key, wanted):
            return any(
                one in wanted
                and not (isinstance(one, int) and type(one) not in map(type, wanted))
                or isinstance(one, tuple)
                and one[0] in wanted
                for one in written(key)
            )

        rows = [v for v, _ in args] + [named.get(weakness_units.NAMES, {})]
        given = {*named, *(i[0][0] for value in rows for i in value if i[0])}
        if sink.missing and given.issuperset(sink.missing):
            return False
        if not all(fits(key, wanted) for key, wanted in sink.when.items()):
            return False
        return not any(fits(key, wanted) for key, wanted in sink.unless.items())

    def argument(self, sink, spec, args, named):
        """The entries of one argument that the rule is about."""
        if spec == EVERY:
            values = [self.inside(v) if spread else v for v, spread in args]
            values += named.values()
            path = ()
        else:
            parts = spec.split(".") if isinstance(spec, str) else spec
            first, *path = parts if isinstance(parts, (list, tuple)) else [spec]
            if isinstance(first, int) or first.isdigit():
                number, values = int(first), []
                position = 0
                for value, spread in args:
                    if spread and position + self.length(value) <= number:
                        if not self.length(value):
                            values.append(self.inside(value, str(number - position)))
                            break
                        position += self.length(value)
                        continue
                    if spread:
                        values.append(self.inside(value, str(number - position)))
                        break
                    if position == number:
                        values.append(value)
                        break
                    position += 1
            else:
                values = [named[first]] if first in named else []
                more = {} if values else named.get(weakness_units.NAMES, {})
                for item, trail in more.items():
                    row = weakness_units.read(frozenset((item,)), first)
                    values.append(dict.fromkeys(row, trail))
        found = {}
        for value in values:
            for item, trail in value.items():
                if path and path[0][:1] == "$" and item[0][:1] != (path[0],):
                    continue  # only an operator that is written there
                if path and sink.part == START and item[0][:1] == (EVERY,):
                    continue  # it stands behind something, or nobody knows where
                if path and sink.part == START and not item[0] and "text" in item[5]:
                    continue  # one text, and no list with a program in front
                outer = (), None, tuple(path), True, "", NOTHING
                for one in self.compose(outer, item):
                    if not one[0]:
                        add(found, one, trail)
        return found

    def hit(self, item, sink, place, trail, steps):
        """Input reached the call, or a parameter, which then matters to callers."""
        _, base, path, exact, lead, clean = item
        if sink.rule in clean or "*" in clean:
            return
        if sink.part == WHOLE and "text" in clean:
            return
        if sink.rule == "path-traversal" and clean >= {BEGINS, WORKED_OUT}:
            return
        if sink.rule == "path-traversal" and NO_DOTS in clean and lead[-1:] == ".":
            return  # photo.png, and png can be no other folder
        if sink.rule == "sql-injection" and f"no {lead[-1:]}" in clean:
            return  # it stands between quotes that were taken out of it
        if sink.part in (TEXT, HOST) and HANDLED in clean:
            return
        if sink.rule == "path-traversal" and sink.part != FOLDER and SEGMENT in clean:
            return
        if sink.rule == "path-traversal" and clean >= INSIDE:
            return
        if sink.part == WORDED and lead and not COMMAND.match(lead):
            return
        if sink.part != WHOLE and FIELDS in clean:
            return
        if sink.part == HOST and clean >= SLASHES:
            return
        if base[0] == "input" and base[2] == POSTED and clean >= HOSTED:
            return
        if base[0] == "param":
            key = item, sink, place
            table = self.sinks[base[1]]
            ways = self.fewest[item[:5], sink, place]
            if key not in table and any(known < clean for known in ways):
                return  # the same input gets there with fewer checks already
            for known in [k for k in ways if clean < k]:
                ways.discard(known)
                table.pop(((*item[:5], known), sink, place), None)
            if key not in table and len(table) >= MAX_VALUE * 4:
                self.partial(base[1][0], "too-complex")
            elif key not in table:
                way = steps if len(steps) > 1 or not trail else (*trail, *steps)
                table[key] = Hit(sink, place, longer((), *way))
                ways.add(clean)
                if self.aside:
                    self.callers_of(base[1])
                self.changed(("sinks", base[1]))
            return
        if base[0] != "input" or sink.kinds and base[1] not in sink.kinds:
            return
        if base[1] == "stored" and not built(sink, lead, clean):
            return
        if isinstance(base[3], str):
            known = self.language(self.units[self.unit]).sources.get(base[3])
            if known and sink.rule in known.clean:
                return
        if self.project.is_test(self.unit[0]) and not self.project.is_test(
            place[0].path
        ):
            return  # a test hands this over, and no visitor
        if not reaches(sink.part, exact, lead) or WITHIN in clean:
            return
        if base[1] == "file" and MADE in clean:
            return
        if sink.part == HOST and base[1] in ("place", "raw", "own"):
            return  # the own address, or its path, which begins with a slash
        if sink.part == HOST and exact and not path and OWN_SIGN.search(str(base[3])):
            return  # it begins with # or ?
        if sink.part == HOST and lead == "/" and base[1] not in SLASHED:
            return  # a part of a path holds no slash of its own
        if sink.rule == "open-redirect" and SIGNED in clean:
            return  # whoever has the secret may choose where the visitor goes
        subject = None
        question = PARTNER if SIGNED in clean else KEPT if SUPPOSED in clean else None
        if question is None and DOUBT in clean:
            question = BEFORE
        partner = OAUTH in clean or path[-1:] in PARTNERS
        if sink.rule == "open-redirect" and partner:
            question = CLIENT
        if base[1] == MODEL:
            if sink.rule != "xss":
                return
            question = READER
        question = question or (THROUGH if VAGUE in clean else None)
        if question is None:
            question, subject = self.doubt(clean)
        whole = exact and not lead
        self.report(base, sink, place, trail, steps, question, subject, whole)

    def doubt(self, clean):
        """(question, name of the function that it is about), or (None, None)."""
        words = [label for label in clean if isinstance(label, str)]
        for start, question in ((UNSURE, UNPROVEN), (OPAQUE, CHANGED)):
            names = [w.removeprefix(start) for w in words if w.startswith(start)]
            if names:
                return question, min(names)[:60]
            if start == UNSURE and self.unit in self.doubtful:
                return question, self.doubtful[self.unit][:60]
        return None, None

    def report(
        self, base, sink, place, trail, steps, question=None, subject=None, whole=False
    ):
        end, column = place
        first = trail[:1]
        if not first or first[0].what in (PASSED, GIVEN):
            what = base[2] if isinstance(base[3], str) else INPUT
            trail = (Step(self.unit[0], self.place(trail, steps), what), *trail)
        way = longer(longer((), *trail), *steps)
        if way[-1] != end:
            way = (*way[: MAX_STEPS - 1], end)
        self.reporters.add(self.unit)
        key = sink.rule, end.path, end.line, column
        known = self.found.get(key)
        subject = base[4] if len(base) > 4 else subject
        if subject is None and base[1] == "stored":
            subject = f"{way[0].path}:{way[0].line}"
        question = sink.check or question
        rules = self.language(self.units[self.unit])
        if not question and sink.rule in ADMIN_MAY:
            question = ADMIN if self.by_admins(self.unit) else None
        if base[1] == "stored" and not question:
            if OWN.search(end.path):
                return  # such as a change of the database
            question = STORED
        if rules.asks and not question:
            question = rules.asks(sink, base, whole, way)
        if rules.wonders and not question:
            question = rules.wonders(self, self.units[self.unit], sink, way)
        rank = question is not None, len(way), way[0].line
        if known is not None and rank >= (
            known.question is not None,
            len(known.steps),
            known.steps[0].line,
        ):
            return
        self.found[key] = Weakness(
            rule=sink.rule,
            path=end.path,
            line=end.line,
            certainty=CHECK if question else FOUND,
            what=sink.what,
            api=sink.api,
            column=max(1, column),
            steps=way,
            question=question,
            framework=sink.framework,
            cwe=sink.cwe,
            key=sink.api,
            subject=subject,
        )

    def place(self, trail, steps):
        """The line where the unit that is worked on got the input."""
        for step in (*trail, *steps):
            if step.path == self.unit[0]:
                return step.line
        return self.units[self.unit].line


def late_ones(found):
    """One question for all places that the time ended for, which names the others."""

    def order(one):
        rank = WORST.index(one.rule) if one.rule in WORST else len(WORST)
        return rank, one.rule, len(one.steps), one.path, one.line, one.column

    if not found:
        return
    first, *others = sorted(found, key=order)
    places = {(e.rule, e.path, e.line) for e in others}
    places -= {(first.rule, first.path, first.line)}
    named = defaultdict(list)
    for rule, path, line in sorted(places, key=lambda e: (e[1] != first.path, e)):
        if (name := shown(path)) and sum(map(len, named.values())) < MAX_LATE:
            named[rule].append(f"{name}:{line}")
    if places:
        many = "one other place" if len(places) == 1 else f"{len(places)} other places"
        note = f"The time also ended before {many} could be followed to the end"
        texts = [f"{rule} at {', '.join(some)}" for rule, some in sorted(named.items())]
        left = len(places) - sum(map(len, named.values()))
        texts += [f"{left} more"] if left and named else []
        note += f": {'; '.join(texts)}" if texts else ""
        first = replace(first, note=f"{note}.")
    yield first


def unsure(label):
    return isinstance(label, str) and label.startswith(UNSURE)


def built(sink, lead, clean):
    """Whether markup or a command is put together around a stored value. If all of it is
    stored, it was most likely made for this, such as the page of a letter."""
    if sink.rule not in ("xss", "sql-injection"):
        return True
    return HANDLED not in clean and ("<" in lead or sink.rule != "xss" and bool(lead))


def reaches(part, exact, lead):
    if part == START:
        return not lead
    if part == WHOLE:
        return exact and not lead
    if part == TEXT:
        return True
    if part == TAGS:
        return "<" in lead
    if part == WORDED:
        return bool(COMMAND.match(lead))
    if part == HOST:
        if not lead:
            return True
        if lead.startswith(UNKNOWN) or LEADS.match(lead.partition(UNKNOWN)[0]):
            return False
        if UNKNOWN in lead:
            return False
        return "://" in lead or lead in ("/", "//", "\\")
    return True


__all__ = ["NAME", "Flow", "cleaned", "connect", "read", "wants"]
