"""The flow engine for Java: what a call reaches is found by the types that are written."""

import re
import string
from dataclasses import replace
from types import SimpleNamespace

from . import weakness_flow, weakness_units
from . import weakness_java_patterns as patterns
from .weakness import Step
from .weakness_flow import HOST, PASSED, add, longer
from .weakness_java_calls import Calls, between
from .weakness_java_rules import CHOSEN, KIND, KINDS, LOCATION, MARKUP, RULES, SENT, SQL
from .weakness_java_sure import Ways
from .weakness_java_units import EQUAL, plain, textual
from .weakness_rules import Sink
from .weakness_units import EVERY, NOTHING, UNKNOWN, entry

FILES = frozenset(("path-traversal",))
# Helpers that look at a value in a way that is not understood here.
CHECKING = re.compile(
    r"(?:[a-z]+(?=(?-i:Filter|Check|Valid)))?"
    r"(?:check|valid|verify|ensure|require|sanit|assert|guard|deny|reject|filter|"
    r"is(?:Safe|Valid|Illegal|Legal|Allow|Trust|Permit|Inner|Internal|Black|White|Http|"
    r"Contain|Sql|Not(?!Blank|Empty|Null)))",
    re.IGNORECASE,
)
CHECKED = frozenset(("checked",))
# Names that say which harm the helper looks for.
MEANT = (
    (re.compile(r"(?i)ssrf|intranet|inner|loopback|private_?(?:ip|host|addr)"), "ssrf"),
    (re.compile(r"(?i)redirect"), "open-redirect"),
    (re.compile(r"(?i)travers|path"), "path-traversal"),
    (re.compile(r"(?i)sql"), "sql-injection"),
    (re.compile(r"(?i)xss|html"), "xss"),
    (re.compile(r"(?i)command|cmd|shell"), "command-injection"),
)
NOT_NULL = ("requireNonNull", "checkNotNull", "requireNotNull")
DENIES = re.compile(r"(?i)is_?not")
VOUCHED = frozenset(("*",))
REPLACES = frozenset(("replace", "replaceAll", "replaceFirst"))
# replaceAll("[^a-z0-9]", "") leaves nothing but these letters.
ONLY = re.compile(r"\[\^(?:[\w .,:/@+*-]|\\[wsd.\\/-])+\][+*]?")
RISKY = frozenset(map(chr, range(128))) - {
    *string.ascii_letters,
    *string.digits,
    *"_-,",
}
HARMFUL = re.compile(r"\.\.|\\\.|[/'\"`;<>&|$:(){}%\n\r]")
CHANGED = frozenset(("changed",))
# Two dashes begin a comment in SQL, and one an option of a program.
DASHES = CHANGED | {"path-traversal", "ssrf", "open-redirect", "xss"}
CHANGED_QUESTION = (
    "A part of this value is replaced first. Is everything harmful gone after that?"
)
FITS = frozenset(("matches", "find", "lookingAt"))
COMPILE = "java.util.regex.Pattern.compile"
CHECKED_QUESTION = "A helper looks at this value first. Does it stop harmful input?"
MAX_NESTED = 8
MANY = 12
# Results of library calls that say something about a text and do not contain it.
ABOUT = (
    frozenset(
        "length size isEmpty isBlank isNotBlank isNotEmpty hashCode indexOf lastIndexOf "
        "compareTo matches contains containsKey containsValue startsWith endsWith getSize "
        "intValue longValue getTime exists isFile isDirectory isPresent hasNext getStatus "
        "getStatusCode getContentLength getPort hasText nonNull isNull available read "
        "hasMoreElements anyMatch allMatch noneMatch count ordinal".split()
    )
    | EQUAL
)
SLASHED = ("", "/", "\\", UNKNOWN)
# Calls that look something up. What they return is not what they were asked with.
ASKING = (
    *("find", "select", "query", "get", "load", "list", "count", "exists", "is", "has"),
    *("save", "insert", "update", "delete", "remove", "contains", "search", "fetch"),
    *(
        "compute",
        "read",
        "create",
        "execute",
        "send",
        "authenticate",
        "log",
        "info",
        "debug",
    ),
)
# What they get does not stand at the beginning of the result.
INSIDE = frozenset(
    "replace replaceAll replaceFirst replaceEach queryParam queryParams path addParameter "
    "pathSegment setParameter setPath expand buildAndExpand fragment query addQueryParameter "
    "addPathSegment addPathSegments addEncodedQueryParameter".split()
)
HANDS_ON = ("java.lang.", "java.util.", "java.io.", "java.net.", "java.nio.")
HANDS_ON += ("java.text.", "file.", "org.springframework.web.util.")
HANDS_ON += ("javax.ws.rs.core.UriBuilder", "org.json.", "com.alibaba.fastjson")
HANDS_ON += ("com.google.gson.", "com.fasterxml.jackson.", "cn.hutool.core.")
# Libraries that hand a text on as it is, apart from calls that the rules name.
KNOWN = (*HANDS_ON, "javax.", "jakarta.", "org.apache.commons.")
KNOWN += tuple(
    f"org.springframework.{part}."
    for part in ("web", "util", "http", "core", "beans", "ui", "jdbc", "data")
)
KNOWN += ("com.google.common.", "cn.hutool.", "org.apache.http.", "okhttp3.")
PACKAGE = re.compile(r"[a-z]\w*(?:\.\w+)+")
READS = re.compile(r"(?:get|is|as|to|read|value|trim|sub|name|file|path|url)(?![a-z])")
SILENT = (
    "java.util.logging",
    "org.slf4j",
    "org.apache.log4j",
    "org.apache.commons.logging",
)
# Short names of rules for objects that send, store or run something.
LOOKS_UP = frozenset(KINDS.values()) - {"file", "archive", "upload", "wrapper", "page"}
# Texts made of an object with all its fields.
WHOLE_TEXT = re.compile(r"(?i)json|xml|valueOf|^format$|^to(?:String|Bytes)$|^write")
# A path that was made plain, so that a comparison of its beginning means something.
MADE_PLAIN = frozenset(
    "normalize getCanonicalPath getCanonicalFile toRealPath cleanPath".split()
)
TEXTS = frozenset("getCanonicalPath getAbsolutePath getPath toString".split())
KEEPS_PATH = TEXTS | {"toFile", "toPath", "toAbsolutePath", "getAbsoluteFile"}
BESIDE = frozenset(("beside",))
CONTENT = (
    *("getInputStream()", "getBytes()", "openStream()", "getString()", "upload.get()"),
    *("getReader()", "getRequestBody()"),
)
STREAMS = (
    "InputStream()",
    "Reader()",
    "getInputStream()",
    "getBytes()",
    "OutputStream()",
)
# Browsers write these with %, so no markup arrives, and the host is the own one.
ADDRESS = ("getRequestURL()", "getRequestURI()", "getQueryString()")
QUIET_PAGES = ("json", "plain", "csv", "octet", "image", "pdf", "zip", "excel", "xml")
QUIET_PAGES += ("javascript", "css", "audio", "video", "download", "event-stream")
# In a chain of Reactor, only what these are given goes on.
AFTER = frozenset(("then", "thenReturn", "thenMany", "thenEmpty", "thenAccept"))
LOCKS = frozenset(
    "setFeature setProperty setAttribute setEntityResolver setXMLResolver".split()
)
LOCKED_ON = re.compile(r"disallow-doctype|secure-processing|SECURE_PROCESSING|DISALLOW")
LOCKED_OFF = re.compile(
    r"external-general|supportDTD|SUPPORT_DTD|isSupportingExternal|"
    r"IS_SUPPORTING_EXTERNAL|EXTERNAL_GENERAL"
)
ACCESS = re.compile(r"accessExternalDTD|ACCESS_EXTERNAL_DTD")
EVERYTHING = re.compile(r"\bAny|\.ANY|\*\*|\.\*")
OPEN_KINDS = frozenset(("Object", "Serializable", "Comparable"))
SAFE_CLIENT = re.compile(r"(?i)secur|safe|ssrf|guard|private|block|allow")
# Many programs fetch any address on purpose, and the code does not show who may ask.
ANY_ADDRESS = (
    "May the visitor choose any address here, also one inside your own network?"
)
CLIENT_QUESTION = (
    "The project makes this client itself. Does it refuse addresses of the own network?"
)
LIMITS = re.compile(r"allowType|addPermission$|denyPermission$|setup\w*Security")
SHELLS = frozenset("sh bash zsh cmd cmd.exe powershell powershell.exe pwsh ksh".split())
WORDS_QUESTION = "Can more words in this command make the program do harm?"
PATH_QUESTION = "Can this part of the address contain a slash or two dots here?"
FRONT_QUESTION = (
    "The name begins with fixed text. Can the rest hold a slash, and is there a folder "
    "whose name begins with this text?"
)
OWN_COMMAND = (
    "The visitor writes the whole command. Is this a tool that is meant for that, and "
    "who can use it?"
)
FOREIGN_QUESTION = "A library that is not known here handles this value. Does harmful input still arrive?"
CLASS_QUESTION = (
    "Can the caller name any class? A fixed list of allowed classes is safe."
)
BESIDE_QUESTION = (
    "The test also lets through a folder beside this one whose name begins with the same "
    "letters. Is there one? A slash at the end of the compared text closes this."
)
JSON_QUESTION = "JSON leaves < as it is. Can the type of this answer be HTML?"
KIND_QUESTION = "Can the type of this answer be HTML?"
VIEW = Sink("open-redirect", (0,), SENT, "spring.redirect", HOST)
COMMAND = Sink("sql-injection", (0,), SQL, "mybatis.Mapper", cwe=89)
ANSWER = Sink("xss", (0,), MARKUP, "spring.ResponseBody")


class Space:
    """What the engine asks a project for, answered for Java."""

    def __init__(self, project, space):
        self.project, self.space = project, space
        self.routes, self.names = (), SimpleNamespace(modules={})

    def facts(self, name):
        return self.space.files

    def resolve(self, path, name):
        return self.space.resolve(path, name)

    def is_test(self, path):
        return self.project.is_test(path)

    def linked(self, language):
        return None

    def partial(self, path, reason):
        self.project.partial(path, reason)


class Flow(weakness_flow.Flow):
    def __init__(self, project, space, handlers, extra=None):
        self.space = space
        self.handlers = {one.unit.id: one for one in handlers}
        self.valid, self.ways = {}, None
        for one in handlers:
            place = one.unit.id[0], one.unit.line
            for number in one.inputs:
                kind = one.unit.types.get(number, ("",))[0]
                row = place[0], kind, number in one.valid
                self.valid.setdefault(place, []).append(row)
        self.passing, self.receiver, self.typing = True, {}, {}
        self.lower = {}  # what each method calls
        table = RULES
        if extra and "java" in extra:
            table = weakness_flow.together(RULES, extra["java"])
        self.calls = Calls(space, table)
        self.wanted = between(self.calls, table, handlers)
        self.wanted.update((path, 0) for path, _ in {*self.wanted})
        super().__init__(Space(project, space))
        self.rules = {"java": table}
        self.table = table
        self.beginnings = set()
        for part in (table.sources, table.sinks, table.cleaners, table.kinds):
            for name in part:
                while name:
                    self.beginnings.add(name)
                    self.beginnings.add(name + "()")
                    name = name.rpartition(".")[0]
        self.beginnings.update(table.kinds.values())
        self.commands()

    def commands(self):
        """Database commands in files and annotations stand behind these methods."""
        for unit, some in self.space.commands.items():
            for item, path, line in some:
                if item[2][-1:] and item[2][-1] in self.space.filled:
                    if self.around(unit):
                        continue
                place = Step(path, line, COMMAND.what)
                hit = weakness_flow.Hit(COMMAND, (place, 1), (place,))
                self.sinks[unit][item, COMMAND, (place, 1)] = hit

    def around(self, unit):
        """Whether an annotation of the project stands above all who call this."""
        callers = [key for key in self.calls.units if unit in self.below(key)]
        return callers and all(
            any(
                self.space.kind_of(caller[0], name) == "@"
                for name, _ in self.calls.units[caller].notes
            )
            for caller in callers
        )

    def below(self, key):
        if not self.lower:
            for one, unit in self.calls.units.items():
                self.lower[one] = self.calls.below(unit)
        return self.lower[key]

    def forget(self):
        super().forget()
        self.commands()

    def entries(self):
        return {
            (one.unit.id, number): source
            for one in self.handlers.values()
            for number, source in one.inputs.items()
        }

    def handler(self, unit, rules):
        pass

    def unclear(self):
        """Only methods that lie behind a known input are looked at here."""
        return ()

    def first_needed(self):
        """Nothing is left aside here: wanted already says which methods matter."""
        return {*self.units}

    def language(self, unit):
        return self.table

    def called(self, unit):
        return self.calls.below(unit)

    def enqueue(self, key):
        if key in self.wanted:
            super().enqueue(key)

    # Values

    def parameter(self, base, depth):
        owner, number = self.units[base[1]], base[2]
        source = self.inputs.get((base[1], number))
        found = {}
        if source is not None:
            step = Step(owner.id[0], owner.line, source.what)
            key = "input", source.kind, owner.id[0], owner.line
            found[entry(key, clean=source.clean)] = (step,)
        elif base[0] == "param":
            found[entry(base)] = ()
        if owner.owner and number == 0:
            found[entry(("new", *owner.owner))] = ()
        for kind in owner.types.get(number, ()):
            for item, trail in self.typed(owner, kind).items():
                add(found, item, trail)
        return found

    def typed(self, unit, kind):
        return self.of_type(unit.id[0], kind)

    def of_type(self, path, kind):
        """The entry for an object of a written type. Nothing for texts and arrays."""
        key = path, kind
        if key not in self.typing:
            one = self.calls.of_type(path, kind)
            self.typing[key] = {entry(one): ()} if one else {}
        return self.typing[key]

    def is_enum(self, path, kind):
        target = self.space.resolve(path, kind) if kind else None
        shape = target and target.path and self.space.shape((target.path, target.name))
        return bool(shape) and shape.kind == "enum"

    def read_base(self, unit, base, path, depth, found):
        """As in the engine, and static fields of a class are looked up as well."""
        outer = (), None, path, True, "", NOTHING
        for inner, trail in self.based(unit, base, depth).items():
            for item in self.compose(outer, inner) if path else (inner,):
                if item[1][0] in ("name", "new") or item[1][0] == "class" and item[2]:
                    for last in self.normal(unit, item, depth):
                        add(found, last, trail)
                else:
                    add(found, item, trail)

    def normal(self, unit, item, depth):
        at, base, path, exact, lead, clean = item
        if base[0] == "name":
            for base2, path2 in self.meant(unit.id[0], base[1], path):
                item = at, base2, path2, exact, lead, clean
                if base2[0] in ("new", "class") and path2:
                    yield from self.normal(unit, item, depth)
                else:
                    yield item
            return
        if base[0] in ("new", "class") and path and exact and depth < MAX_NESTED:
            holder = self.space.field(base[1:], path[0])
            if holder is not None:
                yield from self.stored(holder, path[0], item, depth)
                return
        yield item

    def stored(self, holder, name, item, depth):
        """What a field of a class can hold."""
        at, _, path, exact, lead, clean = item
        kind, (written, marks, _) = holder
        if plain(written):
            return
        self.use("field", *kind, name)
        outer = at, None, path[1:], exact, lead, clean
        values = [*self.fields.get((*kind, name), {})]
        values += self.of_type(kind[0], written)
        unit = self.units[kind[0], 0]
        for inner in values:
            for found in self.compose(outer, inner):
                if found[1][0] in ("new", "class", "name") and found[2]:
                    yield from self.normal(unit, found, depth + 1)
                else:
                    yield found

    def meant(self, path, name, rest):
        base, path2 = self.calls.known(path, name, rest)
        if base[0] == "name":
            base = self.source(self.table, base[1], None)
        yield base, path2

    # Calls

    def targets(self, unit, site, depth=0):
        found, count = {}, len(site.args)
        # In the order in which they are written, so that every run looks alike.
        plain_func = tuple(dict.fromkeys((*e[:5], NOTHING) for e in site.func))
        for item in [*self.solve(unit, plain_func, depth)]:
            at, base, path, exact, lead, clean = item
            if at:
                continue
            # What was made from something else does not say what is called on it.
            last = path[-1] if path and exact else self.last(site)
            if not exact or base[0] in ("input", "param"):
                if base[0] in ("input", "param", "name"):
                    found.setdefault(("name", "?." + last), item)
                continue
            before = at, base, path[:-1], exact, lead, clean
            if base[0] == "class" and not path:
                found[base] = None
            elif base[0] in ("new", "class", "super") and len(path) == 1:
                some = [*self.calls.reached(base, last, count)]
                if len(some) > 1:
                    some = self.fitting(unit, site, some, depth)
                for target in some:
                    receiver = before
                    if target[0] == "unit" and self.units[target[1]].owner is None:
                        receiver = None
                    found[target] = receiver
            elif base[0] in ("new", "class", "super"):
                found.setdefault(("name", "?." + last), before)
            elif base[0] == "unit" and not path:
                found[base] = None
            elif base[0] == "name":
                found[base] = None
        own = any(t[0] != "name" for t in found)
        # The project has this method, so it is not one of a collection or a query.
        sure = [t for t in found if t[0] != "name" or not own and t[1][0] != "?"]
        if sure:
            found = {t: found[t] for t in sure}
        if len(found) > weakness_flow.MAX_TARGETS:
            self.project.partial(unit.id[0], "too-complex")
        return [*found.items()][: weakness_flow.MAX_TARGETS]

    def fitting(self, unit, site, targets, depth):
        """Methods with the same name and number of arguments differ by their types."""
        for number, (value, _) in enumerate(site.args):
            kinds, texts = set(), False
            said = self.said_type(unit, site, number)
            if said:
                kinds, texts, value = {said}, said == "String", NOTHING
            for _, base, path, exact, *_ in self.solve(unit, value, depth):
                if base[0] in ("name", "new") and exact and not path:
                    kinds.add(base[-1].removesuffix("()").rpartition(".")[2])
                texts = texts or base[0] == "const" and isinstance(base[1], str)
                if base[:2] == ("input", "file") and exact and path in ((), (EVERY,)):
                    kinds |= {"MultipartFile", "Part"}
                texts = texts or base[0] == "input"
                if base[0] == "param" and not texts:
                    known = self.units[base[1]].types.get(base[2], ())
                    texts = not exact or not path and any(map(textual, known))
                    if exact and not path and not texts:
                        kinds.update(kind.rpartition(".")[2] for kind in known)
            fits = []
            for target in targets:
                if target[0] != "unit":
                    return targets
                callee = self.units[target[1]]
                position = number + (callee.owner is not None)
                written = callee.types.get(position, ("",))[0].rpartition(".")[2]
                text = written in ("String", "CharSequence", "T", "Object")
                if kinds and written in kinds or (said or not kinds) and texts and text:
                    fits.append(target)
            targets = fits or targets
        return targets

    @staticmethod
    def said_type(unit, site, index):
        for (number, place), kind in unit.handed.items():
            if place == index and unit.sites[number] is site:
                last = kind.rpartition(".")[2]
                return None if last in ("Object", "var", "T") else last
        return None

    def call(self, unit, number, site, rules):
        if site.kind == "return":
            self.answered(unit, site)
            return
        args = [(self.solve(unit, value), spread) for value, spread in site.args]
        result = {}
        before = self.solve(unit, self.object(site))
        for target, receiver in self.targets(unit, site):
            if target[0] == "unit":
                own = before or {receiver: ()} if receiver is not None else None
                some = self.enter(unit, site, target[1], own, args, {})
            elif target[0] == "class":
                some = self.make(unit, site, target, args, {})
            elif target[0] == "get":
                some = self.got(before, target)
            elif target[0] == "set":
                self.put(unit, self.raw(site), {(target[1],): args[0][0]})
                some = before  # for builders and chains
            else:
                self.receiver = before
                some = self.library(unit, site, target[1], None, args, {}, rules)
            for item, trail in some.items():
                add(result, item, trail)
        key = unit.id, number
        self.grow(self.results, key, self.useful(result), "call", *key)

    def useful(self, value):
        """Without objects that no rule and no class of the project knows more about."""
        found = {}
        for item, trail in value.items():
            at, base, path, *_ = item
            if base[0] == "name":
                if base[1] not in self.beginnings and not base[1].endswith(STREAMS):
                    first, inner, rest = base[1].partition("()")
                    if not rest and inner and first.startswith("java."):
                        pass
                    elif not inner or path:
                        continue
                    else:
                        item = at, ("name", first + "()"), *item[2:]
            elif base[0] in ("new", "class", "super") and path:
                continue
            elif base[0] == "const" and isinstance(base[1], str) and len(base[1]) > 60:
                continue
            found[item] = trail
        if len(found) > MANY:
            # The written type says enough, if it can be so many things.
            taken = "input", "param"
            found = {i: t for i, t in found.items() if i[1][0] in taken}
            if len(found) > MANY:
                found = {i: t for i, t in found.items() if len(i[2]) < 3}
        return found

    def got(self, before, target):
        """A field, read by a method that is not written in the file."""
        _, name, kind, written = target
        if plain(written) or self.is_enum(kind[0], written):
            return {}
        found = {}
        for item, trail in before.items():
            for one in weakness_units.read(frozenset((item,)), name):
                if one[1][0] in ("input", "param") or item[0]:
                    add(found, one, trail)
                elif one[1][0] in ("new", "class") and one[3]:
                    for last in self.normal(self.units[self.unit], one, 1):
                        add(found, last, trail)
        for item, trail in self.of_type(kind[0], written).items():
            add(found, item, trail)
        return found

    @staticmethod
    def object(site):
        return site.before

    @staticmethod
    def raw(site):
        """What stands before the dot, before calls and variables are looked up."""
        return [(e[1], e[2]) for e in site.before if not e[0] and e[3]]

    def put(self, unit, places, values):
        """Values that a call puts into an object, for everybody who has the object."""
        for base, inner in places:
            for path, value in values.items():
                place = (*inner, *path)
                new = {
                    ((*place, *e[0]), *e[1:]): t
                    for e, t in value.items()
                    if e[1][0] in ("input", "param", "unit")
                    and len(place) + len(e[0]) <= weakness_units.MAX_PATH
                }
                if base[0] == "call":
                    key = base[1], base[2]
                    self.grow(self.results, key, new, "call", *key)
                elif base[0] == "param":
                    if base[2] == 0 and self.units[base[1]].owner and place:
                        self.keep(self.units[base[1]].owner, place, value)
                    self.grow(self.effects, base[1:], new, "effects", base[1])

    def keep(self, kind, place, value):
        """A field of the object that the method belongs to."""
        holder = self.space.field(kind, place[0])
        if holder is None:
            return
        key = *holder[0], place[0]
        put = {
            ((*place[1:], *e[0]), *e[1:]): trail
            for e, trail in value.items()
            if e[1][0] in ("input", "unit", "pattern")
            or e[1][0] == "name"
            and not e[2]
            or e[1][0] == "const"
            and isinstance(e[1][1], str)
        }
        self.grow(self.fields, key, put, "field", *key)

    def effect(self, unit, target, path, value):
        kept = {}
        for one in target:
            at, base, inner, exact, *_ = one
            if at or not exact:
                continue
            if base[0] in ("class", "new"):
                self.keep(base[1:], (*inner, *path), value)
            elif base[0] in ("param", "call"):
                kept[base, inner] = None
            elif base[0] == "var":
                owner = self.units[base[1]]
                for e in owner.vars.get(base[2], ()):
                    if not e[0] and e[1][0] in ("param", "call"):
                        kept[e[1], (*e[2], *inner)] = None
        self.put(unit, kept, {path: value})

    def enter(self, unit, site, target, receiver, args, named):
        callee = self.units[target]
        bound = self.bind(callee, receiver, args, named)
        # What can hold input. Only that counts for dangerous calls and effects.
        moves = "input", "param", "unit"
        moving = {
            number: {i: t for i, t in value.items() if i[1][0] in moves}
            for number, value in bound.items()
        }
        step = Step(unit.id[0], site.line, PASSED)
        self.use("returns", target)
        self.use("sinks", target)
        self.use("effects", target)
        for (outer, _, _), hit in [*self.sinks.get(target, {}).items()]:
            for item, trail in self.replaced(target, outer, moving).items():
                if item[1][0] in ("input", "param"):
                    self.hit(item, hit.sink, hit.place, longer(trail, step), hit.steps)
        result = {}
        for item, trail in [*self.returns.get(target, {}).items()]:
            for found, before in self.replaced(target, item, bound).items():
                way = longer(before, step, *trail) if before else trail
                add(result, found, way)
        first = callee.owner is not None
        for number in range(len(callee.params)):
            some = self.effects.get((target, number))
            if not some or site.kind == "make":
                continue
            values = {}
            for item, trail in [*some.items()]:
                for found, before in self.replaced(target, item, moving).items():
                    if found[1][0] in ("name", "new", "class", "const"):
                        continue
                    if found[1][0] != "param" or found[1][1] != target:
                        values[found] = longer(before, step) if before else trail
            if first and number == 0:
                places = self.raw(site)
            else:
                position = number - first
                if position >= len(site.args):
                    continue
                value = site.args[position][0]
                places = [(e[1], e[2]) for e in value if not e[0] and e[3]]
            if values:
                self.put(unit, places, {(): values})
        kind = callee.result
        result = self.useful(result)
        if not kind or kind == "void":
            return result if not kind else {}
        if plain(kind) or self.is_enum(target[0], kind):
            return {}
        if callee.inner and all(plain(k) for k in callee.inner):
            result = {i: t for i, t in result.items() if i[1][0] != "input"}
        for item, trail in self.typed(callee, kind).items():
            add(result, item, trail)
        return result

    @staticmethod
    def compose(outer, inner):
        """As in the engine, but without sets, as this runs millions of times."""
        at, _, path, exact, lead, clean = outer
        at2, base, path2, exact2, lead2, clean2 = inner
        kind = base[0]
        for key in path:
            if clean2 and not at2 and any(label[0] == "not" for label in clean2):
                if ("not", key) in clean2:
                    return ()
                clean2 = frozenset(label for label in clean2 if label[0] != "not")
            if at2:
                if at2[0] != key and at2[0] != EVERY and key != EVERY:
                    return ()
                at2 = at2[1:]
            elif kind == "const" or kind == "pattern" and path2:
                return ()
            elif exact2 and len(path2) < weakness_units.MAX_PATH:
                path2 = *path2, key
            else:
                exact2 = False
        if not exact and kind in ("unit", "class"):
            return ()
        if not exact and at2 and (at2[0] == EVERY or at2[0].isdigit()):
            at2 = ()
        # A field stays a field, also if it is not known what happened to the object.
        place = *at, *at2
        if len(place) > weakness_units.MAX_PATH:
            return ()  # not known in such detail, and the whole object is not input
        lead = weakness_units.led(lead, lead2)
        clean = clean | clean2 if clean and clean2 else clean or clean2
        return ((place, base, path2, exact and exact2, lead, clean),)

    def bind(self, callee, receiver, args, named):
        """No text gets into a parameter that is a number."""
        found = super().bind(callee, receiver, args, named)
        for number, kinds in callee.types.items():
            if number in found and all(plain(kind) for kind in kinds):
                del found[number]
        return found

    def replaced(self, target, item, bound):
        base = item[1]
        if base[0] != "param" or base[1] != target:
            return {item: ()}
        found = {}
        for inner, trail in bound.get(base[2], {}).items():
            for one in self.compose(item, inner):
                if one[1][0] in ("new", "class", "name") and one[2]:
                    if not one[3]:
                        continue
                    for last in self.normal(self.units[self.unit], one, 2):
                        add(found, last, trail)
                else:
                    add(found, one, trail)
        return found

    def make(self, unit, site, kind, args, named):
        base = "new", kind[1], kind[2]
        result = {entry(base): ()}
        units = self.space.declared(kind[1:], "<init>", len(args))
        for maker in units:
            target = maker.id
            before = {entry(base): ()}
            self.enter(unit, site, target, before, args, named)
            bound = self.bind(maker, {}, args, named)
            step = Step(unit.id[0], site.line, PASSED)
            for item, trail in [*self.effects.get((target, 0), {}).items()]:
                for found, before in self.replaced(target, item, bound).items():
                    if found[1][0] in ("name", "new", "class", "const"):
                        continue
                    if found[1][0] != "param" or found[1][1] != target:
                        add(result, found, longer(before, step) if before else trail)
        if not units and args:
            shape = self.space.shape(kind[1:])
            names = [n for n, f in shape.fields.items() if "static" not in f[2]]
            for name, (value, _) in zip(names, args, strict=False):
                for item, trail in value.items():
                    if item[1][0] in ("input", "param"):
                        add(result, ((name, *item[0]), *item[1:]), trail)
        return result

    # Libraries

    def library(self, unit, site, name, receiver, args, named, rules):
        front, _, last = name.rpartition(".")
        self.passing = self.hands_on(front, last)
        if last.endswith(("Exception", "Error")) or last == "error":
            return {}  # a message about the input
        if last in ABOUT:
            sinks = self.first(rules.sinks, [name])
            self.sink(unit, site, sinks, args, named)
            return {}
        if name == COMPILE and args:
            some = {i[1][1] for i in args[0][0] if i[1][0] == "const" and not i[0]}
            return {entry(("pattern", text)): () for text in some}
        result = super().library(unit, site, name, receiver, args, named, rules)
        for value, _ in args:
            for item in value:
                if item[1][0] == "type":  # load(text, T.class) gives a T
                    result |= self.of_type(item[1][1], item[1][2])
        if name == "org.yaml.snakeyaml.Yaml" and args:
            if any("Safe" in str(i[1][-1]) for i in args[0][0]):
                return {entry(("name", "safeyaml")): ()}
        if last in MADE_PLAIN:
            result = {(*i[:5], i[5] | {"plain"}): t for i, t in result.items()}
        return result

    @staticmethod
    def hands_on(front, last):
        """Whether what goes into a library call comes out of it again."""
        if front.startswith(SILENT) or front.partition(".")[0] in LOOKS_UP:
            return False
        if "()" in front or front == "?":
            if last.lower().startswith(ASKING):
                return False
            made = front.rpartition(".build()")[2]
            return front == "?" or front.startswith(HANDS_ON) or "uilder" in made
        return front in ("file",) or "()" not in front

    def through(self, unit, site, name, receiver, args, named, labels, result):
        """What goes into a call of a library comes out of it, if hands_on says so.

        A field of an object stays a field of it, unless a text is made of the whole.
        """
        front, _, last = name.rpartition(".")
        before, whole = self.receiver, WHOLE_TEXT.search(last)
        given = [value for value, _ in args]
        if last in REPLACES and given:
            labels = labels | self.taken_out(last, given)
        if PACKAGE.match(front) and not (name.startswith(KNOWN) or READS.match(last)):
            labels = labels | {"foreign"}
        if last in ("getKey", "keySet"):
            labels = labels | {"key"}
        if last in AFTER:
            before = {}
        for item, trail in before.items():
            at, base, path, exact, lead, clean = item
            if base[0] not in ("input", "param"):
                continue
            if self.is_field(item) and not whole:
                add(result, (at, base, path, False, lead, clean | labels), trail)
                continue
            keeps = exact and last in weakness_flow.READS
            place = at[1:] if keeps else ()
            add(result, (place, base, path, keeps, lead, clean | labels), trail)
        if not self.passing:
            given = [{i: t for i, t in v.items() if i[1][0] == "unit"} for v in given]
        front = UNKNOWN if last in INSIDE else ""
        if last in REPLACES and len(given) == 2:
            front = self.ahead(before, given[0])
            given = given[1:]  # what is looked for does not stay in the text
        for value in given:
            for item, trail in value.items():
                at, base, path, _, lead, clean = item
                if base[0] in ("input", "param"):
                    place = at if self.is_field(item) and not whole else ()
                    new = place, base, path, False, front + lead, clean | labels
                    add(result, new, trail)
        self.callbacks(unit, site, before, given, result)

    @staticmethod
    def taken_out(last, given):
        """What a text is safe for after a part of it was replaced."""
        if len(given) == 1:  # by a pattern that is not known here
            return CHANGED
        texts = [
            [i[1][1] for i in value if i[1][0] == "const" and not i[0]]
            for value in given[:2]
        ]
        if any(len(t) != 1 or len(v) != 1 for t, v in zip(texts, given, strict=False)):
            return CHANGED
        wanted, new = (str(text[0]) for text in texts)
        if last == "replaceAll" and ONLY.fullmatch(wanted) and "--" not in wanted:
            try:
                taken = re.compile(wanted.rstrip("+*"), re.ASCII)
            except re.error:
                return CHANGED
            left = [c for c in map(chr, range(128)) if not taken.fullmatch(c)]
            if RISKY & {*left, *new}:
                return CHANGED
            return DASHES if "-" in (*left, *new) else VOUCHED
        if last != "replaceFirst" and wanted in ("<", ">"):
            return CHANGED | {"xss"}
        return CHANGED if HARMFUL.search(wanted) else NOTHING

    @staticmethod
    def ahead(text, wanted):
        """What stands before the place that a text puts something else into."""
        whole, part = (
            [i[1][1] for i in value if i[1][0] == "const" and not i[0]]
            for value in (text, wanted)
        )
        fixed = all(i[1][0] in ("const", "name") for i in text)
        if fixed and len(whole) == len(part) == 1 and str(part[0]) in str(whole[0]):
            return str(whole[0]).partition(str(part[0]))[0][: weakness_units.MAX_LEAD]
        return UNKNOWN

    @staticmethod
    def is_field(item):
        return bool(item[0]) and item[0][0] != EVERY and not item[0][0].isdigit()

    # Tests

    def tested(self, label, depth):
        kind, owner, number, argument, *holds = label
        unit = self.units[owner]
        site = unit.sites[number]
        last = self.last(site)
        if last in FITS and kind == "test":
            fits = self.fits(unit, site, last, argument, holds[0], depth)
            if fits is not None:
                return fits
        if last == "startsWith" and kind == "test":
            if argument == -1 and holds[0]:
                if self.is_plain(unit, self.object(site)) or any(
                    "plain" in item[5]
                    for item in self.solve(unit, self.object(site), depth)
                ):
                    return BESIDE if self.no_end(unit, site) else FILES
                if self.whole_address(unit, site, depth):
                    return frozenset(("ssrf", "open-redirect"))
            targets = self.targets(unit, site, depth)
            if all(t[0] == "name" for t, _ in targets):
                return NOTHING
        found = super().tested(label, depth)
        name = self.name_of(unit, site)
        if not found and CHECKING.match(name) and not name.startswith(NOT_NULL):
            seen = any(t[0] == "unit" for t, _ in self.targets(unit, site, depth))
            if seen or DENIES.match(name):
                return CHECKED
            return CHECKED | {rule for said, rule in MEANT if said.search(name)}
        return found

    def is_plain(self, unit, value):
        """Whether the method itself makes this path plain. This is known from the
        start, and what the path holds only later."""
        for _ in range(MAX_NESTED):
            sites = [
                unit.sites[base[2]]
                for at, base, path, *_ in value
                if base[0] == "call" and base[1] == unit.id and not at and not path
            ]
            if any(self.last(site) in MADE_PLAIN for site in sites):
                return True
            if len(sites) != 1 or self.last(sites[0]) not in KEEPS_PATH:
                return False
            value = self.object(sites[0])
        return False

    def no_end(self, unit, site):
        """Two texts are compared, and the name of the folder ends without a slash. So
        /data/files-old passes as part of /data/files."""
        values = [self.object(site), *(value for value, _ in site.args[:1])]
        return all(
            value
            and all(
                not at
                and base[0] == "call"
                and exact
                and not path
                and self.last(self.units[base[1]].sites[base[2]]) in TEXTS
                for at, base, path, exact, *_ in value
            )
            for value in values
        )

    def fits(self, unit, site, last, argument, holds, depth):
        """What a regular expression shows, or None if this is no such test."""
        if any(t[0] != "name" for t, _ in self.targets(unit, site, depth)):
            return None
        whole, tested = last != "find", argument
        if site.args:
            # text.matches(PATTERN), Pattern.matches(PATTERN, text)
            pattern = site.args[0][0]
            tested = -1 if len(site.args) == 1 else 1
        else:
            pattern = [
                item
                for _, base, path, *_ in self.object(site)
                if base[0] == "call" and base[1] == unit.id and not path
                for item in self.object(unit.sites[base[2]])
            ]
        if argument != tested:
            return NOTHING
        texts = {
            item[1][1]
            for item in self.solve(unit, frozenset(pattern), depth)
            if item[1][0] in ("const", "pattern") and not item[2]
        }
        if len(texts) != 1 or not isinstance(text := texts.pop(), str):
            return CHECKED
        if holds:
            if last == "lookingAt" or not whole and not patterns.anchored(text):
                return NOTHING
            found = patterns.safe(patterns.allows(text), text)
        elif whole:
            return CHECKED if len(text) > 4 else NOTHING
        else:
            found = patterns.safe(patterns.only(text)) or CHECKED
        return found

    @staticmethod
    def name_of(unit, site):
        names = [
            e[2][-1] if e[2] else e[1][1].rpartition(".")[2]
            for e in site.func
            if e[2] or e[1][0] == "name"
        ]
        return min(names, default="")

    def whole_address(self, unit, site, depth):
        """startsWith("https://host.example/")"""
        for value, _ in site.args[:1]:
            for item in self.solve(unit, value, depth):
                if item[1][0] == "const" and isinstance(item[1][1], str):
                    if weakness_flow.LEADS.match(item[1][1]):
                        return True
        return False

    # Dangerous calls

    def argument(self, sink, spec, args, named):
        if spec == "this":
            value = self.receiver
            args, spec = [(value, False)], 0
        found = super().argument(sink, spec, args, named)
        if spec == EVERY:
            for value, _ in args:
                for item, trail in value.items():
                    if item[0]:
                        add(found, ((), *item[1:]), trail)
        if sink.rule in ("path-traversal", "ssrf") and isinstance(spec, int):
            value = args[spec][0] if spec < len(args) else {}
            if any(self.is_stream(e) for e in value):
                return {}
        return found

    @staticmethod
    def is_stream(item):
        """The content of a file or a message, not its name."""
        at, base, path, exact, *_ = item
        if at or not exact:
            return False
        if base[0] == "input" and len(base) > 3 and isinstance(base[3], str):
            return base[3].endswith(CONTENT)
        return base[0] == "name" and ".".join((base[1], *path)).endswith(STREAMS)

    def sink(self, unit, site, sinks, args, named, sure=False):
        if sinks and sinks[0].api == "servlet.Writer":
            quiet = self.no_page(unit)
            if quiet:
                return
            if quiet is None:
                sinks = tuple(replace(sink, check=KIND_QUESTION) for sink in sinks)
        if sinks and sinks[0].api == "java.XmlParser" and self.closed(unit, site):
            return
        if sinks and sinks[0].api == "xstream.XStream" and self.limited(unit, site):
            return
        if sinks and sinks[0].rule == "ssrf" and self.guarded(unit, site):
            sinks = tuple(replace(sink, check=CLIENT_QUESTION) for sink in sinks)
        if sinks and sinks[0].api == LOCATION and not self.sends_on(unit, site):
            header = self.said(unit, site.args[0][0]) if len(site.args) > 1 else ""
            if header.lower() != "content-type":
                return
            sinks = (replace(CHOSEN, args=(1,)),)
        if sinks and sinks[0].rule == "command-injection":
            self.command(unit, site, sinks[0], args)
            return
        super().sink(unit, site, sinks, args, named, sure)

    def sends_on(self, unit, site):
        """Whether this is the header Location of an answer that sends a visitor on."""
        if (
            len(site.args) > 1
            and "location" not in self.said(unit, site.args[0][0]).lower()
        ):
            return False
        made, _ = self.made_from(unit, self.object(site))
        said = [
            self.said(unit, value)
            for base in made
            if base[0] == "call"
            for value, _ in unit.sites[base[2]].args[:1]
        ]
        # An answer about something new only names its place.
        return not any(
            re.match(r"2\d\d$|.*\b(?:CREATED|OK|ACCEPTED)$", s) for s in said
        )

    def limited(self, unit, site):
        """Whether the classes that this XStream may load are listed for it."""
        own, helpers = self.made_from(unit, self.object(site))
        fields = {key for key in own if key[0] == "field"}
        for other, value in self.filled(unit, fields):
            made, more = self.made_from(other, value)
            own, helpers = own | made, helpers | more
        near = self.beside(unit) if fields else ()
        for key in dict.fromkeys(((unit.id[0], 0), unit.id, *near, *helpers)):
            other = self.units[key]
            for call in other.sites:
                if not self.limits(other, call):
                    continue
                parts = [self.object(call), *(value for value, _ in call.args)]
                touched = set().union(*(self.made_from(other, p)[0] for p in parts))
                if key in helpers or not own.isdisjoint(touched):
                    return True
        if any(key[0] == "call" for key in own):
            return False
        # It was handed over. Which one it is does not show, so all have to be limited.
        makers = [
            maker
            for maker in self.units.values()
            if (maker.result or "").rpartition(".")[2] == "XStream" and maker.sites
        ]
        return bool(makers) and all(
            any(self.limits(maker, call) for call in maker.sites) for maker in makers
        )

    def limits(self, unit, call, depth=0):
        """Whether this call, or the method that it hands an XStream to, lists classes."""
        if LIMITS.match(self.name_of(unit, call)):
            return self.lists(unit, call)
        if not call.args or depth > 2:
            return False
        for target, _ in self.targets(unit, call):
            callee = self.units[target[1]] if target[0] == "unit" else None
            if callee is None or "XStream" not in str(callee.types):
                continue
            if any(self.limits(callee, one, depth + 1) for one in callee.sites):
                return True
        return False

    def lists(self, unit, call):
        """Whether it allows some classes, and not all of them."""
        for value, _ in call.args:
            if EVERYTHING.search(self.said(unit, value)):
                return False
            for _, base, *_ in value:
                if base[0] == "type" and base[2].rpartition(".")[2] in OPEN_KINDS:
                    return False
        return True

    def closed(self, unit, site):
        """Whether what an XML file can pull in from elsewhere is switched off for the
        parser of this call, here, in a helper that makes it or for a field."""
        own, helpers = self.made_from(unit, self.object(site))
        end = next((n for n, one in enumerate(unit.sites) if one is site), None)
        for number, one in enumerate(unit.sites[:end]):
            if self.locks(unit, one, own) and not self.late(unit, own, number):
                return True
        for key in helpers:
            helper = self.units[key]
            if any(self.locks(helper, one, None) for one in helper.sites):
                return True
        fields = {key for key in own if key[0] == "field"}
        near = [(unit.id[0], 0), *self.beside(unit)] if fields else ()
        for _, value in self.filled(unit, fields):
            fields = fields | {e[1] for e in value if e[1][0] == "call"}
        return any(
            self.locks(self.units[key], one, fields)
            for key in near
            for one in self.units[key].sites
        )

    def beside(self, unit):
        """The methods of the class around a method, a static one or a lambda."""
        shape = self.space.shape(unit.owner or (unit.id[0], unit.home))
        for numbers in shape.methods.values() if shape else ():
            for number in numbers:
                yield unit.id[0], number

    def filled(self, unit, fields):
        """What the class of a method puts into these fields, and in which unit."""
        if not fields:
            return
        for key in ((unit.id[0], 0), *self.beside(unit)):
            for _, path, value in self.units[key].effects:
                if path and ("field", path[0]) in fields:
                    yield self.units[key], value

    def guarded(self, unit, site):
        """Whether a helper with such a name makes the client that sends a request."""
        own, helpers = self.made_from(unit, self.object(site))
        for other, value in self.filled(unit, {k for k in own if k[0] == "field"}):
            helpers = helpers | self.made_from(other, value)[1]
        return any(SAFE_CLIENT.search(self.units[key].name) for key in helpers)

    def late(self, unit, own, number):
        """Whether the factory had made the parser before this switch was set. A parser
        keeps the switches of the time when it was made."""
        held = {e[1] for e in self.object(unit.sites[number]) if e[1][0] == "call"}
        return any(
            base[0] == "call"
            and base[2] < number
            and any(e[1] in held for e in self.object(unit.sites[base[2]]))
            for base in own
        )

    def made_from(self, unit, value):
        """The calls and fields that an object comes from, and helpers that made it."""
        found, helpers, waiting = set(), set(), [value]
        while waiting and len(found) < 40:
            for _, base, path, *_ in waiting.pop():
                if base[0] == "call" and base[1] == unit.id:
                    if base in found:
                        continue
                    found.add(base)
                    made = unit.sites[base[2]]
                    waiting.append(self.object(made))
                    waiting += [value for value, _ in made.args]
                    for target, _ in self.targets(unit, made):
                        if target[0] == "unit":
                            helpers.add(target[1])
                elif base[0] in ("param", "class", "var") and path:
                    found.add(("field", path[0]))
        return found, helpers

    def locks(self, unit, site, wanted):
        """wanted: where the parser comes from. None: any object will do."""
        names = {e[2][-1] for e in site.func if e[2]}
        if not names & LOCKS:
            return False
        if wanted is not None:
            if wanted.isdisjoint(self.made_from(unit, self.object(site))[0]):
                return False
        if names & {"setEntityResolver", "setXMLResolver"}:
            return True
        if len(site.args) < 2:
            return False
        said, given = (self.said(unit, value) for value, _ in site.args[:2])
        if LOCKED_ON.search(said):
            return "true" in given.lower()
        if ACCESS.search(said):
            return given == ""
        return bool(LOCKED_OFF.search(said)) and "false" in given.lower()

    def said(self, unit, value):
        """A setting as text, by its value or the name of the constant."""
        return " ".join(
            ".".join((str(base[-1]), *path))
            for _, base, path, *_ in self.solve(unit, value)
            if base[0] == "const"
            or base[0] in ("name", "class")
            and not str(base[-1]).endswith("()")
        )

    def command(self, unit, site, sink, args):
        """A program is started with a list of words, or one text that Java splits."""
        words, whole = [], False
        for value, _ in args:
            for item, trail in value.items():
                words.append((item, trail))
                whole = whole or not item[0]
        said = {
            str(i[1][1]).lower().rpartition("/")[2]
            for i, _ in words
            if i[1][0] == "const"
        }
        fronts = {i[4].split(" ")[0].lower().rpartition("/")[2] for i, _ in words}
        shell = bool((said | fronts) & SHELLS)
        place = Step(unit.id[0], site.line, sink.what)
        first = args[0][0] if args else {}
        listed = any(
            i[1][0] == "name" and i[1][1].startswith("java.util.") for i in first
        )
        for item, trail in words:
            program = item in first and not item[4] and item[0] in ((), ("0",))
            program = program and not (listed and not item[0])
            if not shell and not program:
                if item[0] or listed:
                    continue  # one word for a fixed program
                if len(args) > 1 and sink.api != "java.Runtime.exec":
                    continue
                if item[4].startswith(UNKNOWN) or item not in first:
                    continue
                one = replace(sink, check=WORDS_QUESTION)
            else:
                one = sink
            self.hit(((), *item[1:]), one, (place, site.column), trail, (place,))

    def no_page(self, unit):
        """Whether the method says that its answer is not a page. None: it says
        something that is not known here."""
        return {"quiet": True, "unknown": None}.get(self.kind(unit), False)

    def kind(self, unit, line=None):
        """What a method says about its answer, up to a line: quiet, unknown or page,
        and nothing if it does not say it."""
        said, unknown = [], False
        for site in unit.sites:
            if line is not None and site.line > line:
                continue
            names = {e[2][-1] for e in site.func if e[2]}
            if (
                not names & {"setContentType", "setHeader", "addHeader"}
                or not site.args
            ):
                continue
            value = self.said(unit, site.args[-1][0]).lower()
            if "setContentType" not in names:
                header = self.said(unit, site.args[0][0]).lower()
                if "disposition" in header and "attachment" in value:
                    return "quiet"
                if not re.search(r"content.?type", header):
                    continue
            unknown |= not value
            said.append(value)
        quiet = [any(word in text for word in QUIET_PAGES) for text in said]
        if any(quiet) and (line is None or all(quiet)):
            return "quiet"
        return "unknown" if unknown or any(quiet) else "page" if said else ""

    def answered(self, unit, site):
        """What the method of a route returns."""
        route = self.handlers.get(unit.id)
        if route is None or not (route.page or route.view):
            return
        kind = unit.result.rpartition(".")[2]
        if kind not in ("String", "CharSequence", "ResponseEntity", "Mono"):
            return
        if kind in ("ResponseEntity", "Mono") and unit.inner[:1] != ("String",):
            return
        for item, trail in self.solve(unit, site.args[0][0]).items():
            if item[0]:
                continue
            sink = ANSWER
            if route.view:
                lead = item[4]
                if not lead.startswith("redirect:"):
                    continue
                item, sink = (*item[:4], lead[9:], item[5]), VIEW
            elif self.no_page(unit):
                continue
            place = Step(unit.id[0], site.line, sink.what)
            self.hit(item, sink, (place, site.column), trail, (place,))

    def promised(self, item):
        """What the annotations on the fields of a tested object say about this value."""
        # Which parameter it was is not known here, so all with this field must agree.
        said = [
            self.promises(path, kind, item) if valid else NOTHING
            for path, kind, valid in self.valid.get(item[1][2:4], ())
            if self.field_of(path, kind, item[2][0])
        ]
        return frozenset.intersection(*said) if said else NOTHING

    def field_of(self, path, kind, name):
        target = self.space.resolve(path, kind)
        if target is None or not target.path:
            return None
        return self.space.field((target.path, target.name), name)

    def promises(self, path, kind, item):
        for name in item[2]:
            holder = self.field_of(path, kind, name)
            if holder is None:
                break
            (path, _), (kind, marks, _) = holder
            if found := patterns.promised(marks, "key" in item[5]):
                return found
            if not any(mark[0].rpartition(".")[2] == "Valid" for mark in marks):
                break
        return NOTHING

    def hit(self, item, sink, place, trail, steps):
        base = item[1]
        if base[0] == "input":
            if item[2] and (promised := self.promised(item)):
                item = (*item[:5], item[5] | promised)
            source = base[3] if len(base) > 3 and isinstance(base[3], str) else ""
            if sink.rule == "path-traversal" and source.endswith(CONTENT):
                return
            whole = item[3] and not item[4] and sink is not COMMAND
            if sink.rule == "sql-injection" and whole:
                sink = replace(sink, check=OWN_COMMAND)
            if sink.rule == "open-redirect" and base[1] in ("header", "cookie"):
                return
            if source.endswith(ADDRESS) and sink.rule in ("xss", "open-redirect"):
                return
            if sink.rule == "xss" and base[1] in ("file", "body", "header", "cookie"):
                return  # another site cannot make a visitor send these
            if sink.api == KIND and (item[4] or base[1] == "header" or steps[1:]):
                return  # the kind begins with fixed text, or is what a browser asks for
            if sink.rule == "xss" and sink.api != KIND:
                if self.ways is None:
                    self.ways = Ways(self.project, self)
                way = self.ways.of((*trail, *steps))
                kinds = [self.kind(self.units[k], way[k]) for k in reversed(way)]
                kind = next(filter(None, kinds), "")  # what is said last counts
                if kind == "quiet":
                    return
                if kind == "unknown" and not sink.check:
                    sink = replace(sink, check=KIND_QUESTION)
            if "checked" in item[5]:
                sink = replace(sink, check=CHECKED_QUESTION)
            elif sink.rule == "path-traversal" and "beside" in item[5]:
                sink = replace(sink, check=BESIDE_QUESTION)
            elif sink.rule == "path-traversal" and base[1] == "path":
                sink = replace(sink, check=PATH_QUESTION)
            elif sink.rule == "path-traversal" and item[4][-1:] not in SLASHED:
                # The way up is only found if there is a folder that begins like this.
                sink = replace(sink, check=FRONT_QUESTION)
            if sink.rule == "xss" and "json" in item[5]:
                sink = replace(sink, check=JSON_QUESTION)
            if "changed" in item[5] and not sink.check:
                sink = replace(sink, check=CHANGED_QUESTION)
            if "foreign" in item[5] and not sink.check:
                sink = replace(sink, check=FOREIGN_QUESTION)
            if sink.rule == "ssrf" and not sink.check:
                sink = replace(sink, check=ANY_ADDRESS)
            if sink.api == "java.Class.forName" and not sink.check:
                sink = replace(sink, check=CLASS_QUESTION)
        elif len(steps) > 1:  # every method on the way can hold a check
            steps = longer(trail, *steps)
        super().hit(item, sink, place, trail, steps)


__all__ = ["EVERY", "UNKNOWN", "Flow"]
