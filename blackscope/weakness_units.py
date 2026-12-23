"""Turn the tree of one file into units: what each function does with its values.

Nothing is decided here, because other files are not known yet. A value is a set of
entries. An entry says where something sits in the value and where it comes from:

    at      place inside the value: ("a", "b") for value.a.b, "*" for any entry
    base    ("param", unit, number), ("call", unit, number), ("name", dotted name),
            ("var", unit, name), ("unit", unit), ("class", path, name), ("const", value),
            ("pattern", text) for a regular expression
    path    what was read from the base, such as ("args",)
    exact   False if the entry is only part of a text or passed through something
    lead    the fixed text in front of it. "\0" stands for text that is not known
    clean   rules for which it is safe, and tests whose meaning is decided later:
            ("test", unit, call, argument, result) and ("done", unit, call, argument).
            ("not", key): the entry of this name was replaced
            ("item", test): it stands in a list, and the list was tested
"""

import re
from collections import defaultdict
from dataclasses import dataclass, field
from functools import lru_cache

from .crypto_flow import (
    Adjust,
    Assign,
    Attr,
    Block,
    Branch,
    Call,
    Class,
    Const,
    Either,
    Exit,
    Function,
    Group,
    Import,
    Index,
    Join,
    Name,
    Other,
    Outward,
    Return,
    Table,
    Try,
    Typed,
)
from .weakness_code import (
    Aimed,
    Awaited,
    Choice,
    Compare,
    Decorated,
    Element,
    Export,
    Listing,
    Logic,
    More,
    Not,
    Pairs,
    Pattern,
    Rest,
    Results,
    Spread,
    Tagged,
    Yield,
    children,
    dotted,
    is_exports,
)

MAX_ENTRIES = 48
MAX_FIELDS = 256
MAX_PATH = 5
MAX_LEAD = 120
MAX_CLEAN = 12
MAX_WAYS = 6
MAX_TEXT = 200
MAX_CALLS = 20_000
MAX_HANDED = 6
# Where a request keeps what a visitor wrote. request.host is not among them.
WRITES = frozenset(
    "args form values json GET POST query query_params body params cookies data".split()
)
UNKNOWN = "\0"
EVERY = "*"
# A label: an entry of a list that is never its last one.
AHEAD = "ahead"
# A label: a library got the value, and nobody knows what it made of it.
HANDLED = "handled"
# The name of the arguments in f(**values), and of the place of an object whose fields
# another one took over.
NAMES = "**"
# Methods that put an argument into the object they are called on.
FILLS = frozenset(
    "append add push extend insert unshift update set setdefault appendleft".split()
)
KEYED = frozenset(("insert", "set", "setdefault"))  # the first argument is the place
# What a loop over an object gives in Python: the entries of a list, but the names in a
# dictionary, and whoever wrote those chose them.
KEYS = "*keys"
LATER = frozenset(("param", "call", "put", "var"))
NOTHING = frozenset()
WRITTEN = ("const", "unit", "class", "pattern")
# Fields of a parsed address, and what a test of them makes safe.
HOSTS = frozenset(("netloc", "hostname", "host", "origin"))
# Fields of an ipaddress object: whether a public address has it.
ADDRESSES = {
    "is_global": True,
    **dict.fromkeys(("is_private", "is_loopback", "is_link_local"), False),
    **dict.fromkeys(("is_reserved", "is_unspecified", "is_multicast"), False),
}
WORKED_OUT = "no dots left"  # a label: path.join and the like took .. away
OAUTH = "address of a client"  # a label for redirect_uri
MODEL = "model"  # the kind of input that a language model wrote
DOUBT = "checked before"  # something looked at it that is not understood
HOSTED = frozenset(("ssrf", "open-redirect"))
# Input that is safe for every rule once its origin was compared.
POSTED = "Input: message of another window"
THROWS = frozenset(("relative_to", "UUID", "int", "float"))
FOLDERS = frozenset(("relative_to", "is_relative_to"))
# What a setting is called that is on while someone works on the program, and on the server.
HOME = frozenset("debug dev develop development local localhost test testing".split())
SERVED = frozenset("prod production live deployed".split())
# Settings with which whoever runs the server says that this may be done.
ALLOWS = {
    "unsafe-deserialization": re.compile(
        r"(?i)(?:allow|enable|trust)\w*(?:pickle|deserial|unsafe|arbitrary|code)"
    ),
    "ssrf": re.compile(r"(?i)allow\w*(?:localhost|local_?net|private|internal)"),
}
ALLOWED = "(allowed) "  # stands among the variables where such a setting is on
PARTS = re.compile("[A-Z]+(?![a-z])|[A-Z]?[a-z]+")  # debugMode: debug, Mode
SAME_TEXT = frozenset(
    "toLowerCase toUpperCase trim toString String resolve normalize join relative "
    "decodeURIComponent decodeURI URL parse basename dirname realpath realpathSync "
    "replace slice upper lower strip casefold".split()
)
# Parts of a parsed address, in which a browser and new URL encode < and quotes.
ENCODED = frozenset(("pathname", "hostname", "protocol", "port", "origin"))
# Fields of an uploaded file that the server sets, not the visitor.
SERVER_MADE = frozenset(
    "filepath path tempFilePath destination newFilename size hash key location".split()
)
# A label: a signature or a secret was checked before, so no stranger gets this far.
SIGNED = "signed"
SECRET = re.compile(r"(?i)secret|key|token|pass|auth|sign|cron")
SETTINGS = frozenset(("process", "env", "serverEnv", "settings", "config"))
VERIFIES = re.compile(
    r"(?i)verif\w*(?:sign|webhook|ipn|hmac|receipt|slack|stripe|request|message|event|"
    r"interaction)|(?:sign|webhook|hmac|receipt|ipn)\w*(?:verif|valid)|isvalidated|"
    r"valid\w*(?:signature|webhook|hmac|receipt)|constructevent|timingsafeequal|"
    r"compare_digest"
)
# A label: the fields of an object, spread into another one. No text by itself.
FIELDS = "fields"
# A label: a part of an address, which is encoded in the text of the whole address.
WITHIN = "within"
# A label: a field that the server sets if this is an uploaded file.
MADE = "made"
# Functions that refuse a bad argument, so that what follows can rely on it.
REFUSES = re.compile(
    r"(?i)valid|check|assert|ensure|verif|safe|require|guard|resolveand"
)
BEHIND_HOST = frozenset(("searchParams", "pathname", "search", "hash"))
PAGE = frozenset(("window", "document", "location", "globalThis"))
PLACES = HOSTED | {"path-traversal"}
# Labels: a path had its .. worked out, and it begins with a folder. Only together they
# say that it is in the folder, because /srv/files/../../etc begins with /srv/files.
BEGINS = "begins with a folder"
# A label: this is no text, so it is no address and no path. What is in it can be one.
LISTED = "no text"
# A label: the part of a name behind its last dot. It can hold a slash.
NO_DOTS = "no more dots"
# A label: a field of an object that a library made of input.
SUPPOSED = "kept by a library"
# A label: a function whose name says that it checks was asked about the value, and
# nobody knows what it refuses.
UNSURE = "unsure "  # and the name of the function
OPAQUE = "opaque "  # and the name of what the library has
# What only writes the same thing in another way.
SAME = frozenset(
    "lower upper strip casefold rstrip toLowerCase toUpperCase trim as_posix resolve "
    "absolute".split()
)
# Functions of a project that take something away in front or at the end.
CUTS = re.compile(
    r"(?i)(?:remove|strip|drop|cut)_?(?:prefix|suffix|slash|space|white|leading|trailing)"
)
WRAPS = frozenset("str Path PurePath realpath abspath normpath String".split())
# Methods that only a text has in JavaScript. Behind such a call, x is no object.
TEXTUAL = frozenset(
    "toLowerCase toUpperCase trim trimStart trimEnd split startsWith endsWith replace "
    "replaceAll padStart padEnd localeCompare charAt charCodeAt substring normalize".split()
)
# Functions that often refuse what they get, although their result is used.
REFUSES = re.compile(
    r"(?:assert|ensure|validate|check|verify|require|must|find|get|load|fetch|resolve)[A-Z]"
)
# Of express-validator. Up to version 5, no errors were nothing instead of an object.
RESULT = "validationResult"
ERRORS = frozenset(("validationErrors", "asyncValidationErrors"))
ASKED, SEEN, STOPS, INSIDE, GOES = "asked", "seen", "stops", "inside", "goes"
# Among the variables: whether it had errors. met() keeps these if all ways have them.
VALID, FAULTY = "valid(", "faulty("
NOTES = re.compile(r"(?i)^(?:console|log|logger)\b")
# Behind the name of a parameter: what the caller gave, before url = url.strip().
FIRST = " at first"
SCRIPTS = ("javascript", "typescript")
# Methods whose result a framework uses itself, as if they had a decorator.
ANSWERS = frozenset(
    "get post put patch delete get_redirect_url get_success_url".split()
)
# Calls that never come back.
ENDS = {
    "python": frozenset("abort exit quit sys.exit os._exit flask.abort".split()),
    **dict.fromkeys(
        SCRIPTS,
        frozenset(
            "process.exit notFound redirect permanentRedirect unauthorized forbidden".split()
        ),
    ),
}


# What a host name stands for. A test of these addresses is one of the name.
RESOLVES = frozenset(("getaddrinfo", "gethostbyname", "gethostbyname_ex"))


def last_name(node):
    """relative_to for a.b(c).relative_to(d), also where a call stands before the dot"""
    func = node.func if isinstance(node, Call) else None
    return func.name if isinstance(func, (Name, Attr)) else ""


def entry(base, path=(), *, at=(), exact=True, lead="", clean=NOTHING):
    return at, base, path, exact, lead, clean


@lru_cache(maxsize=20_000)
def place(e):
    """An order that is the same in every run."""
    return e[1][0] == "const", len(e[0]), repr(e[:5]), sorted(map(repr, e[5]))


def tidy(unit, same):
    """Values as tuples, so that every run looks at them in the same order. same keeps
    one of each, as most values of a file stand in it many times."""

    def one(part):
        return same.setdefault(part, part)

    def ordered(value):
        found, texts = [], True
        for e in sorted(value, key=place) if len(value) > 1 else value:
            at, base, path, exact, lead, clean = e
            if base[0] == "const" and not isinstance(base[1], str):
                texts = False  # 1 and True are equal, but not the same
                found.append(e)
            else:
                e = one(at), one(base), one(path), exact, one(lead), one(clean)
                found.append(one(e))
        return one(tuple(found)) if texts else tuple(found)

    for site in unit.sites:
        site.func = ordered(site.func)
        site.args = tuple((ordered(value), spread) for value, spread in site.args)
        named = {name: ordered(value) for name, value in site.named.items()}
        site.named = named or same.setdefault("nothing", named)
        site.before = None if site.before is None else ordered(site.before)
    unit.returns = ordered(unit.returns)
    unit.effects = [(ordered(t), path, ordered(v)) for t, path, v in unit.effects]
    unit.decorators = [ordered(value) for value in unit.decorators]
    for table in (unit.vars, unit.defaults):
        for name, value in table.items():
            table[name] = ordered(value)
    unit.words = one(unit.words)
    for table in (unit.done, unit.holds, unit.passes, unit.kept):
        for key, labels in table.items():
            table[key] = one(labels)
    for number, values in unit.marks.items():
        unit.marks[number] = [ordered(value) for value in values]
    names = "defaults types vars holds done lines marks passes kept"
    for name in names.split():
        if not getattr(unit, name):
            setattr(unit, name, same.setdefault("nothing", {}))


def known(value):
    """A value without the labels that only hold until something else is put in."""
    return frozenset(
        e
        if all(x[0] != "not" for x in e[5])
        else (*e[:5], frozenset(x for x in e[5] if x[0] != "not"))
        for e in value
    )


LEFT_OUT = set()  # says whether a value of the file that is read lost a part


def union(*values):
    found = frozenset().union(*values)
    if len(found) <= MAX_ENTRIES:
        return found
    # The fields of an object that is written out do not make it uncertain.
    fields = {e for e in found if e[0]}
    whole = reduced(found - fields, MAX_ENTRIES)
    return whole | reduced(fields, MAX_FIELDS)


def reduced(found, most):
    if len(found) <= most:
        return frozenset(found)
    # What was tested in some ways only is as if it was not tested.
    merged = {}
    for e in found:
        merged[e[:5]] = merged.get(e[:5], e[5]) & e[5]
    # Constants are left out first. The order does not depend on the run.
    kept = sorted(((*e, clean) for e, clean in merged.items()), key=place)
    if any(entry[1][0] != "const" for entry in kept[most:]):
        LEFT_OUT.add(True)
    return frozenset(kept[:most])


def led(lead, more):
    """The text before a value: two unknown pieces in a row are one."""
    if lead[-1:] == UNKNOWN == more[:1]:
        more = more[1:]
    lead += more
    if lead.count(UNKNOWN) > 3:  # a text that is put together in a loop
        pieces = lead.split(UNKNOWN)
        lead = UNKNOWN.join(pieces[:2] + pieces[-2:])
    return lead[:MAX_LEAD]


def later(place, key):
    """Whether "+2", which is somewhere from position 2 on, can be this position."""
    if place[:1] != "+" or not key.isdecimal() or not place[1:].isdecimal():
        return False
    return len(key) > 2 or int(key) >= int(place[1:])


def written_pattern(args):
    """new RegExp(`^https://${HOST}/`, "i") as /^https:\\/\\/\\0\\//i"""
    parts = [
        [
            one.value if isinstance(one, Const) else UNKNOWN
            for one in (node.items if isinstance(node, Join) else [node])
        ]
        for node in args[:2]
    ]
    if not parts or not all(isinstance(p, str) for part in parts for p in part):
        return None
    text, flags = ("".join(part) for part in (*parts, [])[:2])
    if not text.replace(UNKNOWN, "") or UNKNOWN in flags:
        return None
    return "/" + re.sub(r"\\?/", r"\\/", text)[:MAX_TEXT] + "/" + flags


def read(value, key):
    """The part of a value behind .key or [key]."""
    found, last = set(), key[:1] == "-" and key[1:].isdecimal()
    keys = key == KEYS
    whole, key = key, EVERY if last or keys else key  # parts[-1]
    for at, base, path, exact, lead, clean in value:
        if at and AHEAD in clean:
            if last:
                continue
            clean -= {AHEAD}
        if not at and any(label[0] == "not" for label in clean):
            if ("not", key) in clean:
                continue
            clean = frozenset(label for label in clean if label[0] != "not")
        if base[0] == "input" and base[1] == "file" and key in SERVER_MADE:
            continue
        if not at and FIELDS in clean:
            clean -= {FIELDS}
        if any(label[0] == "test" for label in clean):
            clean = frozenset(
                ("item", label) if label[0] == "test" else label for label in clean
            )
        if not at and HANDLED in clean and key.isidentifier():
            clean |= {SUPPOSED}
        if at and at[0] == NAMES:
            some = KEYS if keys else key
            found |= read(((at[1:], base, path, exact, lead, clean),), some)
        elif at and keys and not (at[0] == EVERY or at[0].lstrip("+").isdecimal()):
            continue  # its name, which the program chose
        elif at:
            if EVERY in (at[0], key) or at[0] == key or later(at[0], key):
                clean = clean - {WITHIN} if WITHIN in clean else clean
                found.add((at[1:], base, path, exact, lead, clean))
        elif base[0] in ("const", "pattern") and not (
            base[0] == "pattern" and not path
        ):
            continue
        elif exact and len(path) < MAX_PATH:
            part = whole if base[0] in LATER or not keys else EVERY
            found.add((at, base, (*path, part), exact, lead, clean))
        else:
            clean = clean | {MADE} if key in SERVER_MADE else clean
            found.add((at, base, path, False, lead, clean))
    return frozenset(found)


def put(value, key, item):
    """A value with item at key, instead of what was there."""
    kept = {e for e in value if not (e[0] and e[0][0] == key and key != EVERY)}
    if key != EVERY:
        # What is not known in detail does not have the old item any more.
        kept = {
            e if e[0] or e[1][0] in WRITTEN else (*e[:5], e[5] | {("not", key)})
            for e in kept
        }
    placed = {((key, *e[0])[:MAX_PATH], *e[1:]) for e in item}
    return union(kept, placed)


def put_path(value, path, item):
    if len(path) == 1:
        return put(value, path[0], item)
    return put(value, path[0], put_path(read(value, path[0]), path[1:], item))


PIECE = re.compile(r"(\[(?:[^\]\\]|\\.)*\]|\\[wd]|[\w-])([*?]|\{0)?(.*)", re.DOTALL)


NOT_NEXT = re.compile(r"\(\?!(\[(?:[^\]\\]|\\.)*\]|/(?:\|\\\\)?|\\\\\|/)\)")


def own_path(pattern):
    """What a regular expression without its ^ says about an address: /[a-z]+ is a path
    of the same site. //host and /\\host are not, so the second character decides."""
    whole = re.sub(r"\[[^\]]*\]|^/\(\?![^()]*\)", "", pattern)
    if not pattern.startswith("/") or "|" in whole:
        return NOTHING
    rest, found = pattern[1:], {"begins with /"}
    if rest in ("$", "\\Z"):
        return HOSTED
    if ahead := NOT_NEXT.match(rest):  # /(?![/\\]), and nothing said about the rest
        some = ahead[1].replace("\\\\", "\n")  # both signs, and not only a \\s
        if "/" in some and "\n" in some and some[:2] != "[^":
            found |= HOSTED
    elif piece := PIECE.match(rest):
        some, optional, behind = piece.groups()
        if some.startswith("[^"):
            fits = "/" in some and "\\\\" in some
        else:
            fits = not re.search(
                r"/|\\[^wd.-]|\s|[^\\\w]-[^\]]|\w-[^\w\]]|"
                r"[0-9A-Z]-[_a-z]",  # between Z and a stands a backslash
                some,
            )
        if fits and (not optional or behind in ("$", "\\Z")):
            found |= HOSTED
    return frozenset(found)


def more_than_dots(pattern):
    """Whether what fits a regular expression, from its start to its end, holds a letter
    or the like. Then it is not "..", which is made of dots alone."""
    rest = re.sub(r"\[(?:[^\]\\]|\\.)*\](?:[*+?]|\{[^}]*\})?", "", pattern)
    for _ in range(4):
        rest = re.sub(r"(?<!\\)\([^()]*\)(?:[*+?]|\{[^}]*\})?", "", rest)
    if re.search(r"[|()]", rest):
        return False
    rest = re.sub(r"(?:\\.|.)\{0[^}]*\}|\{[^}]*\}", "", rest)
    rest = re.sub(r"\\.", lambda m: "a" if m[0] in ("\\w", "\\d") else "", rest)
    return bool(re.search(r"[\w-](?![*?{])", rest))


def crowded(labels):
    """Whether most labels only say which fields hold something else."""
    return sum(label[0] != "not" for label in labels) < MAX_CLEAN


# A label: a library made something of the value, and nobody knows what.
OPAQUE = "opaque "  # and the name of what the library has
DOUBTS = set()  # all such labels that were given


def doubted(start, name):
    label = start + name
    DOUBTS.add(label)
    return label


def joined(before, after):
    """Labels from before a step and from after it. A folder test counts only if .. was
    worked out before it."""
    if WORKED_OUT in after and BEGINS in before and WORKED_OUT not in before:
        before -= {BEGINS}
    if not (DOUBTS.isdisjoint(before) or DOUBTS.isdisjoint(after)):
        after -= DOUBTS  # one is enough for a question
    return before | after


def cleaned(value, labels):
    if not labels:
        return value
    return frozenset(
        (a, b, p, x, lead, c | labels if len(c) < MAX_CLEAN or crowded(c) else c)
        for a, b, p, x, lead, c in value
    )


def flat(value):
    """What a text or an unknown result made of this value can contain."""
    return frozenset(
        ((), base, path, False, UNKNOWN, clean)
        for _, base, path, _, _, clean in value
        if base[0] not in WRITTEN
    )


def constants(value):
    return {b[1] for a, b, p, *_ in value if not a and not p and b[0] == "const"}


def join(parts):
    """Texts after each other. Each entry learns what stands in front of it."""
    found, lead = set(), ""
    for value in parts:
        texts = {t for t in constants(value) if isinstance(t, (str, int))}
        others = [e for e in value if e[1][0] != "const"]
        for _, base, path, _, own, clean in others:
            if base[0] in WRITTEN:
                continue
            found.add(((), base, path, False, led(lead, own), clean))
        if len(texts) == 1 and not others:
            lead = led(lead, str(next(iter(texts))))
        else:
            lead = led(lead, UNKNOWN)
    if not found and UNKNOWN not in lead:
        return frozenset((entry(("const", lead[:MAX_TEXT])),))
    return union(found)


@dataclass(slots=True)
class Site:
    """One call. aims: Targets that the language knows already.

    args: (value, whether it is spread). target: names of the variables it is given.
    """

    line: int
    column: int
    func: frozenset
    args: list | tuple
    named: dict
    aims: tuple = ()
    kind: str = "call"  # or "set" for a property, and "tag" for a template
    before: frozenset | None = None  # the object before the dot
    name: str | None = None  # the method behind it
    awaited: bool = False
    last: bool = False  # the function gives back what this call returns, and ends
    allowed: tuple = ()  # rules that a setting switches off here, as ALLOW_PICKLE


@dataclass(slots=True)
class Unit:
    """One function, or a file outside its functions. Its id is (path, number)."""

    id: tuple
    name: str
    line: int
    params: list = field(default_factory=list)
    defaults: dict = field(default_factory=dict)
    types: dict = field(default_factory=dict)
    owner: tuple | None = None  # the class of a method: (path, name)
    sites: list = field(default_factory=list)
    returns: frozenset = NOTHING
    # What it does to objects that it got: (value of the object, path in it, value).
    effects: list = field(default_factory=list)
    # Every value that a variable had, for functions inside and for other files.
    vars: dict = field(default_factory=dict)
    # What is known about parameters if it returns true or false, or at all.
    holds: dict = field(default_factory=dict)
    done: dict = field(default_factory=dict)
    lines: dict = field(default_factory=dict)
    decorators: list = field(default_factory=list)
    # {number of a parameter: values of its decorators}, as @Body() in NestJS.
    marks: dict = field(default_factory=dict)
    words: frozenset = NOTHING  # "use server" and "use client"
    rest: int | None = None  # the parameter that takes all further arguments
    more: int | None = None  # the one that takes all further named arguments
    again: bool = False  # whether a call can get the result of a later one
    outer: tuple | None = None  # the id of the unit around it
    gives: tuple = ()  # names of the type that is written for its result
    plain: bool = False  # a static method, which does not get its object
    # {(number of a parameter, *path): labels that hold wherever middleware calls next()}
    passes: dict = field(default_factory=dict)
    # What it does with the result of express-validator: ASKED if it looks at it, SEEN if
    # that was understood, and STOPS if next() or the end is only reached without errors.
    # INSIDE if something else happens only then, and ("loose", part, field) for what is
    # used elsewhere. GOES if it calls next() itself.
    valid: frozenset = NOTHING
    # The same as passes for what middleware sets, where it is still what the visitor sent
    kept: dict = field(default_factory=dict)


@dataclass(slots=True)
class Kind:
    """A class: methods by name with the id of the unit, and its bases as names."""

    name: str
    line: int
    methods: dict = field(default_factory=dict)
    bases: list = field(default_factory=list)
    types: dict = field(default_factory=dict)  # {field: names of its written type}


@dataclass(slots=True)
class Units:
    language: str
    units: list
    classes: dict
    names: dict  # {name of a function: number of its unit}, with Class.method
    cut: bool = False


class Builder:
    def __init__(self, path, language, marks=None):
        self.path, self.language = path, language
        self.units, self.classes, self.names = [], {}, {}
        self.itself = set()  # names of module.exports in its own file
        # What a variable holds, and what tests say about it, where a function inside
        # is made. The function sees that unless something else is put into it later.
        self.seen = {}  # {(unit id, name, value, time): name in vars}
        self.put, self.changed, self.time = set(), {}, 0
        self.looped = 0  # whether a loop is read for the second time
        self.setters = {}  # {(unit id, "setName"): "name"} of useState in React
        self.marks = marks or {}
        self.waiting = []
        self.cut = False

    def build(self, body):
        first = self.unit("", 1)
        self.run(first, body, {}, ())
        while self.waiting:
            unit, node, scopes = self.waiting.pop()
            env = {
                name: frozenset((entry(("param", unit.id, number)),))
                for number, name in enumerate(unit.params)
            }
            unit.vars.update(env)
            self.run(unit, node.body, env, scopes)
        for (unit, name, value, time), key in self.seen.items():
            if self.changed.get((unit, name), 0) > time:
                value = frozenset((entry(("var", unit, name)),))
            self.units[unit[1]].vars[key] = value
        same = {}
        for unit in self.units:
            tidy(unit, same)
        return Units(self.language, self.units, self.classes, self.names, self.cut)

    def note(self, unit, name, value, node=None):
        """Something is put into a variable. A loop is read twice, which is no change."""
        unit.vars[name] = union(unit.vars.get(name, NOTHING), value)
        place = unit.id, name
        if not self.looped or (*place, value, id(node)) not in self.put:
            self.put.add((*place, value, id(node)))
            self.time += 1
            self.changed[place] = self.time

    def outer(self, unit, name, seen):
        """A variable of an outer function as a function inside sees it."""
        env, time = seen
        if name in env:
            place = unit.id, name, env[name], time
            name = self.seen.setdefault(place, f"{name}@{len(self.seen)}")
        return frozenset((entry(("var", unit.id, name)),))

    def unit(self, name, line):
        unit = Unit((self.path, len(self.units)), name, line or 1)
        self.units.append(unit)
        return unit

    def run(self, unit, body, env, scopes):
        Body(self, unit, env, scopes).run(body)


class Body:
    """Go through the statements of one unit with the values of its variables."""

    def __init__(self, builder, unit, env, scopes):
        self.builder, self.unit, self.env = builder, unit, env
        # Units around this one, from the inside, with the names they define.
        self.scopes = scopes
        self.derived = {}
        self.answers = {}  # tests whose result a variable holds
        self.repeats = set()  # what repeated() gave for calls that a test cleaned
        self.thrown = 0
        self.outward = set()
        self.surroundings = {}  # what functions inside see: [variables, time]
        self.ahead = {}  # the same for those above their first use
        self.exits = []  # values of the parameters where the function returns
        self.results = {True: [], False: []}
        self.leaving = []  # variables where a loop is left early
        self.passing = []  # variables where next() is called
        self.owner = None
        self.sites = {}
        self.nexts = {}
        self.counted = False  # whether the test of a length is looked at
        self.local = set(env)

    def run(self, body):
        self.hoist(body)
        self.unit.words = NOTHING | {
            node.value
            for node in body
            if isinstance(node, Const) and node.value in ("use server", "use client")
        }
        self.statements(body)
        if self.env is not None:
            self.exits.append(self.env)
        unit = self.unit
        for number, name in enumerate(unit.params):
            base = "param", unit.id, number
            values = [e.get(name + FIRST, e.get(name)) for e in self.exits]
            unit.done[number] = self.common(values, base)
        self.parts(unit.done, self.exits)
        self.handed_on()
        for result, found in self.results.items():
            if not found:
                continue
            self.parts(unit.holds, found, result)
            for number, name in enumerate(unit.params):
                base = "param", unit.id, number
                values = [e.get(name + FIRST, e.get(name)) for e in found]
                labels = self.common(values, base)
                if labels:
                    unit.holds[number, result] = labels

    def handed_on(self):
        """What is known about a request where middleware lets it pass."""
        unit, rows = self.unit, []
        for env in self.passing:
            rows.append({})
            for value in env.values():
                for at, base, path, *_ in value:
                    if (
                        base[:2] != ("param", unit.id)
                        or not path
                        or at not in ((), path)
                    ):
                        continue
                    here = value
                    for key in at:  # with what it is where nothing looked at it
                        here = read(here, key)
                    labels = [e[5] for e in here if e[:3] == ((), base, path)]
                    if len(labels) == len(here):
                        clean = frozenset.intersection(*labels)
                        place = base[2], *path
                        rows[-1][place] = rows[-1].get(place, NOTHING) | clean
        for place in set.intersection(*map(set, rows)) if rows else ():
            if labels := frozenset.intersection(*(row[place] for row in rows)):
                unit.passes[place] = labels
        if self.passing:
            unit.valid |= {GOES}
        ends = self.passing or self.exits
        for target, path, _ in unit.effects:
            for at, base, inner, *_ in target:
                if not at and base[:2] == ("param", unit.id):
                    self.still(ends, base, (*inner, *path))
        if ends and all(VALID in env for env in ends):
            unit.valid |= {STOPS}

    def still(self, ends, base, path):
        """What holds for a field that is set, but not on all ways to these places."""
        for env in ends:
            here = (
                NOTHING if env is None else env.get(self.unit.params[base[2]], NOTHING)
            )
            for key in path:
                here = read(here, key)
            for item in here:
                if item[:3] == ((), base, path):
                    place = base[2], *path
                    known = self.unit.kept.get(place, item[5])
                    self.unit.kept[place] = known & item[5]

    def parts(self, table, exits, *result):
        """The same for { url, base } as a parameter, and for data["url"]."""
        if None in exits or not self.unit.params:
            return
        found = {}
        for number, env in enumerate(exits):
            here = {}
            for value in env.values():
                for at, base, path, _, _, clean in value:
                    if (
                        base[:2] == ("param", self.unit.id)
                        and len(path) == 1
                        and clean
                        and (at == path or not at and len(value) == 1)
                    ):
                        place = base[2], path[0]
                        here[place] = here.get(place, NOTHING) | clean
            found = (
                here
                if not number
                else {
                    place: labels & here[place]
                    for place, labels in found.items()
                    if place in here
                }
            )
        for place, labels in found.items():
            if labels:
                table[(place, *result) if result else place] = labels

    @staticmethod
    def common(values, base):
        """Labels that every way out gives to a parameter that is still the same."""
        ways = set()
        for value in values:
            own = [e for e in value or () if e[1] == base and not e[0] and not e[2]]
            if not own:
                return NOTHING
            ways |= {frozenset(x for x in e[5] if x[0] != "not") for e in own}
        if not ways or not all(ways):
            return NOTHING
        if len(ways) == 1:
            return next(iter(ways))
        if len(ways) > MAX_WAYS or all(isinstance(x, str) for way in ways for x in way):
            return frozenset.intersection(*ways)
        # What the tests mean is only known when all files are read.
        parts = [tuple(sorted(way, key=repr)) for way in ways]
        return frozenset((("both", *sorted(parts, key=repr)),))

    def hoist(self, body):
        """Functions are known in the whole body, also before their place."""
        for node in body:
            if isinstance(node, Decorated):
                node = node.item
            if isinstance(node, Outward):
                self.outward.update(node.names)
            if isinstance(node, Function) and node.name:
                self.define(node)
                seen = self.surroundings.pop(id(node), None)
                if seen:
                    seen[:] = {}, 0
                    self.ahead.setdefault(node.name, seen)

    # Statements

    def statements(self, body):
        for node in body:
            if self.env is None:
                return
            self.statement(node)

    def statement(self, node):
        if node is None:
            return
        method = STATEMENTS.get(type(node))
        if method is not None:
            method(self, node)
            return
        if isinstance(node, Other) and not node.quiet:
            for item in node.items:
                if self.env is not None:
                    self.statement(item)
            return
        before = len(self.unit.sites)
        self.value(node)
        if isinstance(node, Call) and len(self.unit.sites) > before:
            self.checked(node)

    def joined(self, node):
        """The parts of four + six, which a function gets as one list."""
        if self.builder.language == "python" and isinstance(node, Join):
            return node.items
        return (node,)

    def checked(self, node):
        """A call whose result nobody takes may refuse a bad argument itself."""
        number = self.sites.get(id(node))
        if number is None:
            return
        for index, item in (*enumerate(node.args), *node.named.items()):
            for part in self.joined(item):
                if self.key(part):
                    label = "done", self.unit.id, number, index
                    self.label(part, frozenset((label,)))
        if self.builder.language == "python" and last_name(node) in FOLDERS:
            self.within_folder(node, ("done", self.unit.id, number, -1))
        if VERIFIES.search((dotted(node.func) or "").rpartition(".")[2]):
            self.vouched()
        if isinstance(node.func, Attr) and node.func.name == "throw":
            self.accepted(node.func, True)
        if dotted(node.func) in ENDS.get(self.builder.language, ()):
            self.thrown += 1
            self.env = None

    def within_folder(self, node, label):
        """(FOLDER / file).resolve().relative_to(FOLDER) says something about file."""
        base = node.func.base
        sources = [base] if self.key(base) else self.origins(base, None)
        for source in sources:
            if self.key(source):
                self.label(source, frozenset((label,)))

    def judged(self, node):
        """The functions this is a result of, such as validationResult."""
        if isinstance(node, Name):
            numbers = {
                e[1][2] for e in self.env.get(node.name, ()) if e[1][0] == "call"
            }
        else:
            numbers = {self.sites.get(id(node))} - {None}
        for number in [*numbers]:  # const errors = validationResult(req).array()
            if (site := self.unit.sites[number]).name == "array":
                numbers |= {e[1][2] for e in site.func if e[1][0] == "call"}
        sites = [self.unit.sites[number] for number in numbers]
        names = {site.name for site in sites} | {
            str(key).rpartition(".")[2]
            for site in sites
            for _, base, path, *_ in site.func
            for key in (base[1], *path)
        }
        return names

    def errors(self, node, holds):
        """const errors = req.validationErrors(); if (errors) return"""
        if isinstance(node, (Name, Call)) and self.judged(node) & ERRORS:
            self.unit.valid |= {SEEN}
            self.env[FAULTY if holds else VALID] = NOTHING

    def accepted(self, node, holds):
        """errors.isEmpty(), errors.array().length and errors.throw()"""
        name, base = node.name, node.base
        if name == "length":
            name, holds = "isEmpty", not holds
        if name in ("isEmpty", "throw") and RESULT in self.judged(base):
            self.unit.valid |= {SEEN}
            self.env[VALID if holds else FAULTY] = NOTHING

    def counts(self, node, holds):
        """errors.length > 0"""
        left, right = node.items[:2]
        if isinstance(left, Attr) and left.name == "length":
            test = node.operators[0], getattr(right, "value", None)
            if test in ((">", 0), ("!=", 0), (">=", 1)):
                self.accepted(left, holds)
            elif test in (("==", 0), ("<", 1), ("<=", 0)):
                self.accepted(left, not holds)

    def vouched(self):
        """A signature or a secret is right. Everything that came with it is, too."""
        if self.env is None:
            return
        self.env = {
            name: cleaned(value, frozenset((SIGNED,)))
            if any(e[1][0] not in WRITTEN for e in value)
            else value
            for name, value in self.env.items()
        }
        self.env[SIGNED + " "] = NOTHING

    def switch(self, node):
        """if not LOCAL, if settings.debug: what whoever runs the server chooses."""
        waiting, found = [node], False
        while waiting:
            node = waiting.pop()
            if isinstance(node, (Call, Index)):
                node = Attr(base=node.func if isinstance(node, Call) else node.base)
                names = (dotted(node.base) or "").split(".")
                if not {*names} & {"environ", "getenv", "config", "settings"}:
                    return False
            elif isinstance(node, (Name, Attr)):
                names = (dotted(node) or "").split(".")
            else:
                waiting += [] if node is None else children(node)
                continue
            known = any(n.isupper() or n in SETTINGS or n == "getenv" for n in names)
            if names[0] in self.local or not (known or "environ" in names):
                return False
            found = True
        return found

    def at_home(self, node, holds=True):
        """if DEBUG, if ENV != "production": this branch does not run on the server."""
        if isinstance(node, Not):
            return self.at_home(node.item, not holds)
        if isinstance(node, Logic):
            parts = [self.at_home(item, holds) for item in node.items]
            return any(parts) if (node.operator == "and") == holds else all(parts)
        if isinstance(node, Compare):
            turned = node.operators[0] in ("!=", "is not", "not in")
            fixed = [i.value for i in node.items if isinstance(i, Const)]
            turned = turned != any(value is False for value in fixed)
            holds = holds != turned
        words, waiting = set(), [node]
        while waiting:
            node = waiting.pop()
            word = node.value if isinstance(node, Const) else getattr(node, "name", "")
            words |= {part.lower() for part in PARTS.findall(str(word))}
            waiting += [] if node is None else children(node)
        return not words.isdisjoint(HOME if holds else SERVED)

    def allow(self, node, holds):
        for rule, names in ALLOWS.items() if self.env is not None else ():
            if self.allows(node, names, holds):
                self.env[ALLOWED + rule] = NOTHING

    def allows(self, node, names, holds):
        """if settings.ALLOW_PICKLE.get(): whoever runs the server wants this."""
        if isinstance(node, Not):
            return self.allows(node.item, names, not holds)
        if isinstance(node, Logic):
            # if ALLOW_PICKLE or request.args: the second one is enough
            every = all if node.operator == "or" and holds else any
            return every(self.allows(item, names, holds) for item in node.items)
        if isinstance(node, Compare):
            turned = node.operators[0] in ("!=", "is not", "not in")
            fixed = [i.value for i in node.items if isinstance(i, Const)]
            holds = holds != (turned != any(value is False for value in fixed))
            return any(self.allows(item, names, holds) for item in node.items)
        if isinstance(node, Call):
            node = node.func
        if isinstance(node, Name):
            for _, base, *_ in self.env.get(node.name, ()):
                if base[0] == "call" and base[1] == self.unit.id:
                    if type(base[2]) is int and self.allowing(base[2], names):
                        return holds
        return holds and bool(names.search(dotted(node) or ""))

    def allowing(self, number, names):
        called = self.unit.sites[number].func
        return any(names.search(".".join(map(str, (e[1][-1], *e[2])))) for e in called)

    def settings(self, node):
        """Whether a test is only about how the server is set up."""
        waiting, found = [node], False
        while waiting:
            node = waiting.pop()
            if isinstance(node, Name):
                if node.name in self.local:
                    return False
                found = True
            elif node is not None:
                waiting += children(node)
        return found

    def secret(self, value):
        """Whether this is a secret that only the server and its partner know."""
        for _, base, path, *_ in value:
            if base[0] != "name" or not SECRET.search(path[-1] if path else base[1]):
                continue
            if base[1] in SETTINGS if path else base[1].isupper():
                return True
        return False

    def _function(self, node):
        if node.name:
            self.define(node)
        else:
            self.value(node)

    def _decorated(self, node):
        item = node.item
        marks = [self.value(mark) for mark in node.decorators]
        if isinstance(item, Function):
            unit = self.define(item) if item.name else self.closure(item)
            unit.decorators = marks
        else:
            self.statement(item)

    def _class(self, node):
        name = node.name or f"class {node.line}"
        if node.name:
            self.set_name(node.name, self.kind(node, name))
        else:
            self.kind(node, name)

    def kind(self, node, name):
        path = self.builder.path
        found = self.builder.classes.get(name)
        if found is None:
            found = self.builder.classes[name] = Kind(name, node.line or 1)
        bases = [dotted(base) for base in node.bases]
        outer, self.owner = self.owner, (path, name)
        for item in node.body:
            marks, inner = [], item
            if isinstance(item, Decorated):
                marks, inner = [self.value(m) for m in item.decorators], item.item
            if isinstance(inner, Function) and inner.name:
                still = isinstance(item, Decorated) and "staticmethod" in map(
                    dotted, item.decorators
                )
                unit = self.closure(inner, None if still else self.owner, still)
                unit.decorators = marks
                unit.name = f"{name}.{inner.name}"
                found.methods.setdefault(inner.name, unit.id)
                self.builder.names.setdefault(unit.name, unit.id[1])
            elif isinstance(inner, Assign) and isinstance(inner.target, Name):
                if inner.target.name == "super":
                    bases.append(dotted(inner.value))
                    continue
                value = self.value(inner.value)
                if isinstance(inner.value, Typed):
                    found.types[inner.target.name] = self.types(inner.value.type)
                self.unit.effects.append(
                    (
                        frozenset((entry(("class", path, name)),)),
                        (inner.target.name,),
                        value,
                    )
                )
                for unit in (e[1][1] for e in value if e[1][0] == "unit"):
                    found.methods.setdefault(inner.target.name, unit)
            elif not isinstance(inner, Function):
                self.statement(inner)
        self.owner = outer
        found.bases = [base for base in bases if base]
        return frozenset((entry(("class", path, name)),))

    def maker(self, node, name):
        """An old class: function Store(db) { this.find = ... }, called with new."""
        if self.builder.language == "python" or not name or not name[0].isupper():
            return None
        if not any(
            isinstance(item, Assign)
            and isinstance(item.target, Attr)
            and isinstance(item.target.base, Name)
            and item.target.base.name == "this"
            for item in node.body
        ):
            return None
        kind = self.builder.path, name
        unit = self.closure(node, owner=kind)
        found = self.builder.classes.setdefault(name, Kind(name, node.line or 1))
        found.methods.setdefault("constructor", unit.id)
        return frozenset((entry(("class", *kind)),))

    def define(self, node):
        made = self.maker(node, node.name)
        if made:
            self.set_name(node.name, made)
            return self.sites[id(node)]
        known = self.sites.get(id(node))
        if known is None:
            known = self.closure(node)
            self.sites[id(node)] = known
            if self.unit.id[1] == 0:
                self.builder.names.setdefault(node.name, known.id[1])
        self.set_name(node.name, frozenset((entry(("unit", known.id)),)))
        return known

    def closure(self, node, owner=None, plain=False):
        builder = self.builder
        known = self.sites.get(id(node))
        if isinstance(known, Unit):
            return known
        unit = builder.unit(node.name or "", node.line)
        self.sites[id(node)] = unit
        unit.owner, unit.outer = owner, self.unit.id
        if isinstance(node.returns, Typed):
            unit.gives = tuple(self.types(node.returns.type))
        unit.plain = plain
        names = [str(name) for name, _ in node.parameters]
        if owner and builder.language != "python":
            names.insert(0, "this")
        elif node.receiver and node.receiver not in names:
            names.insert(0, node.receiver)
        unit.params = names
        for name, _ in node.parameters:
            if isinstance(name, Rest):
                unit.rest = names.index(name)
            elif isinstance(name, More):
                unit.more = names.index(name)
        for name, marks in builder.marks.get(id(node), {}).items():
            if name in names:
                unit.marks[names.index(name)] = [self.value(mark) for mark in marks]
        for name, default in node.parameters:
            number = names.index(name)
            if isinstance(default, Typed):
                kind = self.types(default.type)
                if kind:
                    unit.types[number] = kind
                default = default.value
            if default is None and name in builder.marks.get(id(node), {}):
                calls = [
                    m for m in builder.marks[id(node)][name] if isinstance(m, Call)
                ]
                unit.defaults[number] = union(*(self.value(call) for call in calls))
            elif default is not None:
                unit.defaults[number] = self.value(default)
        seen = self.surroundings[id(node)] = [{}, 0]
        self.sees(seen)
        scopes = ((self.unit, self.local, seen), *self.scopes)
        builder.waiting.append((unit, node, scopes))
        return unit

    def sees(self, seen):
        if self.unit.id[1] and self.env is not None:
            seen[:] = dict(self.env), self.builder.time

    @staticmethod
    def types(node):
        """The names of a written type."""
        items = node.items if isinstance(node, Either) else [node]
        return [name for name in map(dotted, items) if name]

    def _assign(self, node):
        if node.keeps:
            return
        value = None
        if isinstance(node.value, Function):
            value = self.maker(node.value, (dotted(node.target) or "").split(".")[-1])
        if value is None:
            value = self.value(node.value)
        self.title(node.value, (dotted(node.target) or "").rpartition(".")[2])
        self.store(node.target, value, node.value)
        self.state(node)
        self.prototype(node, value)
        if isinstance(node.value, Call):
            name = last_name(node.value)
            sure = self.builder.language == "python" and name in THROWS
            if (sure or REFUSES.search(name)) and self.env is not None:
                vouched = VERIFIES.search(name) and "construct" not in name
                if not vouched:
                    self.checked(node.value)

    def state(self, node):
        """const [name, setName] = useState(x): name is also what setName gets."""
        pair = node.target.items if isinstance(node.target, Group) else ()
        if len(pair) != 2 or not all(isinstance(one, Name) for one in pair):
            return
        made = dotted(node.value.func) if isinstance(node.value, Call) else None
        if (made or "").rpartition(".")[2] != "useState" or self.env is None:
            return
        name, setter = pair[0].name, pair[1].name
        self.builder.setters[self.unit.id, setter] = name
        later = frozenset((entry(("var", self.unit.id, f"{name}=")),))
        self.set_name(name, union(self.env[name], later))

    def sets(self, name, args):
        """setName(x) in the component or in a function inside it."""
        unit = self.unit
        if name not in self.local:
            unit = next((u for u, names, _ in self.scopes if name in names), None)
        state = self.builder.setters.get((unit.id, name)) if unit else None
        if state:
            value = frozenset(e for e in args[0][0] if e[1][0] != "unit")
            self.builder.note(unit, f"{state}=", known(value))

    def title(self, node, name):
        """The name of a function is that of what holds it, if it has none itself."""
        known = self.sites.get(id(node)) if isinstance(node, Function) else None
        if isinstance(known, Unit) and not known.name:
            known.name = name

    def prototype(self, node, value):
        """Store.prototype.find = function () {...}"""
        parts = (dotted(node.target) or "").split(".")
        if len(parts) != 3 or parts[1] != "prototype":
            return
        kind = self.builder.classes.get(parts[0])
        for one in value if kind else ():
            if one[1][0] == "unit":
                unit = self.builder.units[one[1][1][1]]
                kind.methods.setdefault(parts[2], unit.id)
                if unit.owner is None and "this" not in unit.params:
                    self.shift(unit, (self.builder.path, parts[0]))

    @staticmethod
    def shift(unit, kind):
        """Make a function a method, before its body is read."""
        unit.owner = kind
        unit.params.insert(0, "this")
        for table in (unit.defaults, unit.types, unit.marks):
            moved = {number + 1: value for number, value in table.items()}
            table.clear()
            table.update(moved)

    def _return(self, node):
        node.line = node.line or getattr(node.value, "line", None)
        value = self.value(node.value) if node.value is not None else NOTHING
        if isinstance(node.value, Call) and len(value) == 1:
            base = next(iter(value))[1]
            if base[:2] == ("call", self.unit.id):
                self.unit.sites[base[2]].last = True
        plain = all(e[1][0] == "const" for e in self.unit.returns)
        self.unit.returns = union(self.unit.returns, value)
        if value and plain:  # the first one that gives more than a fixed value
            self.unit.lines[self.unit.id] = node.line or self.unit.line
        if node.value is not None:
            last, said = value, node.value
            if isinstance(said, Results) and said.items:
                last = read(value, str(len(said.items) - 1))
                said = said.items[-1]
            always = next(iter(constants(last)), None) if len(last) == 1 else None
            if isinstance(always, bool):
                self.results[always].append(self.env)
            else:
                before = self.env
                for result in (True, False):
                    self.env = dict(before)
                    self.assume(said, result)
                    self.results[result].append(self.env)
                self.env = before
        own = self.unit.owner and self.unit.name.rpartition(".")[2] in ANSWERS
        if (self.unit.decorators or own) and value:
            # What a framework gets from a view is like an argument of a call.
            answer = node.value
            if isinstance(answer, Group) and len(answer.items) in (2, 3):
                value = self.value(answer.items[0])  # the text and its status
            self.site(node, NOTHING, [(value, False)], {}, kind="return")
        self.exits.append(self.env)
        self.env = None

    def _exit(self, node):
        if node.loop or node.label:
            self.leaving.append(self.env)
        else:
            self.thrown += 1
        self.env = None

    def _block(self, node):
        self.hoist(node.body)
        if not node.loop:
            if node.always or not node.body:
                before = len(self.leaving)
                self.statements(node.body)
                if node.leaves or node.label:
                    self.env = self.met(self.env, *self.leaving[before:])
                    del self.leaving[before:]
                return
        before, left, out = self.env, len(self.leaving), len(self.exits)
        thrown = self.thrown
        # Loops in loops in loops: what is read again is not read twice each time.
        for turn in range(2 if node.loop and not self.builder.looped else 1):
            self.builder.looped += turn
            self.statements(node.body)
            self.builder.looped -= turn
            if (
                node.loop
                and self.env
                and (self.thrown, len(self.exits)) > (thrown, out)
            ):
                # The loop refuses something. A check of every entry counts as a check.
                self.env = self.met(self.env, *self.leaving[left:])
                self.env = {**before, **self.env}
            else:
                self.env = self.met(before, self.env, *self.leaving[left:])
            if self.env is None:
                break
            before = self.env
        del self.leaving[left:]
        self.statements(node.orelse)

    def _branch(self, node):
        tests, ends = [self.test(item) for item in node.first], []
        self.value_of_tests(node.first)
        for number, path in enumerate(node.paths):
            start = dict(self.env)
            if number < len(tests) and len(node.paths) - len(tests) in (0, 1):
                self.env = dict(start)
                self.assume(tests[number], True)
                self.allow(tests[number], True)
                left = len(self.exits), self.thrown
                self.statements(path)
                signed = SIGNED + " "
                if self.env and signed in self.env and signed not in start:
                    if self.settings(tests[number]):  # if (!SKIP_CHECK) verify(...)
                        self.vouched()
                        inside, self.env = self.env, start
                        self.vouched()
                        start, self.env = self.env, inside
                if (len(self.exits), self.thrown) > left:
                    test = tests[number]  # if not LOCAL: refuse(url)
                    if self.switch(test) and not self.at_home(test):
                        start = self.believed(start, self.env)
                ends.append(self.env)
                self.env = start
                self.assume(tests[number], False)
                self.allow(tests[number], False)
            else:
                self.env = dict(start)
                self.statements(path)
                ends.append(self.env)
                self.env = start
                if number == len(node.paths) - 1 and node.complete:
                    self.env = None
                    break
        else:
            if node.complete and len(node.paths) == len(tests):
                self.env = None
        self.env = self.met(self.env, *ends)

    @staticmethod
    def believed(before, after):
        """Whoever runs the server can switch a check off. It counts all the same."""

        def bare(value):
            return {entry[:5] for entry in value}

        kept = dict(before)
        for name, value in before.items() if after else ():
            if name in after and bare(value) == bare(after[name]):
                kept[name] = after[name]
        return kept

    @staticmethod
    def test(node):
        while isinstance(node, Other) and len(node.items) == 1:
            node = node.items[0]
        return node

    def value_of_tests(self, nodes):
        for node in nodes:
            self.value(node)

    def _try(self, node):
        before = dict(self.env)
        self.statements(node.body)
        middle = self.met(before, self.env)
        self.statements(node.orelse)
        ends = [self.env]
        for handler in node.handlers:
            self.env = dict(middle)
            self.statements(handler)
            ends.append(self.env)
        after = self.met(*ends)
        self.env = after if after is not None else dict(middle)
        self.statements(node.last)
        if after is None:
            self.env = None

    def met(self, *paths):
        """What the variables can be where several ways come together."""
        paths = [path for path in paths if path is not None]
        if len(paths) < 2:
            return dict(paths[0]) if paths else None
        found = {}
        for name in dict.fromkeys(name for path in paths for name in path):
            everywhere = all(name in path for path in paths)
            if "(" in name and not everywhere:
                continue  # see repeated
            values = {id(p[name]): p[name] for p in paths if name in p}
            values = [*values.values()]
            if not everywhere and name not in self.local and name.isidentifier():
                values.append(
                    self.from_outside(name)
                )  # only one way has checked or set it
            found[name] = values[0] if len(values) == 1 else union(*values)
        return found

    def from_outside(self, name):
        """What a name from outside the function is before anything here changed it."""
        now, self.env = self.env, {}
        value = self.look(name)
        self.env = now
        return value

    # Tests

    def key(self, node):
        """(name, path) of a variable or a field of it, or None."""
        path, script = [], self.builder.language != "python"
        while isinstance(node, (Attr, Index)) or not script and isinstance(node, Call):
            if isinstance(node, Call):  # x.get("name")
                func, args = node.func, node.args
                if not isinstance(func, Attr) or func.name != "get" or node.named:
                    return None
                if len(args) != 1 or not isinstance(args[0], Const):
                    return None
                path.append(str(args[0].value))
                node = func
            elif isinstance(node, Index):
                if not isinstance(node.key, Const):
                    return None
                path.append(str(node.key.value))
            else:
                path.append(node.name)
            node = node.base
        if isinstance(node, Name) and len(path) < MAX_PATH:
            return node.name, tuple(reversed(path))
        return None

    def label(self, node, labels, depth=0):
        """From here on this variable, and what it was made from, has these labels."""
        node = self.bare(node)
        same = self.repeated(node)
        if same and self.env is not None and id(node) in self.sites:
            result = entry(("call", self.unit.id, self.sites[id(node)]))
            self.env[same] = cleaned(self.env.get(same, frozenset((result,))), labels)
            self.repeats.add(same)
            return
        found = self.key(node)
        if self.env is None:
            return
        script = self.builder.language != "python"
        if found is None:
            # if (ALLOWED.includes(x.trim())) says something about x.
            for source in self.origins(node, None) if script and depth < 3 else ():
                if self.key(source):
                    self.label(source, labels, depth + 1)
            return
        name, path = found
        if path and path[-1] in HOSTS and not isinstance(node, Call):
            # url.hostname was tested, so the address as a whole is known.
            self.label(
                node.base, labels - {"*"} | (HOSTED if "*" in labels else labels), depth
            )
        value = self.look(name)
        if path:
            inner = value
            for part in path:
                inner = read(inner, part)
            self.env[name] = put_path(value, path, cleaned(inner, labels))
            made = self.derived.get(name, ())
            if script or not any(last_name(one) in RESOLVES for one in made):
                return  # url.scheme says nothing about the rest of the address
            for source in made if depth < 3 else ():
                if not isinstance(source, Call):
                    self.label(source, labels, depth + 1)
            return
        self.env[name] = cleaned(value, labels)
        for source in self.derived.get(name, ()) if depth < 3 else ():
            self.label(source, labels, depth + 1)

    def keys(self, node):
        """Every variable or field that stands in a test."""
        found, waiting = set(), [node]
        while waiting:
            node = waiting.pop()
            if node is None:
                continue
            found.add(self.key(node))
            waiting += children(node)
        return found

    def empty(self, items, number, holds):
        """if x and not good(x): raise. Without x there is nothing to look at."""
        one = self.test(items[number])
        if holds or len(items) < 2:
            return False
        if isinstance(one, Compare) and one.operators == ["in"]:
            # if "to" in values and not good(values["to"])
            place = self.key(Index(base=one.items[1], key=one.items[0]))
            others = [i for n, i in enumerate(items) if n != number]
            return bool(place) and all(place in self.keys(item) for item in others)
        if not isinstance(one, Name):
            return False
        waiting, names = [n for i, n in enumerate(items) if i != number], set()
        while waiting:
            node = waiting.pop()
            if isinstance(node, Name):
                names.add(node.name)
            elif isinstance(node, Call) and isinstance(node.func, Name):
                waiting += [*node.args, *node.named.values()]
            elif node is not None:
                waiting += children(node)
        return names == {one.name}

    def assume(self, node, holds):
        """Learn from a test that it is true or false."""
        node = self.test(node)
        if self.env is None or node is None:
            return
        if self.builder.language in SCRIPTS:
            self.errors(node, holds)
        if isinstance(node, Not):
            self.assume(node.item, not holds)
        elif isinstance(node, Assign):
            self.assume(node.value, holds)
        elif isinstance(node, Logic) and node.operator in ("and", "or"):
            if (node.operator == "and") == holds:
                for item in node.items:
                    self.assume(item, holds)
            else:
                # One of them decides, and those before it did not.
                before, ends = self.env, []
                for number in range(len(node.items)):
                    if self.empty(node.items, number, holds):
                        continue
                    self.env = dict(before)
                    for item in node.items[:number]:
                        self.assume(item, not holds)
                    self.assume(node.items[number], holds)
                    ends.append(self.env)
                self.env = self.met(*ends)
        elif isinstance(node, Compare) and len(node.items) == 2:
            self.compared(node, holds)
            self.counts(node, holds)
        elif isinstance(node, Call):
            number = self.sites.get(id(node))
            if isinstance(node.func, Attr):
                self.accepted(node.func, holds)
            if dotted(node.func) in ("any", "all") and len(node.args) == 1:
                some = node.args[0]
                if isinstance(some, Listing) and (holds or node.func.name == "any"):
                    self.assume(some.items[-1], holds)
            if isinstance(node.func, Attr) and node.func.name in (
                "some",
                "every",
                "find",
            ):
                self.each(node, holds)
            if dotted(node.func) == "len" and len(node.args) == 1:
                inner = node.args[0]
                if not isinstance(inner, Name) or inner.name not in self.derived:
                    self.assume(inner, holds)
                elif not self.counted:  # n = len(n) would never end
                    self.counted = True
                    self.assume(inner, holds)
                    self.counted = False
            if number is None:
                return
            name = (dotted(node.func) or "").rpartition(".")[2]
            if holds and VERIFIES.search(name):
                self.vouched()
            for index, item in (*enumerate(node.args), *node.named.items()):
                for part in self.joined(item):
                    self.label(part, self.tested(number, index, holds))
                for key, inner in self.fields(item):
                    self.label(inner, self.tested(number, (index, key), holds))
            if isinstance(node.func, Attr):
                self.label(node.func.base, self.tested(number, -1, holds))
                if self.builder.language == "python" and node.func.name in FOLDERS:
                    if not self.key(node.func.base):
                        self.within_folder(node, *self.tested(number, -1, holds))
        elif isinstance(node, Attr) and node.name == "length":
            self.accepted(node, holds)
        elif isinstance(node, Attr) and node.name in HOSTS:
            if not holds:
                self.hosted(node)
        elif isinstance(node, Attr) and node.name in ADDRESSES:
            if holds == ADDRESSES[node.name]:
                self.hosted(node)
        elif isinstance(node, Attr) and self.builder.language in SCRIPTS:
            if not holds and self.key(node):
                self.label(node, frozenset(("*", "text")), 3)  # nothing is in it
        elif self.key(node) and isinstance(node, Name):
            if not holds:
                self.label(node, frozenset(("*",)), 3)  # nothing is in it
            if node.name in self.answers:
                answer = self.answers.pop(node.name)
                self.assume(answer, holds)
                self.answers[node.name] = answer
            for source in self.derived.get(node.name, ()):
                if isinstance(source, Call):
                    self.assume(source, holds)
                    number = self.sites.get(id(source))
                    if holds and number is not None and isinstance(source.func, Attr):
                        # const parts = x.match(PATTERN): the parts are as good as x.
                        place = {"match": -1, "exec": 0}.get(source.func.name)
                        if place is not None:
                            self.label(node, self.tested(number, place, True), 3)

    def each(self, node, holds):
        """[A, B].some((one) => one === url.origin): what it says about url."""
        test = node.args[0] if len(node.args) == 1 else None
        if not isinstance(test, Function) or len(test.parameters) != 1:
            return
        body, name = test.body, test.parameters[0][0]
        if len(body) != 1 or name in self.env:
            return
        given = getattr(body[0], "value", None) if type(body[0]) is Return else body[0]
        if given is None:
            return
        listed = read(self.value(node.func.base), EVERY)
        if self.visitors(listed):
            return
        self.env[name] = listed
        self.value(given)
        self.assume(given, holds)
        if self.env is not None:
            self.env.pop(name, None)

    def fields(self, node):
        """(name, value) of the variables in an object that is written in a call."""
        node = node.value if isinstance(node, Typed) else node
        for key, item in node.pairs if isinstance(node, Table) else ():
            if not isinstance(key, Const):
                continue
            if self.key(item):
                yield str(key.value), item
            for _, inner in self.fields(item):
                yield str(key.value), inner

    def hosted(self, node):
        """The host in an address is empty, or one that is known."""
        base = node.base
        if self.key(base):  # address = ip_address(entry[4][0]) stands before the test
            known = self.derived.get(base.name, ()) if isinstance(base, Name) else ()
            sources = [base, *known]
        else:
            sources = self.origins(base, None)
        for source in sources:
            # entry[4][0] was tested, and entry was made from the address.
            found = self.key(source)
            self.label(Name(name=found[0]) if found else source, HOSTED)

    def tested(self, number, index, holds):
        return frozenset((("test", self.unit.id, number, index, holds),))

    def compared(self, node, holds):
        operator, (left, right) = node.operators[0], node.items
        if operator in ("!=", "not in", "is not"):
            holds = not holds
        known = self.quiet(left), self.quiet(right)
        if operator in ("in", "not in"):
            if constants(known[0]) and not holds:
                if ".." in constants(known[0]):
                    self.label(right, frozenset(("path-traversal",)))
            elif holds and isinstance(right, Attr) and right.name == "parents":
                self.label(right.base, frozenset((BEGINS,)))
            elif holds and not constants(known[0]) and self.apart(*known):
                self.label(left, frozenset(("*",)))
                self.about_host(left)
        elif operator in ("==", "!=", "is", "is not"):
            for one, other in (known, known[::-1]) if holds else ():
                if self.secret(one) and any(e[1][0] != "const" for e in other):
                    self.vouched()
                    break
            for one, other_side, value in (
                (left, right, known[1]),
                (right, left, known[0]),
            ):
                self.type_of(self.test(one), value, holds)
                if isinstance(self.test(one), Call):
                    self.call_result(self.test(one), value, holds)
                    if holds:
                        self.in_folder(self.test(one), other_side)
                if holds and self.visitors(value):
                    continue  # the visitor chooses both sides
                if holds and isinstance(one, Attr) and one.name == "parent":
                    if value and self.apart(self.quiet(one), value):
                        self.label(one.base, frozenset(("path-traversal",)))
                if holds and (self.fixed(value) or self.apart(self.quiet(one), value)):
                    self.about_host(self.test(one))
                if holds and value and self.fixed(value):
                    self.label(self.test(one), frozenset(("*",)))
                elif holds and self.apart(self.quiet(one), value):
                    self.label(self.test(one), PLACES)

    def call_result(self, node, value, holds):
        """f(x) == true, and x.indexOf(y) === 0 or !== -1."""
        fixed = constants(value)
        one = next(iter(fixed), 1)  # len(x) == 1 says nothing: 1 is no True here
        if len(fixed) == 1 and (one is True or one in (False, None)):
            self.assume(node, holds == bool(one))

    def in_folder(self, node, folder):
        """commonpath([folder, place]) == folder: the place is in the folder."""
        if (dotted(node.func) or "").rpartition(".")[2] == "commonpath" and node.args:
            labels = self.tested(self.sites[id(node)], 0, True)
            items = [self.bare(item) for item in getattr(node.args[0], "items", ())]
            place = self.sign(self.bare(folder))
            others = [item for item in items if self.sign(item) != place]
            for item in others if place and len(others) < len(items) else ():
                self.label(item, labels)

    def sign(self, node):
        """What makes two mentions of a folder the same."""
        return node.value if isinstance(node, Const) else self.key(node)

    def type_of(self, node, value, holds):
        """typeof x === "string": then it is no object, and a number is harmless."""
        if not (holds and isinstance(node, Call) and dotted(node.func) == "typeof"):
            return
        labels = {"string": ("text",), "number": ("*",), "boolean": ("*",)}
        for one in constants(value):
            for item in node.args[:1]:
                self.label(item, frozenset(labels.get(one, ())))

    def about_host(self, node):
        """A test of a host, also inside f"{url.scheme}://{url.netloc}"."""
        for part in node.items if isinstance(node, Join) else (node,):
            part = self.bare(part)
            if isinstance(part, Attr) and part.name in HOSTS:
                self.hosted(part)

    @staticmethod
    def apart(value, others):
        """Whether a list does not come from what is looked for in it."""
        bases = {e[1] for e in value}
        return bool(others) and not any(e[1] in bases for e in others)

    def visitors(self, value):
        """request.args["host"] and request.args.get("host")"""
        for _, base, path, *_ in value:
            names = {*path}
            if base[0] == "name":
                names |= {*base[1].split(".")[1:]}
            if base[0] == "call" and base[1] == self.unit.id:
                for one in self.unit.sites[base[2]].func:
                    names |= {*one[2]}
                    if one[1][0] == "name":
                        names |= {*one[1][1].split(".")[1:]}
            if names & WRITES:
                return True
        return False

    def fixed(self, value):
        """Whether nothing in a value comes from a parameter or a call."""
        if self.builder.language != "python":
            return all(e[1][0] != "param" for e in value)
        return all(e[1][0] in ("const", "name", "class", "unit", "var") for e in value)

    def quiet(self, node):
        """The value of a part of a test. Its calls are known already."""
        return self.value(node)

    # Variables

    def look(self, name):
        if name in self.env:
            if name in self.ahead:
                self.sees(self.ahead.pop(name))
            return self.env[name]
        for unit, names, seen in self.scopes:
            if name in names and unit.id[1]:
                return self.builder.outer(unit, name, seen)
        return frozenset((entry(("name", name)),))

    def hashes(self, node):
        """Whether it is made by hashlib or hmac. Its update() keeps nothing."""
        made = self.derived.get(node.name, ()) if isinstance(node, Name) else ()
        names = [dotted(n.func) or "" for n in made if isinstance(n, Call)]
        return any(name.startswith(("hashlib.", "hmac.")) for name in names)

    def repeated(self, node):
        """request.args.get("next") as text. It gives the same each time."""
        if again := getattr(node, "again", None):
            return again
        if not isinstance(node, Call) or not isinstance(node.func, Attr):
            return None
        fixed = all(isinstance(item, Const) for item in node.args)
        found = self.key(node.func.base) if node.func.name == "get" else None
        if self.builder.language == "python" and len(node.args) == 1:
            if found and isinstance(node.args[0].value if fixed else None, str):
                return None  # it is the same as x["name"], see key
        if not found or not fixed or not node.args or node.named:
            return None
        return ".".join((found[0], *found[1], f"({node.args[0].value!r})"))

    def set_name(self, name, value, node=None):
        if self.env is None:
            return
        for same in self.repeats if self.repeats else ():
            if same.startswith(name + "."):
                self.env.pop(same, None)
        self.local.add(name)
        self.env[name] = value
        unit = self.unit
        if name in self.outward:
            unit = next((u for u, names, *_ in self.scopes if name in names), unit)
        self.builder.note(unit, name, known(value), node)

    def store(self, target, value, node=None):
        if self.repeats and (found := self.key(target)) and found[1]:
            for same in self.repeats:
                if same.startswith(found[0] + "."):
                    self.env.pop(same, None)
        if isinstance(target, Typed):
            target = target.value or target
        if isinstance(target, Name):
            name, old = target.name, None
            if self.unit.id[1] == 0 and is_exports(node):
                self.builder.itself.add(name)
            if self.env and name in self.unit.params:
                old = self.env.get(name + FIRST, self.env.get(name))
            self.set_name(name, value, target)
            self.derived[name] = self.origins(node, name)
            if old and self.uses(node, name):
                # url = url.strip(): what is learned about url counts for the old one.
                self.env[name + FIRST] = old
                self.derived[name].append(Name(name=name + FIRST))
            self.answers.pop(target.name, None)
            if isinstance(self.test(node), (Compare, Logic, Not)):
                self.answers[target.name] = self.test(node)
        elif isinstance(target, (Attr, Index)):
            self.set_field(target, value)
            if self.builder.language != "python":
                self.offer(target, value, node)
        elif isinstance(target, Group):
            pairs = (
                isinstance(node, Group)
                and len(node.items) == len(target.items)
                and not any(isinstance(i, Spread) for i in (*node.items, *target.items))
            )
            for number, item in enumerate(target.items):
                spread = isinstance(item, Spread)
                if self.builder.language == "python":
                    made = node
                else:
                    made = node.items[number] if pairs else None
                    if (
                        self.builder.language == "go"
                        and isinstance(node, Call)
                        and item is target.items[-1]
                    ):
                        made = node  # name, err := check(text) in Go
                self.store(
                    item.value if spread else item,
                    value if spread else read(value, str(number)),
                    made,
                )
        elif isinstance(target, Table):
            for key, item in target.pairs:
                if key is None:
                    self.store(item, value, node)
                    continue
                name = str(key.value) if isinstance(key, Const) else EVERY
                # What a test says about b in { b } = x is said about x.b, not x.
                part = (
                    Attr(base=node, name=name)
                    if node is not None and name != EVERY
                    else None
                )
                self.store(item, read(value, name), part)
        elif isinstance(target, Assign):
            self.store(target.target, union(value, self.value(target.value)), node)

    def uses(self, node, name):
        """Whether a call like name.strip() or f(name) makes the value."""
        waiting = [node]
        for _ in range(8):
            node = waiting.pop() if waiting else None
            if self.key(node) == (name, ()):
                return True
            if isinstance(node, Call):
                waiting += node.args[:1]
                if isinstance(node.func, Attr):
                    waiting.append(node.func.base)
        return False

    @staticmethod
    def bare(node):
        """The x of str(x), x.strip() and os.path.realpath(x)."""
        while isinstance(node, Call):
            name = (dotted(node.func) or "").rpartition(".")[2]
            if isinstance(node.func, Attr) and node.func.name in SAME:
                node = node.func.base
            elif name in WRAPS and len(node.args) == 1:
                node = node.args[0]
            elif node.args and CUTS.match(name):
                node = node.args[0]
            else:
                break
        return node

    def offer(self, target, value, node):
        """exports.x = y and module.exports = {...} make names for other files."""
        name = dotted(target) if isinstance(target, Attr) else None
        first, dot, rest = (name or "").partition(".")
        if dot and first in self.builder.itself:
            name = f"exports.{rest}"
        if name == "module.exports":
            pairs = [("default", value)]
            if isinstance(node, Table):
                pairs = [
                    (key.value, read(value, key.value))
                    for key, item in node.pairs
                    if isinstance(key, Const) and isinstance(key.value, str)
                ]
        elif name and name.startswith(("exports.", "module.exports.")):
            pairs = [(name.rpartition("exports.")[2], value)]
        else:
            return
        unit = self.builder.units[0]
        for name, some in pairs:
            units = [e[1][1][1] for e in some if e[1][0] == "unit" and not e[0]]
            if units:
                self.builder.names.setdefault(name, units[0])
            if len(units) < len(some):
                unit.vars[name] = union(unit.vars.get(name, NOTHING), some)

    def origins(self, node, name):
        """Variables that a value is made from, so that a test of it counts for them."""
        found, waiting = [], [node]
        while waiting and len(found) < 6:
            node = waiting.pop()
            if node is None or isinstance(node, (Function, Class, Table)):
                continue
            if self.key(node):
                if self.key(node)[0] != name:
                    found.append(node)
                continue
            if isinstance(node, Call):
                found.append(node)
                if self.builder.language != "python" and not self.keeps(node):
                    continue
                if isinstance(node.func, Attr):
                    waiting.append(node.func.base)
                waiting += node.args
            else:
                waiting += children(node)
        return found

    @staticmethod
    def keeps(node):
        """Whether the result of a call is still the same text, in another form."""
        name = node.func.name if isinstance(node.func, (Name, Attr)) else ""
        return name in SAME_TEXT

    def set_field(self, target, value):
        if isinstance(target, Index):
            key = self.index_key(target.key)
            self.value(target.key) if target.key is not None else None
        else:
            key = target.name
        base = self.value(target.base)
        if isinstance(target, Attr) or key != EVERY:
            self.site(target, base, [(value, False)], {}, kind="set", name=key)
        self.fill(target.base, (key,), value, base)

    def fill(self, node, path, value, base):
        """Something was put into an object."""
        if self.builder.language != "python":
            names = {path[0], node.name if isinstance(node, Attr) else ""}
            if names & BEHIND_HOST:
                return  # it does not change where an address leads
            if (dotted(node) or "").partition(".")[0] in PAGE - self.local:
                return  # location.href = x leaves the page, and location stays
        found = self.key(node)
        if found is not None and self.env is not None:
            name, inner = found
            self.env[name] = put_path(self.look(name), (*inner, *path), value)
            self.builder.note(self.unit, name, known(self.env[name]), node)
            if name not in self.local and self.builder.language != "python":
                # box.value = x in a function inside: the others see it as well.
                for unit, names, _ in self.scopes:
                    if name in names:
                        put = put_path(NOTHING, (*inner, *path), known(value))
                        self.builder.note(unit, name, put)
                        break
        if value and any(e[1][0] != "const" for e in base):
            self.unit.effects.append((base, path, value))

    # Values

    def value(self, node):
        if node is None or self.env is None:
            return NOTHING
        method = VALUES.get(type(node))
        if method is not None:
            return method(self, node)
        found = [self.value(item) for item in children(node)]
        if isinstance(node, Other) and not node.quiet:
            return flat(union(*found)) if found else NOTHING
        return NOTHING

    def _const(self, node):
        value = node.value
        if isinstance(value, bytes):
            value = value.decode("latin-1")
        if isinstance(value, str):
            value = value[:MAX_TEXT]
        elif not isinstance(value, (int, bool, type(None))):
            return NOTHING
        return frozenset((entry(("const", value)),))

    def _name(self, node):
        return self.look(node.name)

    def _yield(self, node):
        for item in node.items:
            value = {((EVERY, *e[0])[:MAX_PATH], *e[1:]) for e in self.value(item)}
            self.unit.returns = union(self.unit.returns, value)
            self.unit.lines.setdefault(self.unit.id, item.line or self.unit.line)
        return NOTHING

    def _attr(self, node):
        return self.part(node, self.value(node.base))

    def part(self, node, value):
        if self.builder.language == "python" and any(
            e[0][:1] == (NAMES,) for e in value
        ):
            # What stands behind values["name"] does not stand behind values.name.
            value = frozenset(e for e in value if e[0][:1] != (NAMES,))
        value = read(value, node.name)
        if self.builder.language == "python":
            safe = frozenset(("path-traversal",)) if self.last_part(node) else NOTHING
            return cleaned(value, safe)
        if dotted(node) == "module.exports":
            return NOTHING  # an empty object until the file fills it
        if node.name == "length":
            return NOTHING
        if node.name in ENCODED:
            return cleaned(value, frozenset(("xss",)))
        return value

    @staticmethod
    def last_part(node):
        """Path(x).name and path.stem hold no slash."""
        if node.name in ("stem", "suffix"):
            return True
        made = dotted(node.base.func) if isinstance(node.base, Call) else None
        return node.name == "name" and (made or "").endswith("Path")

    @staticmethod
    def index_key(node):
        if isinstance(node, Const) and isinstance(node.value, (str, int)):
            return str(node.value)
        return EVERY

    def _index(self, node):
        if (dotted(node.base) or "").rpartition(".")[2] == "Annotated":
            return self.annotated(node)
        key = self.value(node.key) if node.key is not None else NOTHING
        name, base = self.index_key(node.key), self.value(node.base)
        if name == EVERY and 0 < len(key) <= 8 and len(constants(key)) == len(key):
            # One of a few written names: handlers[isNew ? "create" : "update"]
            return union(*(read(base, str(one)) for one in constants(key)))
        if node.key is None and self.builder.language == "python":
            name = KEYS
        return read(base, name)

    def annotated(self, node):
        """Annotated[Kind, Depends(x)]: what makes the value, and its type."""
        items = node.key.items if isinstance(node.key, Group) else [node.key]
        names = self.types(items[0]) if items else []
        found = [frozenset(entry(("name", name + "()")) for name in names)]
        found += [self.value(item) for item in items[1:] if isinstance(item, Call)]
        return union(*found)

    def _group(self, node):
        found, sure, number = set(), True, 0
        for item in node.items:
            if isinstance(item, Spread):
                value, sure = self.value(item.value), False
                if number:
                    # ["ls", *more]: what more holds never comes first.
                    value = read(value, EVERY)
                    key = f"+{min(number, 19)}"
                    value = {((key, *e[0])[:MAX_PATH], *e[1:]) for e in value}
                elif any(e[0][:1] == ("0",) for e in value):
                    number = 1  # a list that is written out holds one at least
                found |= value
                continue
            key = f"{number}" if sure else f"+{number}" if number else EVERY
            key = key if number < 20 else EVERY
            number += 1
            found |= {((key, *e[0])[:MAX_PATH], *e[1:]) for e in self.value(item)}
        return union(found)

    def _table(self, node):
        found = NOTHING
        for key, item in node.pairs:
            if isinstance(item, Spread):
                item = item.value
                key = None
            value = self.value(item)
            if key is None or isinstance(key, Other) and not key.items:
                own = {e if e[0] else (*e[:5], e[5] | {FIELDS}) for e in value}
                found = union(found, own)
                continue
            name = self.index_key(key)
            if name == EVERY:
                self.value(key)
            self.title(item, name)
            found = put(found, name, value)
        return found

    def _either(self, node):
        return union(*(self.value(item) for item in node.items if not self.other(item)))

    def other(self, node):
        if isinstance(node, Other):
            self.value(node)
            return True
        return False

    def _logic(self, node):
        values, before = [], self.env
        self.env = dict(before)
        for number, item in enumerate(node.items):
            values.append(self.value(item))
            if number < len(node.items) - 1 and node.operator != "??":
                self.assume(item, node.operator == "and")
        self.env = before
        if node.operator == "and":
            return values[-1]
        return union(*values)

    def _choice(self, node):
        self.value(node.test)
        before, values = self.env, []
        for item, holds in ((node.yes, True), (node.no, False)):
            self.env = dict(before)
            self.assume(node.test, holds)
            value = self.value(item)
            if holds and isinstance(item, Call) and isinstance(node.test, Call):
                # LIST.includes(f(x)) ? f(x) : "other"
                for index, given in enumerate(node.test.args):
                    number = self.sites.get(id(node.test))
                    if number is not None and same(given, item):
                        value = cleaned(value, self.tested(number, index, True))
            values.append(value)
        self.env = before
        return union(*values)

    def _not(self, node):
        self.value(node.item)
        return NOTHING

    def _compare(self, node):
        for item in node.items:
            self.value(item)
        return NOTHING

    def _join(self, node):
        values = [self.value(item) for item in node.items]
        if node.operator in ("+", "text"):
            if node.operator == "+" and any(e[0] for v in values for e in v):
                return union(values[0], *(self.after(v) for v in values[1:]))
            return join(values)
        if node.operator == "%":
            return self.percent(node, values)
        if node.operator == "/":
            lead = [frozenset((entry(("const", "/")),))]
            return join([values[0], *lead, *values[1:]])
        return NOTHING

    @staticmethod
    def after(value):
        """The entries of a list that stand behind those of another list."""
        return frozenset((("after", *e[0][1:]), *e[1:]) for e in value)

    @staticmethod
    def percent(node, values):
        """ "a %s b" % (x, y): the text up to the first mark stands in front."""
        texts = [t for t in constants(values[0]) if isinstance(t, str)]
        lead = texts[0].partition("%")[0] if len(texts) == 1 else UNKNOWN
        found = {
            ((), base, path, False, (lead if number < 1 else lead + UNKNOWN), clean)
            for at, base, path, _, _, clean in values[1]
            for number in [int(at[0]) if at and at[0].isdigit() else 0]
            if base[0] not in ("const", "unit", "class")
        }
        return union(found, flat(values[0]))

    def _typed(self, node):
        value = self.value(node.value)
        if value:
            return value
        names = self.types(node.type) if node.type is not None else []
        return frozenset(entry(("name", name + "()")) for name in names)

    def _spread(self, node):
        return self.value(node.value)

    def _listing(self, node):
        before = dict(self.env)
        for item in node.body:
            self.statement(item)
            if isinstance(item, (Compare, Not, Logic, Call)):
                self.assume(item, True)
        found = [self.value(item) for item in node.items]
        self.env = before
        return put(NOTHING, EVERY, union(*found)) if found else NOTHING

    def _lambda(self, node):
        return frozenset((entry(("unit", self.closure(node).id)),))

    def _kind(self, node):
        return self.kind(node, node.name or f"class {node.line}")

    def _wrapped(self, node):
        if isinstance(node.item, Function):
            unit = self.closure(node.item)
            unit.decorators = [self.value(mark) for mark in node.decorators]
            return frozenset((entry(("unit", unit.id)),))
        return self.value(node.item)

    def _set(self, node):
        value = self.value(node.value)
        self.store(node.target, value, node.value)
        return value

    def _adjust(self, node):
        old = self.value(node.target)
        if node.operator != "+":
            self.value(node.value)
            return old if node.after else NOTHING
        new = self.value(node.value)
        lists = any(e[0] for e in (*old, *new))
        value = union(old, new) if lists else join([old, new])
        self.store(node.target, value, node.value)
        return value

    def _element(self, node):
        """A tag. A component is a function that gets the attributes as one object."""
        given, component = NOTHING, isinstance(node.tag, (Name, Attr))
        for name, item in node.pairs:
            value = self.value(item)
            if isinstance(item, Spread):
                given = union(given, value)
                continue
            given = put(given, name or "children", value)
            if name and not (name == "srcDoc" and self.boxed(node)):
                base = frozenset((entry(("name", "<>")),))
                self.site(node, base, [(value, False)], {}, kind="set", name=name)
        if component:
            self.site(node, self.value(node.tag), [(given, False)], {}, kind="element")
        return NOTHING

    @staticmethod
    def boxed(node):
        """<iframe sandbox="..."> cannot reach the page, unless it may do both."""
        for name, item in node.pairs:
            if name == "sandbox":
                rights = str(item.value) if isinstance(item, Const) else ""
                return not ("allow-scripts" in rights and "allow-same-origin" in rights)
        return False

    def _pattern(self, node):
        return frozenset((entry(("pattern", node.text)),))

    def _tagged(self, node):
        func = self.value(node.tag)
        text = node.text
        items = text.items if isinstance(text, Join) else []
        args = [(self.value(i), False) for i in items if not isinstance(i, Const)]
        return self.site(node, func, args, {}, kind="tag")

    def _call(self, node):
        inner = node.func.base if isinstance(node.func, Attr) else None
        if (
            isinstance(inner, Call)
            and node.func.name in ("unescape", "striptags")
            and (dotted(inner.func) or "").endswith("Markup")
            and len(inner.args) == 1
        ):
            return self.value(inner.args[0])  # plain text again
        before = None
        if isinstance(node.func, Attr):
            # Only once, or a long a().b().c() would take twice the time at each dot.
            before = self.value(node.func.base)
            func = self.part(node.func, before)
            if node.func.name in TEXTUAL and self.builder.language in SCRIPTS:
                if not node.func.maybe:
                    self.label(node.func.base, frozenset(("text",)))
        else:
            func = self.value(node.func)
        if isinstance(node.func, Name) and node.func.name == "RegExp":
            if text := written_pattern(node.args):
                base = "pattern", text
                if UNKNOWN in text:  # with the call, which says what is put in
                    made = [(self.value(item), False) for item in node.args[:1]]
                    base += next(iter(self.site(node, func, made, {})))[1][1:]
                return frozenset((entry(base),))
        args, named = [], {}
        for item in node.args:
            if isinstance(item, Pairs):
                known = named.get(NAMES, NOTHING)
                named[NAMES] = union(known, self.value(item.value))
                continue
            spread = isinstance(item, Spread)
            args.append((self.value(item), spread))
        for name, item in node.named.items():
            named[name] = self.value(item)
        if self.builder.setters and args and isinstance(node.func, Name):
            self.sets(node.func.name, args)
        aims = node.targets if isinstance(node, Aimed) else ()
        result = self.site(node, func, args, named, aims, before=before)
        if isinstance(node, Awaited):
            self.unit.sites[next(iter(result))[1][2]].awaited = True
        self.handed(node, args, result)
        if self.builder.language in SCRIPTS:
            self.watched(node, args)
        if REFUSES.match((dotted(node.func) or "").rpartition(".")[2]):
            self.returned(node, next(iter(result), None))
        if self.repeats and (same := self.repeated(node)) in self.env:
            return self.env[same]
        python = self.builder.language == "python"
        if (
            isinstance(node.func, Attr)
            and node.func.name in FILLS
            and not (
                python
                and node.func.name == "update"
                and not args
                and {*named} == {NAMES}
            )
            and not self.hashes(node.func.base)
            and not (python and self.stores(node, args))
        ):
            put = args[1:] if node.func.name in KEYED and len(args) > 1 else args
            values = [v for v, _ in put] + [*named.values()]
            if node.func.name == "update" and python:
                for name, value in named.items():
                    if name != NAMES:
                        self.fill(node.func.base, (name,), value, before)
                rows = defaultdict(set)  # {field: entries}
                for one in union(*(v for v, _ in args), named.get(NAMES, NOTHING)):
                    if one[0]:
                        rows[one[0][0]].add((one[0][1:], *one[1:]))
                    else:
                        rows[NAMES].add(one)
                for name, value in rows.items():
                    self.fill(node.func.base, (name,), frozenset(value), before)
                return result
            if node.func.name in ("extend", "update"):
                values = [read(v, EVERY) for v in values]
            value = union(*values) if values else NOTHING
            if value:
                place = self.next(node, before)
                self.fill(node.func.base, (place,), value, before)
        return result

    @staticmethod
    def stores(node, args):
        """db.insert("rows", row) and db.update("rows", row) in Python: no list and no
        dictionary takes that, so the object stays as it was."""
        name = node.func.name
        if any(spread for _, spread in args) or name in ("add", "set", "setdefault"):
            return False  # cache.set(key, value, 60) and headers.add(name, value) fill
        if name == "insert" and len(args) != 2:
            return True
        if name in ("insert", "update") and len(args) > 1:  # names.update(some, others)
            texts = constants(args[0][0])
            return bool(texts) and all(isinstance(text, str) for text in texts)
        return len(args) > 1

    def next(self, node, base):
        """The place that parts.append(x) fills, if the list was written here."""
        if node.func.name not in ("append", "push", "extend"):
            return EVERY
        if id(node) not in self.nexts:
            places = [int(e[0][0]) for e in base if e[0] and e[0][0].isdecimal()]
            self.nexts[id(node)] = str(max(places) + 1) if places else EVERY
        return self.nexts[id(node)]

    def watched(self, node, args):
        """Where middleware goes on, and where it asks for the errors of a check."""
        name, params = dotted(node.func) or "", self.unit.params
        last = name.rpartition(".")[2]
        if last in (RESULT, "getValidationResult", *ERRORS):
            self.unit.valid |= {ASKED}
        elif self.env is not None:
            if len(params) > 2 and name == params[-1] and not node.args:
                self.passing.append(dict(self.env))
            if VALID in self.env:
                self.unit.valid |= {INSIDE}
            elif not NOTES.match(name):
                self.unit.valid |= {
                    ("loose", *path[:2])
                    for value, _ in args
                    for _, base, path, *_ in value
                    if base[0] == "param" and len(path) > 1
                }

    def returned(self, node, result):
        """const row = findRow(id) ends here, too, if the function refuses the id."""
        if self.env is None or result is None:
            return
        for index, item in enumerate(node.args):
            if self.key(item):
                label = "done", self.unit.id, result[1][2], index
                self.label(item, frozenset((label,)))

    def handed(self, node, args, result):
        """fill(box, x): what the function puts into a list or an object made here."""
        for index, item in enumerate(node.args[: MAX_HANDED if result else 0]):
            known = self.env.get(item.name) if isinstance(item, Name) else None
            if known is None or known and not any(e[0] for e in known):
                continue
            if all(e[1][0] == "const" for v, _ in args for e in v):
                continue
            base = "put", self.unit.id, next(iter(result))[1][2], index
            self.env[item.name] = union(known, frozenset((entry(base),)))
            self.builder.note(self.unit, item.name, self.env[item.name])

    def site(
        self, node, func, args, named, aims=(), kind="call", name=None, before=None
    ):
        """Note a call and return its result. The same call is noted once."""
        unit = self.unit
        number = self.sites.get((id(node), name) if kind == "set" else id(node))
        if name is not None:
            func = read(func, name)
        if number is None:
            if len(unit.sites) >= MAX_CALLS:
                self.builder.cut = True
                return NOTHING
            number = len(unit.sites)
            key = (id(node), name) if kind == "set" else id(node)
            self.sites[key] = number
            line, column = node.line or unit.line, node.column or 1
            method = node.func.name if before is not None else None
            unit.sites.append(
                Site(line, column, func, args, named, aims, kind, before, method)
            )
            unit.sites[number].allowed = tuple(
                rule for rule in ALLOWS if ALLOWED + rule in (self.env or ())
            )
        else:
            known, unit.again = unit.sites[number], True
            known.func = union(known.func, func)
            if before is not None:
                known.before = union(known.before or NOTHING, before)
            for index, (value, _) in enumerate(args[: len(known.args)]):
                known.args[index] = (
                    union(known.args[index][0], value),
                    known.args[index][1],
                )
            for key, value in named.items():
                known.named[key] = union(known.named.get(key, NOTHING), value)
        return frozenset((entry(("call", unit.id, number)),))


def same(one, other):
    """Whether two expressions are written alike."""
    if type(one) is not type(other):
        return False
    if isinstance(one, Name):
        return one.name == other.name
    if isinstance(one, Const):
        return one.value == other.value
    if isinstance(one, Attr):
        return one.name == other.name and same(one.base, other.base)
    if isinstance(one, Index):
        return same(one.base, other.base) and same(one.key, other.key)
    if isinstance(one, Call):
        return (
            same(one.func, other.func)
            and len(one.args) == len(other.args)
            and all(map(same, one.args, other.args))
        )
    return (
        isinstance(one, Other)
        and [*map(len, (one.items, other.items))] == [1, 1]
        and same(one.items[0], other.items[0])
    )


def _nothing(self, node):
    return None


def _export(self, node):
    if node.value is None:
        return
    if isinstance(node.value, (Function, Class, Decorated)):
        value = self.value(node.value)
    else:
        value = self.value(node.value)
    unit = self.unit
    unit.vars[node.name] = union(unit.vars.get(node.name, NOTHING), value)
    for e in value:
        if e[1][0] == "unit" and node.name:
            self.builder.names.setdefault(node.name, e[1][1][1])


STATEMENTS = {
    Function: Body._function,
    Decorated: Body._decorated,
    Class: Body._class,
    Assign: Body._assign,
    Return: Body._return,
    Exit: Body._exit,
    Block: Body._block,
    Branch: Body._branch,
    Try: Body._try,
    Import: _nothing,
    Outward: _nothing,
    Export: _export,
    Yield: Body._yield,
}
VALUES = {
    Const: Body._const,
    Name: Body._name,
    Attr: Body._attr,
    Index: Body._index,
    Group: Body._group,
    Results: Body._group,
    Table: Body._table,
    Either: Body._either,
    Logic: Body._logic,
    Choice: Body._choice,
    Not: Body._not,
    Compare: Body._compare,
    Join: Body._join,
    Typed: Body._typed,
    Spread: Body._spread,
    Listing: Body._listing,
    Pattern: Body._pattern,
    Function: Body._lambda,
    Class: Body._kind,
    Decorated: Body._wrapped,
    Assign: Body._set,
    Adjust: Body._adjust,
    Element: Body._element,
    Tagged: Body._tagged,
    Call: Body._call,
    Aimed: Body._call,
    Awaited: Body._call,
    Yield: Body._yield,
}


def build(path, code):
    """The Units of one file. Everything in them can be copied by pickle."""
    LEFT_OUT.clear()
    found = Builder(path, code.language, code.marks).build(code.body)
    found.cut = found.cut or bool(LEFT_OUT)
    return found
