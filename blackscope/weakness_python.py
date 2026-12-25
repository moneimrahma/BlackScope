"""What the input-flow engine has to work out for Python: patterns, counters, clients."""

import re

from .weakness_units import (
    AHEAD,
    BEGINS,
    EVERY,
    HANDLED,
    HOSTED,
    KEYS,
    LATER,
    LISTED,
    MAX_TEXT,
    NAMES,
    NO_DOTS,
    NOTHING,
    OPAQUE,
    PLACES,
    UNSURE,
    WORKED_OUT,
    doubted,
    entry,
    more_than_dots,
    own_path,
    read,
)

EVERYTHING = frozenset(("*",))
FILES = frozenset(("path-traversal",))
# Types that a visitor can send, and what a request or a library can be.
SENT = frozenset(
    "str bytes bytearray list dict tuple set object Mapping MutableMapping Sequence "
    "Iterable Iterator Any AnyStr Collection Container Hashable IOBase".split()
)
BOXES = frozenset("list dict tuple set Mapping MutableMapping".split())
# What answers to get(x) in another way than a table of the project.
OUTSIDE = re.compile(
    r"(?i)^(?:requests|httpx|aiohttp|urllib3)\b|session|client|cache|redis"
)
CLEANS = re.compile(r"(?i)clean|saniti|bleach|escap")
PLAIN = frozenset(
    ("ssrf", "open-redirect", "xss", "sql-injection", "command-injection")
)
# Characters that can do harm in a path, an address, a command or markup.
RISKY = re.compile(r"\\[SDW]|[/<>'\"`;:@&|$(){}\\]|\s")
SET = re.compile(r"\[\^((?:[^\]\\]|\\.)+)\][+*]?")
SLASHED = re.compile(r"\[(?!\^)[^\]]*/[^\]]*\][+*]?")
CHOICE = re.compile(r"\[(?!\^)(?:[^\]\\]|\\.)*\][+*]?")
SEGMENT = frozenset(("segment",))  # no slash, but it can be two dots


# Names of functions that check a value, and of those that give it back clean.
FINDS = re.compile(
    r"(?i)_*(?!\w*(?:request|url|http|respon|page|content|input|param|header|json|form(?!at)|"
    r"body|text|file|data$))(?:(?:get|load|query|select)_\w+|(?:find|fetch|lookup|exist|"
    r"first|scalar|one_or|has_)\w*)$"
)
# Functions that only ask whether a file is there.
THERE = frozenset(
    "Path fspath str isinstance exists isfile isdir is_file is_dir access".split()
)
GIVES_CLEAN = re.compile(
    r"(?i)^_*(?:sanit|escap|quot|clean|safe(?!_load|_dump|_eval|_exec|string|text)|"
    r"secure|neutral|purif|bleach|strip_(?:tags|html))"
)
# The questions about such a function, which are settled once its work is undone.
ESCAPED = re.compile(rf"(?:{UNSURE}|{OPAQUE})_*(?i:escap|quot)")


def constants(value):
    return [i[1][1] for i in value if i[1][0] == "const" and not i[0]]


def written(args, number):
    """Whether only texts of the program stand in this argument."""
    return len(args) > number and all(e[1][0] == "const" for e in args[number][0])


def replaced(number):
    """re.sub("[^a-z]", "", x): only what the pattern lists stays."""

    def give(flow, unit, site, receiver, args, named):
        if number:
            patterns = constants(args[0][0]) if args else []
        if not number or not patterns:
            patterns = compiled(flow, unit, site, number, 0)
        labels = NOTHING
        patterns = [str(pattern) for pattern in patterns]
        listed = SET.fullmatch(patterns[0]) if len(patterns) == 1 else None
        if listed:
            kept = re.sub(r"\\([-.\[\]_])", r"\1", listed[1].replace("\\w", "a"))
            if not RISKY.search(kept):
                labels = PLAIN if "." in kept else EVERYTHING
        new = constants(args[number][0]) if len(args) > number else []
        if len(patterns) == 1 and new and CHOICE.fullmatch(patterns[0]):
            texts = "".join(map(str, new))
            labels |= {f"no {q}" for q in "\"'`" if q in patterns[0] and q not in texts}
        if len(patterns) == 1 and SLASHED.fullmatch(str(patterns[0])):
            if new and not any("/" in str(text) for text in new):
                labels = SEGMENT
        if len(args) > number + 2 or "count" in named or not written(args, number):
            labels = NOTHING  # some stay, or a visitor puts them back
        result = {}
        flow.through(unit, site, "sub", None, args[number:], named, labels, result)
        return result

    return give


def rejoined(flow, unit, site, receiver, args, named):
    """urlunsplit([scheme, host, ...]) with a host that is written there.

    With an empty scheme and host a request goes nowhere. A browser still follows such
    an address to another host, because the path itself can be //evil.example.
    """
    value = args[0][0] if args else {}
    free = [e for e in value if e[1][0] in ("input", "param")]
    texts = []
    for number in ("0", "1"):
        texts.append({e[1][1] for e in value if e[0] == (number,) and is_text(e)})
        if not texts[-1] or any(
            e[0][:1] in ((number,), ("*",)) or not e[0] and ("not", number) not in e[5]
            for e in free
        ):
            return None
    if "" not in texts[1]:
        labels = frozenset(("ssrf", "open-redirect"))
    elif texts == [{""}, {""}]:
        labels = frozenset(("ssrf",))
    else:
        return None
    result, name = {}, "urllib.parse.urlunsplit"
    flow.through(unit, site, name, None, args, named, labels, result)
    return result


def is_text(e):
    return e[1][0] == "const" and isinstance(e[1][1], str)


def joined(flow, unit, site, receiver, args, named):
    """safe_join(folder, name) looks at the name only, not at the folder."""
    result = {}
    labels = frozenset(("path-traversal",))
    flow.through(unit, site, "os.path.join", None, args[:1], {}, frozenset(), result)
    flow.through(unit, site, "os.path.join", None, args[1:], named, labels, result)
    return result


def swapped(flow, unit, site, receiver, args, named):
    """name.replace("/", "_") leaves one part of a path."""
    texts = [constants(value) for value, _ in args[:2]]
    if len(texts) < 2 or any(len(some) != 1 for some in texts):
        return None
    if len(args) > 2 or "count" in named or not written(args, 1):
        return None  # some stay, or a visitor puts them back
    (old,), (new,) = texts
    if not isinstance(old, str) or not isinstance(new, str):
        return None
    if old in ("'", '"', "`") and new == old * 2:
        labels = frozenset(("sql-injection",))
    elif old in new:
        return None
    else:
        labels = {"/": SEGMENT, "..": frozenset(("path-traversal",))}.get(old)
    if labels is None:
        return None
    result = {}
    flow.through(unit, site, "?.replace", receiver, args, named, labels, result)
    return result


def compiled(flow, unit, site, number, depth):
    """The texts of the pattern object, made by re.compile."""
    found = []
    value = site.args[0][0] if number and site.args else flow.object(site)
    for one in flow.compiled(unit, value, depth):
        found += constants(one)
    return found


def strict(text):
    """Whether a pattern for a whole text lets only harmless characters through."""
    if not isinstance(text, str):
        return False
    body = re.sub(r"\{\d+(?:,\d*)?\}|\(\?[:=!P][^)]*?>?|[()]", "", text)
    body = re.sub(r"\\.|\[[^\]]*\]|\|", lambda m: m[0].strip("|"), body)
    body = body.replace("\\.", "").replace("\\-", "").replace("\\w", "a")
    body = body.replace("\\d", "0").removeprefix("^").removeprefix("\\A")
    body = body.removesuffix("$").removesuffix("\\Z").removesuffix("\\z")
    outside = re.sub(r"\[[^\]]*\]", "", body)
    return "[^" not in body and "." not in outside and not RISKY.search(body)


def paths(texts, begins):
    """re.match("/[a-z]", x): x is a path of the same site."""
    texts = [str(text) for text in texts]
    if not texts or not begins and not all(t.startswith(("^", "\\A")) for t in texts):
        return NOTHING
    ways = [own_path(t.removeprefix("^").removeprefix("\\A")) for t in texts]
    return frozenset.intersection(*ways)


FIRST_DOT = re.compile(r"(?:\^|\\A|\(|\?:|\?P<\w+>)*\[[^\]]*\.")
WITHOUT = re.compile(r"\[\^(?:[^\]\\]|\\.)*/(?:[^\]\\]|\\.)*\][+*]?")  # [^/]+
PARENTHESES = re.compile(r"\([^()]*\)|\[[^\]]*\]")


def matched(number, whole, begins=True):
    """re.fullmatch("[a-z]+", x), re.match with $ at the end, re.search with ^ too."""

    def prove(flow, unit, site, argument, holds, depth):
        if argument != number or not holds:
            return NOTHING
        if number:
            texts = constants(flow.solve(unit, site.args[0][0], depth + 1))
        if not number or not texts:
            texts = compiled(flow, unit, site, number, depth + 1)
        return shown(texts, whole, begins)

    return prove


def shown(texts, whole=False, begins=False):
    """The rules for which a text is safe that fits one of these patterns."""
    texts = [t for t in texts if isinstance(t, str)]
    if any(len(text) >= MAX_TEXT for text in texts):
        return NOTHING  # its end is cut off
    ends = whole or all(t.endswith(("$", "\\Z", "\\z")) for t in texts)
    ends = ends and (begins or all(t.startswith(("^", "\\A")) for t in texts))
    if not whole and any("|" in PARENTHESES.sub("", t) for t in texts):
        return NOTHING  # each side has only one of the two ends
    if not texts or not ends or not all(map(strict, texts)):
        return paths(texts, begins)
    # ".." fits [a-z.]+, but not [a-z][a-z.]+.
    dots = any(
        FIRST_DOT.match(text)
        and not more_than_dots(re.sub(r"^\^|^\\A|\$$|\\Z$", "", text))
        for text in texts
    )
    return PLAIN | {"code-injection"} if dots else EVERYTHING


def groups(text):
    """[(name or None, pattern)] for the groups of a pattern, in their order."""
    found, opened, listed, at = [], [], False, 0
    while at < len(text):
        sign = text[at]
        if sign == "\\":
            at += 1
        elif listed:
            listed = sign != "]" or at == listed
        elif sign == "[":
            listed = at + (2 if text[at + 1 : at + 2] == "^" else 1)
        elif sign == "(":
            name = re.compile(r"\?P<(\w+)>").match(text, at + 1)
            if text[at + 1 : at + 2] == "?" and not name:
                opened.append(None)
            else:
                opened.append((len(found), name.end() if name else at + 1))
                found.append((name and name[1], ""))
        elif sign == ")" and opened and (one := opened.pop()):
            found[one[0]] = found[one[0]][0], text[one[1] : at]
        at += 1
    return found


def cut(number, listed=False):
    """re.match("([0-9]+)/(.*)", x): each group has the characters its pattern allows."""

    def give(flow, unit, site, receiver, args, named):
        patterns = constants(args[0][0]) if number and args else []
        if not number or not patterns:
            patterns = compiled(flow, unit, site, number, 0)
        if len(patterns) != 1 or not isinstance(patterns[0], str):
            return None
        long = len(patterns[0]) >= MAX_TEXT  # its end is cut off, so nothing is known
        some = [] if long else groups(patterns[0])
        if len(args) <= number or listed and not some and not long:
            return None
        result = {}
        for item, trail in args[number][0].items():
            at, base, path, _, _, clean = item
            if at or base[0] not in ("input", "param"):
                continue
            if long:
                result[(EVERY,), base, path, False, "", clean] = trail
            elif not listed:
                result[("0",), base, path, False, "", clean] = trail
            for place, (name, pattern) in enumerate(some, not listed):
                labels = shown([pattern], True, True)
                if WITHOUT.fullmatch(pattern):
                    labels = SEGMENT
                for key in {str(place), name or str(place)}:
                    where = (key,) if not listed else (EVERY, key)[: len(some)]
                    result[where, base, path, False, "", clean | labels] = trail
        return result or None

    return give


def grouped(flow, unit, site, receiver, args, named):
    """match.group(1), match.group("name")"""
    value = flow.solve(unit, flow.object(site))
    if not any(e[0] for e in value):
        return None
    keys = constants(args[0][0]) if args else [0]
    if len(args) > 1 or not keys:
        return None
    found = {}
    for key in keys:
        for item, trail in value.items():
            for one in read(frozenset((item,)), str(key)):
                found[one] = trail
    return found


def rendered(flow, unit, site, receiver, args, named):
    """markdown(x, extensions=[CleanExtension()]): one of them takes out what can run."""
    listed = [e for value in named.values() for e in flow.inside(value)]
    names = {str(e[1][-1]).rpartition(".")[2] for e in listed if not e[0]}
    labels = frozenset(("xss",)) if any(map(CLEANS.search, names)) else NOTHING
    result = {}
    flow.through(unit, site, "markdown", None, args[:1], {}, labels, result)
    return result


def described(flow, unit, site):
    """Field(pattern="^[a-z]+$"): the framework refuses everything else."""
    for name in ("pattern", "regex"):
        if name in site.named:
            texts = constants(flow.solve(unit, site.named[name], 1))
            return shown([t for t in texts if t is not None])
    return NOTHING


PROMISES = {
    **{
        f"pydantic.{name}": described
        for name in ("Field", "constr", "StringConstraints")
    },
    "pydantic.fields.Field": described,
    "sqlmodel.Field": described,
    **{
        f"fastapi.{name}": described
        for name in ("Query", "Path", "Body", "Form", "Header", "Cookie")
    },
}


def counted(flow, unit, site, receiver, args, named):
    """enumerate(x) gives a number and an entry of x."""
    found = {}
    for item, trail in flow.inside(args[0][0] if args else {}).items():
        found[((EVERY, "1", *item[0])[:5], *item[1:])] = trail
    return found


def paired(flow, unit, site, receiver, args, named):
    """zip(x, y)"""
    found = {}
    for number, (value, _) in enumerate(args):
        for item, trail in flow.inside(value).items():
            found[((EVERY, str(number), *item[0])[:5], *item[1:])] = trail
    return found


def listed(flow, unit, site, receiver, args, named):
    """list(x), sorted(x): the same entries."""
    return dict(args[0][0]) if args else {}


def filled(flow, unit, site, receiver, args, named):
    """dict(x, name=y)"""
    found = listed(flow, unit, site, receiver, args, named)
    for name, value in named.items():
        place = () if name == NAMES else (name,)
        for item, trail in value.items():
            found[((*place, *item[0])[:5], *item[1:])] = trail
    return found


def tupled(flow, unit, site, receiver, args, named):
    """Query = namedtuple("Query", ["where", "vars"]), and Query(where=x, vars=y)"""
    if args or not named or NAMES in named:
        return None
    return filled(flow, unit, site, receiver, args, named)


def entries(names, values):
    """fields.keys(), fields.values() and fields.items()"""

    def give(flow, unit, site, receiver, args, named):
        if named and not args:
            return {}  # plants.update().values(title=x) is no text with x in it
        value = flow.solve(unit, flow.object(site))
        if args or not value:
            return None
        for at, base, *_ in value:
            if base[0] not in ("input", "param") and at[:1] in ((), (EVERY,)):
                return None  # the rows of a library
        found = {}
        for key, place in ((KEYS, names), (EVERY, values)):
            some = flow.inside(value, key) if place is not None else {}
            for item, trail in some.items():
                found[((EVERY, *place, *item[0])[:5], *item[1:])] = trail
        return found

    return give


def copied(flow, unit, site, receiver, args, named):
    """x.copy()"""
    return None if args else dict(flow.solve(unit, flow.object(site)))


def changed(first):
    """meta._replace(title=x) and replace(meta, title=x): only these fields change."""

    def give(flow, unit, site, receiver, args, named):
        if first and not args:
            return None
        value = args[0][0] if first else flow.solve(unit, flow.object(site))
        rows = {}
        for name, some in named.items():
            if name == "update" and not first:  # model_copy(update={...})
                rows |= some
                continue
            for item, trail in some.items():
                rows[((name, *item[0])[:5], *item[1:])] = trail
        new = {item[0][0] for item in rows if item[0]}
        kept = {i: t for i, t in value.items() if not i[0] or i[0][0] not in new}
        return kept | rows

    return give


def parts(flow, unit, site, receiver, args, named):
    """name.rsplit(".", 1): there is no dot in the last part."""
    separators = constants(args[0][0]) if args else []
    if separators != ["."] or named or not site.name:
        return None
    result, found, last = {}, {}, "2" if site.name == "rpartition" else "1"
    flow.through(unit, site, "?.split", receiver, [], {}, NOTHING, result)
    limited = len(args) > 1 or site.name == "rpartition"
    for (at, *rest, clean), trail in result.items():
        if at:
            return None
        if limited:
            found[(("0",), *rest, clean | {AHEAD})] = trail
        if not limited:
            found[((EVERY,), *rest, clean)] = trail
        elif site.name != "split":  # the last dot, so none stands behind it
            found[((last,), *rest, clean | {NO_DOTS})] = trail
        else:
            found[((last,), *rest, clean)] = trail
    return found


def ending(flow, unit, site, receiver, args, named):
    """name, ending = os.path.splitext(x): the ending has no slash."""
    result, found = {}, {}
    flow.through(unit, site, "os.path.splitext", None, args, named, NOTHING, result)
    for (_, *rest, clean), trail in result.items():
        found[(("0",), *rest, clean | {AHEAD})] = trail
        found[(("1",), *rest, clean | FILES)] = trail
    return found


def chained(flow, unit, site, receiver, args, named):
    """ " ".join(x) is one text, and no list with a program in front."""
    before = flow.solve(unit, flow.object(site))
    if not any(e[1][0] == "const" for e in before):
        return None
    result, text = {}, frozenset(("text",))
    rows = {}
    for item, trail in args[0][0].items() if args else ():
        if item[0] or item[1][0] in LATER and item[3]:
            rows |= flow.inside({item: trail}, KEYS)
        else:
            rows[item] = trail
    flow.through(unit, site, "?.join", receiver, [(rows, False)], named, text, result)
    return result


def looked(flow, unit, site, argument, holds, depth):
    """if table.get(x): x is one of the keys of a table that no visitor fills."""
    if argument != 0 or not holds:
        return NOTHING
    for e in flow.solve(unit, flow.object(site), depth + 1):
        if e[1][0] in ("input", "param"):
            return NOTHING
        if e[1][0] == "name" and OUTSIDE.search(e[1][1]):
            return NOTHING
    return EVERYTHING


# Types that hold no text. A Path or an object of the project can still lead anywhere.
COUNTS = frozenset(
    "int float bool complex Decimal UUID date datetime time timedelta Number Integral "
    "IPv4Address IPv6Address IPv4Network IPv6Network".split()
)


def of_kind(flow, unit, site, argument, holds, depth):
    """isinstance(x, int), and isinstance(x, list): what a visitor sends is text, numbers
    and lists of them."""
    if argument != 0 or len(site.args) < 2:
        return NOTHING
    kinds = flow.solve(unit, site.args[1][0], depth + 1)
    names = {e[1][1].rpartition(".")[2] if e[1][0] == "name" else "" for e in kinds}
    if not kinds or any(e[2] for e in kinds):
        return NOTHING
    if not holds and "str" in names and names <= SENT:
        return HOSTED | {LISTED}
    own = [e[1][1:] for e in kinds if e[1][0] == "class"]
    if holds and len(own) == len(kinds) and not any(map(flow.libraries, own)):
        return PLACES | {LISTED}  # an object is no path, but its fields can be
    if holds and names <= BOXES:
        return PLACES | {LISTED}
    return EVERYTHING if holds and names <= COUNTS else NOTHING


def parsed(flow, unit, site, receiver, args, named):
    """json.loads(x): objects of the visitor, if x is the body of a request."""
    return (
        {
            (at, b, p, b[0] in ("input", "param"), "", c): t
            for (at, b, p, _, _, c), t in args[0][0].items()
        }
        if args
        else {}
    )


def said(flow, unit, site, receiver, args, named):
    """str(x) is no object any more, which matters where one chooses operators."""
    text = frozenset(("text",))
    return {(*i[:5], i[5] | text): t for i, t in args[0][0].items()} if args else {}


def decoded(labels):
    """unquote(path): %2e%2e was no .. when the path was checked."""

    def give(flow, unit, site, receiver, args, named):
        found = {}
        for item, trail in args[0][0].items() if args else ():
            _, base, path, _, lead, clean = item
            if base[0] not in ("input", "param"):
                continue
            some = clean - labels - {HANDLED}  # it is a text again
            if "xss" in clean & labels:
                some = {label for label in some if not ESCAPED.match(str(label))}
            known = "*" in clean or WORKED_OUT in clean
            if "path-traversal" in clean & labels and not known:
                # Perhaps by a pattern without %, and then nothing is left to decode.
                some |= {doubted(UNSURE, "unquote")}
            found[(), base, path, False, lead, frozenset(some)] = trail
        return found or None

    return give


def typed(flow, unit, site, receiver, args, named):
    """request.args.get("page", type=int), and get("page", 1, int)"""
    given = named.get("type") or (args[2][0] if len(args) == 3 else ())
    kinds = {i[1][1] for i in given if i[1][0] == "name"}
    return {} if kinds and kinds <= {"int", "float", "bool", "uuid.UUID"} else None


def client(name):
    """A client with a transport of its own decides itself where it connects."""

    def give(flow, unit, site, receiver, args, named):
        own = {"transport", "mounts"} & named.keys()
        return {entry(("name", "guarded client" if own else name)): ()}

    return give


def begins(flow, unit, site, argument, holds, depth):
    """path.startswith(ROOT), url.startswith("https://a.example/") and "/"."""
    if argument != -1 or not site.args:
        return NOTHING
    given = flow.solve(unit, site.args[0][0], depth + 1)
    given = {**given, **flow.inside(given)}
    texts = [i[1][1] for i in given if i[1][0] == "const" and isinstance(i[1][1], str)]
    if not holds:
        if {"..", "../"} & {*texts}:
            return frozenset(("path-traversal",))
        return frozenset(("does not begin with //",)) if "//" in texts else NOTHING
    if any(i[1][0] == "input" for i in given):
        return NOTHING
    if texts == ["/"]:
        return frozenset(("begins with /",))
    if any(re.match(r"(?:https?:?/?/?|//)[^/?#]*$", text) for text in texts):
        return NOTHING  # https://a.example.evil.example/ begins like that, too
    return HOSTED | in_folder(flow, flow.solve(unit, flow.object(site), depth + 1))


def in_folder(flow, value):
    """/srv/files/../secret begins with /srv/files, so .. has to be worked out first."""
    raw = {e[1][0] for e in value if WORKED_OUT not in e[5]}
    if "input" in raw:
        return NOTHING
    return frozenset((BEGINS,)) if "param" in raw else FILES


def shared(flow, unit, site, argument, holds, depth):
    """os.path.commonpath([FOLDER, path]) == FOLDER, path.is_relative_to(FOLDER)"""
    if not holds or argument not in (0, -1):
        return NOTHING
    if argument and site.args:
        folder = flow.solve(unit, site.args[0][0], depth + 1)
        if any(e[1][0] == "input" for e in folder):
            return NOTHING  # the visitor chooses the folder as well
    value = flow.object(site) if argument else site.args[0][0]
    value = flow.solve(unit, value, depth + 1)
    if not argument:
        places = {e[0][:1] for e in value}
        if places == {e[0][:1] for e in value if e[1][0] == "input"}:
            return NOTHING
    return in_folder(flow, value if argument else flow.inside(value))


def routed(flow, unit, site, argument, holds, depth):
    """url_map.bind(host).allowed_methods(path): the application has such a page."""
    return frozenset(("ssrf", "open-redirect")) if holds and argument == 0 else NOTHING


def idle(unit):
    """def is_there(path): return Path(path).exists()"""
    asked = {
        site.name or str(path[-1] if path else base[-1]).rpartition(".")[2]
        for site in unit.sites
        for _, base, path, *_ in site.func
    }
    return bool(asked) and asked <= THERE


def proves(flow, unit, kind, holds=None):
    """find_room(x), clean_name(x): nobody knows what that says about x."""
    name = unit.name.rpartition(".")[2]
    if not kind:
        return says(name)
    if idle(unit):
        return NOTHING
    return doubts(name, holds)


def doubts(full, holds=None):
    """A search in a list or a database that found something. The engine knows the names
    of checks itself."""
    name = full.rpartition(".")[2]
    if full.startswith(("os.", "pathlib.")):
        return NOTHING  # that a file is there does not say that it may be read
    return (
        frozenset((doubted(UNSURE, name),)) if holds and FINDS.match(name) else NOTHING
    )


def says(name):
    """sanitize_path(x)"""
    return frozenset((doubted(UNSURE, name),)) if GIVES_CLEAN.match(name) else NOTHING


SPECIAL = {
    "re.sub": replaced(1),
    "re.compile().sub": replaced(0),
    **{f"re.{n}": cut(1) for n in ("match", "fullmatch", "search")},
    **{f"re.compile().{n}": cut(0) for n in ("match", "fullmatch", "search")},
    "re.findall": cut(1, True),
    "re.compile().findall": cut(0, True),
    "*.group": grouped,
    "markdown.markdown": rendered,
    "enumerate": counted,
    "*.replace": swapped,
    **dict.fromkeys(
        (
            "werkzeug.utils.safe_join",
            "werkzeug.security.safe_join",
            "flask.safe_join",
            "flask.helpers.safe_join",
            "django.utils._os.safe_join",
        ),
        joined,
    ),
    "urllib.parse.urlunsplit": rejoined,
    "urllib.parse.urlunparse": rejoined,
    "*.get": typed,
    "*.getlist": typed,
    "zip": paired,
    **dict.fromkeys(("list", "tuple", "set", "sorted", "reversed", "iter"), listed),
    **dict.fromkeys(("copy.copy", "copy.deepcopy"), listed),
    "dict": filled,
    "collections.namedtuple()": tupled,
    "types.SimpleNamespace": tupled,
    "*._replace": changed(False),
    "*.model_copy": changed(False),
    "dataclasses.replace": changed(True),
    **{f"*.{name}": parts for name in ("split", "rsplit", "rpartition")},
    "os.path.splitext": ending,
    "*.copy": copied,
    "*.keys": entries((), None),
    "*.values": entries(None, ()),
    "*.items": entries(("0",), ("1",)),
    "str": said,
    **{
        f"urllib.parse.{n}": decoded(
            FILES | SEGMENT | {BEGINS, WORKED_OUT, NO_DOTS, "xss"}
        )
        for n in ("unquote", "unquote_plus")
    },
    "html.unescape": decoded(frozenset(("xss",))),
    **{
        f"{n}.loads": parsed
        for n in ("json", "orjson", "simplejson", "ujson", "tomllib", "toml", "msgpack")
    },
    **{f"yaml.{n}": parsed for n in ("safe_load", "load", "full_load", "unsafe_load")},
    "xmltodict.parse": parsed,
    "httpx.Client": client("httpx"),
    "httpx.AsyncClient": client("httpx"),
}
PROOFS = {
    "*.get": looked,
    "isinstance": of_kind,
    **dict.fromkeys(("os.path.commonpath", "posixpath.commonpath"), shared),
    "*.is_relative_to": shared,
    "*.relative_to": shared,
    "*.allowed_methods": routed,
    "*.startswith": begins,
    "re.fullmatch": matched(1, True),
    "re.match": matched(1, False),
    "re.search": matched(1, False, False),
    "re.compile().fullmatch": matched(0, True),
    "re.compile().match": matched(0, False),
    "re.compile().search": matched(0, False, False),
}
