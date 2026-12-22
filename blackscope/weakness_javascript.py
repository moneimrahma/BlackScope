"""Where input enters a JavaScript or TypeScript project, and what some calls do with it.

starts says which parameters a framework fills: by the names (req, res), by the written
type, by the place of the file (Next.js, SvelteKit, Remix) or by "use server". SPECIAL has
the calls that a plain table cannot describe, such as schemas and new URL.
"""

import re

from .weakness_javascript_rules import (
    ARGUMENT,
    BODY,
    COOKIE,
    FILE,
    HEADER,
    MESSAGE,
    PATH_PART,
    QUERY,
    ROUTED,
    TEXT,
)
from .weakness_javascript_rules import RULES as TABLES
from .weakness_units import EVERY, NOTHING, entry, read

REQUESTS = frozenset(("req", "request", "_req", "_request"))
RESPONSES = frozenset(("res", "response", "reply", "_res", "resp"))
VERBS = frozenset(("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"))
HOOKS = frozenset(("getServerSideProps", "getInitialProps"))
CODE = r"\.[cm]?[jt]sx?"
ROUTE_FILE = re.compile(rf"(?:.*/)?app/(?:.*/)?route{CODE}")
PAGE_FILE = re.compile(
    rf"(?:.*/)?app/(?:.*/)?(?:page|layout|template|default|opengraph-image){CODE}"
)
OLD_PAGE = re.compile(rf"(?:^|.*/)pages/(?!api/).*{CODE}")
MIDDLEWARE = re.compile(rf"(?:.*/)?(?:middleware|proxy){CODE}")
SVELTE = re.compile(
    r"(?:.*/)?(?:\+(?:page|layout)\.server|\+server|hooks\.server)\.[jt]s"
)
REMIX = re.compile(rf"(?:.*/)?(?:routes/.*|root|route){CODE}")
NEST = {
    "@nestjs/common.Body": BODY,
    "@nestjs/common.Query": QUERY,
    "@nestjs/common.Param": PATH_PART,
    "@nestjs/common.Headers": HEADER,
    "@nestjs/common.UploadedFile": FILE,
    "@nestjs/graphql.Args": BODY,
    "type-graphql.Arg": BODY,
    "type-graphql.Args": BODY,
    "nestjs-cookies.Cookies": COOKIE,
}
NEST_KINDS = {
    "@nestjs/common.Req": "~node.request",
    "@nestjs/common.Request": "~node.request",
    "@nestjs/common.Res": "~node.response",
    "@nestjs/common.Response": "~node.response",
}
NO_TEXT = frozenset(("number", "boolean", "bigint", "Date"))


def starts(flow):
    """{(unit, number of the parameter): Source, or the short name of an object}"""
    found = {}
    for path, facts in flow.files.items():
        if facts.language not in ("javascript", "typescript"):
            continue
        names = {}
        module = flow.project.names.modules.get(path)
        for outer, (local, source) in module.exported.items() if module else ():
            number = facts.names.get(local) if source is None else None
            if number is not None:
                names.setdefault(number, set()).add(outer)
        for unit in facts.units[1:]:
            for number, start in _unit(flow, path, facts, unit, names):
                found[unit.id, number] = start
    return found


def _unit(flow, path, facts, unit, exported):
    params = unit.params[1:] if unit.owner else unit.params
    shift = len(unit.params) - len(params)
    names = exported.get(unit.id[1], set())
    first = facts.units[0]
    for number, marks in unit.marks.items():
        yield from _marked(flow, unit, number, marks)
    if not params:
        return
    # function (req, res), (err, req, res, next) and (request, reply)
    for number in range(min(len(params) - 1, 3)):
        if params[number] in REQUESTS and params[number + 1] in RESPONSES:
            yield shift + number, "~node.request"
            yield shift + number + 1, "~node.response"
            return
    if "use server" in unit.words or "use server" in first.words and names:
        for number in range(len(params)):
            yield shift + number, ARGUMENT
        return
    if unit.owner:
        return
    if names & VERBS and ROUTE_FILE.fullmatch(path):
        yield 0, "~fetch.request"
        if len(params) > 1:
            yield 1, "~next.props"
    elif names & {"middleware", "proxy", "default"} and MIDDLEWARE.fullmatch(path):
        yield 0, "~fetch.request"
    elif names & {"default", "generateMetadata"} and PAGE_FILE.fullmatch(path):
        if "use client" not in first.words:
            yield 0, "~next.props"
    elif names & HOOKS and OLD_PAGE.fullmatch(path):
        yield 0, "~next.context"
    elif SVELTE.fullmatch(path):
        if names & (VERBS | {"load", "handle"}) or unit.name in ("load", "default"):
            yield 0, "~route.args"
    elif names & {"loader", "action"} and REMIX.fullmatch(path):
        yield 0, "~route.args"


def _marked(flow, unit, number, marks):
    """@Body() dto in NestJS. A pipe that makes a number of it makes it harmless."""
    module = flow.units[unit.id[0], 0]
    kinds = unit.types.get(number, ())
    for mark in marks:
        for one in mark:
            if one[1][0] != "call":
                continue
            site = flow.units[one[1][1]].sites[one[1][2]]
            pipes = {
                item[1][1].rpartition(".")[2]
                for value, _ in site.args
                for item in flow.solve(module, value)
                if item[1][0] == "name"
            }
            if pipes & {
                "ParseIntPipe",
                "ParseUUIDPipe",
                "ParseBoolPipe",
                "ParseFloatPipe",
            }:
                continue
            for item in flow.solve(module, site.func):
                name = item[1][1] if item[1][0] == "name" else None
                if name in NEST_KINDS:
                    yield number, NEST_KINDS[name]
                elif name in NEST and not (kinds and NO_TEXT.issuperset(kinds)):
                    yield number, NEST[name]


# Calls that need more than a table. Each gets (flow, unit, site, receiver, args, named)
# and returns the value of the call, or None to go on as for any other library call.


def same(number=0):
    def give(flow, unit, site, receiver, args, named):
        return dict(args[number][0]) if len(args) > number else {}

    return give


def loaded(flow, unit, site, receiver, args, named):
    """require("x") and import("x")"""
    names = [i[1][1] for i in args[0][0] if i[1][0] == "const"] if args else []
    if len(names) != 1 or not isinstance(names[0], str):
        return {}
    target = flow.project.names.member(unit.id[0], names[0], "")
    if target is None:
        return {}
    if target.path is None:
        return {entry(("name", "library:" + target.name)): ()}
    place = flow.project.names.locate(unit.id[0], names[0])
    return {entry(("module", place)): ()}


def together(flow, unit, site, receiver, args, named):
    """Object.assign(a, b) has the entries of all."""
    found = {}
    for value, _ in args:
        found.update(value)
    return found


def address(flow, unit, site, receiver, args, named):
    """new URL(address, base). The address of the request itself is no input: only its
    query and path are, and the base does not matter once there is an address."""
    if not args:
        return {}
    found = {}
    for item, trail in args[0][0].items():
        at, base, path, exact, lead, clean = item
        if at:
            continue
        if base == ("name", "~fetch.request.url"):
            found[entry(("name", "~fetch.url"))] = trail
        elif base[0] in ("input", "param"):
            found[at, base, path, False, lead, clean] = trail
    return found


def later(flow, unit, site, receiver, args, named):
    """promise.then(f) is what f makes of the value."""
    value = flow.solve(unit, flow.object(site))
    found, known = {}, False
    for item in [*args[0][0]] if args else ():
        if item[1][0] == "unit" and not item[2] and not item[0]:
            known = True
            found.update(flow.enter(unit, site, item[1][1], None, [(value, False)], {}))
    return found if known else None


def looped(collects):
    """list.map(f) and the like. collects: the result is made of what f returns."""

    def give(flow, unit, site, receiver, args, named):
        value = flow.solve(unit, flow.object(site))
        inner, found, known = flow.inside(value), {}, False
        for item in [*args[0][0]] if args else ():
            if item[1][0] == "unit" and not item[2] and not item[0]:
                known = True
                some = flow.enter(unit, site, item[1][1], None, [(inner, False)], {})
                for (at, *rest), trail in some.items() if collects else ():
                    found[((EVERY, *at)[:5], *rest)] = trail
        if not known:
            return None
        return found if collects else value

    return give


def picked(flow, unit, site, receiver, args, named):
    """list.find(f) is one entry of the list. client.find(filter) is something else."""
    if any(i[1][0] == "unit" for i in (args[0][0] if args else ())):
        looped(False)(flow, unit, site, receiver, args, named)
        return flow.inside(flow.solve(unit, flow.object(site)))
    return None


def wrapped(flow, unit, site, receiver, args, named):
    """cache(f), memo(f), useCallback(f) and asyncHandler(f) are f."""
    found = {i: t for i, t in args[0][0].items() if i[1][0] == "unit"} if args else {}
    return found or None


def computed(flow, unit, site, receiver, args, named):
    """useMemo(() => x) is x."""
    found = {}
    for item in [*args[0][0]] if args else ():
        if item[1][0] == "unit":
            found.update(flow.enter(unit, site, item[1][1], None, [], {}))
    return found


# Schemas. A schema is a value whose entries say what is safe in each field.

SCHEMA = ("schema",)
ANY_TEXT = frozenset((TEXT,))
ALWAYS = frozenset(("*", TEXT))
PLAIN = (
    "number bigint boolean date enum nativeEnum literal null undefined nan int bool uuid "
    "cuid cuid2 ulid nanoid guid iso picklist isoDate isoDateTime email base64 jwt ipv4 ipv6"
).split()
STRICT = (
    "uuid cuid cuid2 ulid nanoid guid email datetime ip hex integer valid oneOf only date "
    "alphanum isoDate cidr"
).split()
LOOSE = "string url httpUrl text str".split()
OPEN = "any unknown record map set object_ custom instanceof mixed lazy".split()
KEEPS = (
    "optional nullable nullish default catch min max length nonempty trim toLowerCase "
    "toUpperCase strict strip describe brand readonly required label transform refine "
    "superRefine startsWith endsWith includes regex pattern matches url uri email_ options "
    "messages lowercase uppercase allow not notRequired defined noUnknown stripUnknown meta "
    "check overwrite normalize test when partial deepPartial openapi pipe_ alter empty"
).split()


def labelled(labels):
    def give(flow, unit, site, receiver, args, named):
        return {((), SCHEMA, (), True, "", labels): ()}

    return give


def shaped(flow, unit, site, receiver, args, named):
    """z.object({...}): the entries of the fields."""
    found = {i: t for i, t in args[0][0].items() if i[1] == SCHEMA} if args else {}
    return found or {((), SCHEMA, (), True, "", NOTHING): ()}


def listed(flow, unit, site, receiver, args, named):
    """z.array(schema)"""
    found = {}
    for (at, *rest), trail in args[0][0].items() if args else ():
        if rest[0] == SCHEMA:
            found[((EVERY, *at)[:5], *rest)] = trail
    return found


def either(flow, unit, site, receiver, args, named):
    """z.union([a, b]) is as safe as the weaker one."""
    return _weakest([flow.inside(value) for value, _ in args[:1]])


def _weakest(values):
    found = {}
    for value in values:
        for at, base, path, exact, lead, clean in value:
            if base == SCHEMA:
                known = found.get(at)
                found[at] = clean if known is None else known & clean
    return {(at, SCHEMA, (), True, "", clean): () for at, clean in found.items()}


def of_schema(flow, unit, site):
    value = flow.solve(unit, flow.object(site))
    return {i: t for i, t in value.items() if i[1] == SCHEMA}


def stricter(flow, unit, site, receiver, args, named):
    """z.string().uuid(): any text of that form is harmless."""
    value = of_schema(flow, unit, site)
    if not value:
        return None
    return {
        (a, b, p, x, lead, c | ALWAYS): t for (a, b, p, x, lead, c), t in value.items()
    }


PATTERN_ENDS = re.compile(r"/\^[^|]*\$/[a-z]*|/\^\((?:[^()]|\([^()]*\))*\)\$/[a-z]*")
# What a safe text may be made of: no slash, quote, space, angle bracket, colon or dot.
DANGER = re.compile(r"\\[SDWs]|\.(?![\w\\]*\])|[/<>'\"\`;:@&|\s]|\[\^")


def strict_pattern(text):
    """Whether only harmless characters fit the whole of a regular expression."""
    if not PATTERN_ENDS.fullmatch(text):
        return False
    body = text[text.index("^") + 1 : text.rindex("$")]
    body = re.sub(r"\{\d+(?:,\d*)?\}|\(\?[:=!]", "", body)
    return not DANGER.search(body.replace("\\.", "").replace("\\-", ""))


def by_pattern(flow, unit, site, receiver, args, named):
    """z.string().regex(/^[a-z]+$/)"""
    value = of_schema(flow, unit, site)
    if not value:
        return None
    texts = [i[1][1] for i in args[0][0] if i[1][0] == "pattern"] if args else []
    if texts and all(strict_pattern(text) for text in texts):
        return stricter(flow, unit, site, receiver, args, named)
    return value


def kept(flow, unit, site, receiver, args, named):
    return of_schema(flow, unit, site) or None


def opened(flow, unit, site, receiver, args, named):
    """.passthrough() lets every other field through."""
    value = of_schema(flow, unit, site)
    if not value:
        return None
    return {**value, ((EVERY,), SCHEMA, (), True, "", NOTHING): ()}


def extended(flow, unit, site, receiver, args, named):
    """a.extend({...}) and a.merge(b)"""
    value = of_schema(flow, unit, site)
    if not value:
        return None
    for some, _ in args:
        value.update({i: t for i, t in some.items() if i[1] == SCHEMA})
    return value


def parsed(wrap=None, number=0):
    """schema.parse(x): of x only the fields of the schema are left. wrap: the field of
    the result that holds them, as in schema.safeParse(x).data."""

    def give(flow, unit, site, receiver, args, named):
        if number:
            value = (
                {i: t for i, t in args[0][0].items() if i[1] == SCHEMA} if args else {}
            )
        else:
            value = of_schema(flow, unit, site)
        if not value or len(args) <= number:
            return None
        return fitted(args[number][0], value, wrap)

    return give


def fitted(given, schema, wrap=None):
    found = {}
    for at, _, _, _, _, labels in schema:
        for item, trail in given.items():
            values = frozenset((item,))
            for key in at:
                values = read(values, key)
            for inner, base, path, exact, lead, clean in values:
                if base[0] not in ("input", "param"):
                    continue
                place = (*((wrap,) if wrap else ()), *at, *inner)[:5]
                found[place, base, path, exact, lead, clean | labels] = trail
    return found


def _schemas():
    found = {}
    for library in (
        "zod",
        "zod.z",
        "zod/v4",
        "zod/v4.z",
        "zod/v3.z",
        "yup",
        "joi",
        "valibot",
        "superstruct",
        "@hapi/joi",
        "@hono/zod-openapi.z",
        "zod/mini",
        "celebrate.Joi",
    ):
        for name in PLAIN:
            found[f"{library}.{name}"] = labelled(ALWAYS)
            found[f"{library}.coerce.{name}"] = labelled(ALWAYS)
        for name in LOOSE:
            found[f"{library}.{name}"] = labelled(ANY_TEXT)
            found[f"{library}.coerce.{name}"] = labelled(ANY_TEXT)
        for name in OPEN:
            found[f"{library}.{name}"] = labelled(NOTHING)
        for name in ("object", "strictObject", "interface", "partial"):
            found[f"{library}.{name}"] = shaped
        found[f"{library}.looseObject"] = opened
        found[f"{library}.array"] = listed
        found[f"{library}.preprocess"] = same(1)
        for name in ("union", "or"):
            found[f"{library}.{name}"] = either
        found[f"{library}.discriminatedUnion"] = either_of_second
        for name in ("optional", "nullable", "nullish"):
            found[f"{library}.{name}"] = shaped
        found[f"{library}.pipe"] = piped
        for name in ("parse", "parseAsync"):
            found[f"{library}.{name}"] = parsed(number=1)
        found[f"{library}.safeParse"] = parsed("output", number=1)
    return found


def either_of_second(flow, unit, site, receiver, args, named):
    return _weakest([flow.inside(value) for value, _ in args[1:2]])


def piped(flow, unit, site, receiver, args, named):
    """v.pipe(v.string(), v.uuid()): all of them hold."""
    labels, found = NOTHING, {}
    for value, _ in args:
        for item, trail in value.items():
            if item[1] == SCHEMA:
                found[item] = trail
                labels |= item[5] if not item[0] else NOTHING
    return {
        (a, b, p, x, lead, c | labels): t for (a, b, p, x, lead, c), t in found.items()
    }


SPECIAL = {
    **_schemas(),
    # Methods of a schema that is known. They say None for anything else.
    **{f"*.{name}": stricter for name in STRICT},
    **{f"*.{name}": kept for name in KEEPS},
    "*.regex": by_pattern,
    "*.pattern": by_pattern,
    "*.matches": by_pattern,
    "*.passthrough": opened,
    "*.loose": opened,
    "*.catchall": opened,
    "*.unknown": opened,
    "*.extend": extended,
    "*.merge": extended,
    "*.and": extended,
    "*.concat": extended,
    "*.keys": extended,
    "*.shape": extended,
    "*.parse": parsed(),
    "*.parseAsync": parsed(),
    "*.validateSync": parsed(),
    "*.cast": parsed(),
    "*.safeParse": parsed("data"),
    "*.safeParseAsync": parsed("data"),
    "*.spa": parsed("data"),
    "*.attempt": parsed(),
    # The language itself
    "require": loaded,
    "import": loaded,
    "URL": address,
    "url.URL": address,
    "URL.parse": address,
    "JSON.parse": same(),
    "structuredClone": same(),
    "Object.freeze": same(),
    "Object.seal": same(),
    "Promise.resolve": same(),
    "Promise.all": same(),
    "Promise.allSettled": same(),
    "util.promisify": same(),
    "lodash.cloneDeep": same(),
    "Object.assign": together,
    "Object.fromEntries": same(),
    "URLSearchParams": same(),
    "lodash.merge": together,
    "*.then": later,
    "*.map": looped(True),
    "*.flatMap": looped(True),
    "*.forEach": looped(False),
    "*.filter": looped(False),
    "*.find": picked,
    "react.cache": wrapped,
    "react.memo": wrapped,
    "react.forwardRef": wrapped,
    "react.useCallback": wrapped,
    "react.useMemo": computed,
    "next/cache.unstable_cache": wrapped,
    "express-async-handler": wrapped,
}


# Tests. Each gets (flow, unit, site, number of the argument or -1 for the object before
# the dot, whether the test holds, depth) and returns the rules it settles.

EVERYTHING = frozenset(("*",))
INSIDE = frozenset(("path-traversal", "ssrf", "open-redirect"))


def _object(flow, unit, site, depth):
    return flow.solve(unit, flow.object(site), depth + 1)


def _given(flow, unit, site, depth, number=0):
    value = site.args[number][0] if len(site.args) > number else NOTHING
    return flow.solve(unit, value, depth + 1)


def _visitors(value):
    return any(item[1][0] in ("input", "param") for item in value)


def in_list(flow, unit, site, argument, holds, depth):
    """ALLOWED.includes(x), and !x.includes("..")"""
    if argument == 0 and holds:
        list_ = _object(flow, unit, site, depth)
        return NOTHING if _visitors(list_) else EVERYTHING
    if argument == -1 and not holds:
        texts = {i[1][1] for i in _given(flow, unit, site, depth) if i[1][0] == "const"}
        if texts & {"..", "../", "/"}:
            return frozenset(("path-traversal",))
    return NOTHING


def begins(flow, unit, site, argument, holds, depth):
    """x.startsWith("/"), path.startsWith(ROOT) and url.startsWith("https://a.example/")"""
    if argument != -1:
        return NOTHING
    given = _given(flow, unit, site, depth)
    texts = {i[1][1] for i in given if i[1][0] == "const" and isinstance(i[1][1], str)}
    if not holds:
        if texts & {"..", "../"}:
            return frozenset(("path-traversal",))
        return frozenset(("does not begin with //",)) if "//" in texts else NOTHING
    if texts == {"/"}:
        return frozenset(("begins with /",))
    if texts and not _visitors(given):
        fixed = all(re.match(r"[a-z]+://[^/]+/|/[^/]", text) for text in texts)
        return INSIDE if fixed else NOTHING
    return NOTHING if _visitors(given) or not given and not site.args else INSIDE


def matched(flow, unit, site, argument, holds, depth):
    """/^[a-z]+$/.test(x)"""
    if argument != 0 or not holds:
        return NOTHING
    texts = [
        e[1][1] for e in flow.solve(unit, site.func, depth + 1) if e[1][0] == "pattern"
    ]
    return EVERYTHING if texts and all(map(strict_pattern, texts)) else NOTHING


def matches(flow, unit, site, argument, holds, depth):
    """x.match(/^[a-z]+$/)"""
    if argument != -1 or not holds:
        return NOTHING
    texts = [i[1][1] for i in _given(flow, unit, site, depth) if i[1][0] == "pattern"]
    return EVERYTHING if texts and all(map(strict_pattern, texts)) else NOTHING


# Functions that say in their name that they check an address or a path. What they do
# is often out of sight, such as a look-up of the name.
ADDRESSED = re.compile(
    r"(?i)(?:is|has|assert|validate|check|ensure|verify|must|guard|allow|block|deny).*"
    r"(?:url|uri|host|ssrf|domain|origin|redirect|private|internal|public|callback)"
)
PLACED = re.compile(
    r"(?i)(?:is|assert|validate|check|ensure|verify|guard).*(?:path|file|inside|within|traversal)"
)


def proves(name, kind, holds):
    """isSafeUrl(x) and assertPublicUrl(x). Whether true or false is the good answer is
    not known, so both are taken."""
    name = name.rpartition(".")[2]
    if ADDRESSED.match(name):
        return frozenset(("ssrf", "open-redirect"))
    return frozenset(("path-traversal",)) if PLACED.match(name) else NOTHING


PROOFS = {
    "*.includes": in_list,
    "*.has": in_list,
    "*.hasOwnProperty": in_list,
    "*.indexOf": in_list,
    "*.startsWith": begins,
    "~pattern.test": matched,
    "*.match": matches,
}
WHITELIST = re.compile(r"/\[\^([^\]]*)\]\+?/g?[a-z]*")


def replaced(flow, unit, site, receiver, args, named):
    """x.replace(/[^a-z0-9]/g, "") and x.replace(/</g, "&lt;")"""
    if len(args) < 2:
        return None
    patterns = [i[1][1] for i in args[0][0] if i[1][0] in ("pattern", "const")]
    texts = [i[1][1] for i in args[1][0] if i[1][0] == "const"]
    labels = NOTHING
    if len(patterns) == 1 and len(texts) == 1 and isinstance(texts[0], str):
        listed = WHITELIST.fullmatch(str(patterns[0]))
        if listed and "g" in patterns[0].rpartition("/")[2]:
            if not DANGER.search(listed[1].replace("\\-", "")) and "." not in listed[1]:
                labels = EVERYTHING
            elif (
                "/" not in listed[1]
                and "\\S" not in listed[1]
                and "\\W" not in listed[1]
            ):
                labels = frozenset(("path-traversal", "xss"))
        elif "<" in str(patterns[0]) and "&lt;" in texts[0]:
            labels = frozenset(("xss",))
    result = {}
    flow.through(unit, site, "?.replace", receiver, args[1:], named, labels, result)
    return result


def resolved(flow, unit, site, receiver, args, named):
    """schema.validate(x) gives the value in yup, and {value} in joi."""
    schema = of_schema(flow, unit, site)
    if not schema or not args:
        return None
    given = args[0][0]
    return {**fitted(given, schema), **fitted(given, schema, "value")}


SPECIAL |= {
    "*.replace": replaced,
    "*.replaceAll": replaced,
    "*.validate": resolved,
    "*.validateAsync": resolved,
    "*.pick": kept,
    "*.omit": kept,
}

APP = ("~node.request", "~node.response")
CONNECTION = (None, "~mysqldb")
SOCKET = (("input", MESSAGE.kind, MESSAGE.what, "~socket.data"),)
HANDS = {
    **{f"~node.app.{verb}": APP for verb in ROUTED},
    **{f"~hono.app.{verb}": ("~hono.context",) for verb in (*ROUTED, "on", "openapi")},
    **{f"~koa.app.{verb}": ("~koa.context",) for verb in ROUTED},
    "~mysqldb.getConnection": CONNECTION,
    "~pgdb.connect": (None, "~pgdb"),
    "~socketio.on": ("~socket",),
    "~socket.on": SOCKET * 3,
    "~ws.server.on": ("~socket", "~node.request"),
    "http.createServer": APP,
    "https.createServer": APP,
    "*.$transaction": ("~prisma",),
    "mongodb.MongoClient.connect": (None, "~mongodatabase"),
    "~mongoclient.connect": (None, "~mongodatabase"),
    "~knex.transaction": ("~knex",),
    "~sequelizedb.transaction": ("~sequelizedb.transaction()",),
    "~typeormdb.transaction": ("~typeormdb",),
    "h3.defineEventHandler": ("~h3.event",),
    "defineEventHandler": ("~h3.event",),
    "eventHandler": ("~h3.event",),
}

RULES = TABLES
RULES.starts = starts
RULES.special = SPECIAL
RULES.proofs = PROOFS
RULES.hands = HANDS
RULES.proves = proves
RULES.passes = frozenset(
    "replace replaceAll concat join parse stringify format trim padStart padEnd render "
    "from decode encode append add push unshift splice toString assign text wrap compile "
    "markdown parseInline renderInline renderSync resolve with fill".split()
)
