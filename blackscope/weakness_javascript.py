"""Where input enters a JavaScript or TypeScript project, and what some calls do with it.

starts says which parameters a framework fills: by the names (req, res), by the written
type, by the place of the file (Next.js, SvelteKit, Remix) or by "use server". SPECIAL has
the calls that a plain table cannot describe, such as schemas and new URL.
"""

import posixpath
import re
from dataclasses import replace

from .weakness_javascript_routes import KNOWN, WROTE, Routes
from .weakness_javascript_rules import (
    ARGUMENT,
    BODY,
    BROWSER,
    COOKIE,
    FIELD,
    FILE,
    HEADER,
    MESSAGE,
    OPERATOR,
    PATH_PART,
    QUERY,
    ROUTED,
    TEXT,
)
from .weakness_javascript_rules import RULES as TABLES
from .weakness_rules import Source
from .weakness_units import (
    ASKED,
    DOUBT,
    EVERY,
    NOTHING,
    OAUTH,
    SEEN,
    UNKNOWN,
    WITHIN,
    WORKED_OUT,
    entry,
    more_than_dots,
    own_path,
    read,
)
from .weakness_units import (
    INSIDE as ONLY_VALID,
)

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
    "@nestjs/common.UploadedFile": Source(
        FILE.what, FILE.kind, frozenset(("path-traversal",))
    ),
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
    flow.notes["routes"] = Routes(flow)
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
    kind = _context(unit, shift) if params[0] in ("ctx", "context", "c") else None
    if kind:
        yield shift, kind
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
            yield 0, "~next.page"
    elif names & HOOKS and OLD_PAGE.fullmatch(path):
        yield 0, "~next.context"
    elif SVELTE.fullmatch(path):
        if names & (VERBS | {"load", "handle"}) or unit.name in ("load", "default"):
            yield 0, "~route.args"
    elif names & {"loader", "action"} and REMIX.fullmatch(path):
        yield 0, "~route.args"


KOA = {("request", part) for part in ("body", "query", "files", "headers")}
HONO = {
    ("req", part)
    for part in ("param", "query", "queries", "json", "header", "valid", "parseBody")
}


def _context(unit, number):
    """The one object that Koa and Hono hand over, known by what is read from it."""
    base = "param", unit.id, number
    seen = set()
    for site in unit.sites:
        seen |= {path for _, own, path, *_ in site.func if own == base}
    for value in unit.vars.values():
        seen |= {path for _, own, path, *_ in value if own == base}
    starts = {path[:2] for path in seen}
    if starts & HONO:
        return "~hono.context"
    if starts & KOA or unit.params[number] == "ctx" and ("redirect",) in seen:
        return "~koa.context"
    return None


def _converts(flow):
    """new ValidationPipe({ transform: true }) makes numbers of what is typed so. A type
    alone does nothing when the program runs."""
    known = flow.notes.get("converts")
    if known is None:
        known = flow.notes["converts"] = any(
            _named(site, "ValidationPipe")
            and any(
                item[0] == ("transform",) and item[1] == ("const", True)
                for value, _ in site.args
                for item in value
            )
            for unit in flow.units.values()
            for site in unit.sites
        )
    return known


def _named(site, name):
    return any(
        e[1][0] == "name" and e[1][1].rpartition(".")[2] == name for e in site.func
    )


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
                elif name in NEST and not (
                    kinds and NO_TEXT.issuperset(kinds) and _converts(flow)
                ):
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
    query and path are. The base decides about the host if the first one is a path."""
    if not args:
        return {}
    found = {}
    texts = [i[1][1] for i in args[0][0] if i[1][0] == "const"]
    if len(args) > 1 and not any("://" in str(text) for text in texts):
        for item, trail in args[1][0].items():
            if item[1][0] in ("input", "param") and not item[0]:
                found[(*item[:3], False, *item[4:])] = trail
    for item, trail in args[0][0].items():
        at, base, path, exact, lead, clean = item
        if at:
            continue
        if base == ("name", "~fetch.request.url"):
            found[entry(("name", "~fetch.url"))] = trail
        elif base[0] == "input" and base[1] in ("raw", "place", "own"):
            inner = clean | {WITHIN}
            found[("searchParams",), _decoded(base), path, False, lead, inner] = trail
            for part in ("href", "search", "pathname"):
                found[(part,), base, path, False, lead, clean] = trail
        elif base[0] in ("input", "param"):
            found[at, _decoded(base), path, False, lead, clean] = trail
    return found


DECODED = {"segment": "path", "raw": "query", "place": "path", "own": BROWSER}


def _decoded(base):
    """The same source, once its text is not encoded any more."""
    if base[0] != "input":
        return base
    return base[0], DECODED.get(base[1], base[1]), *base[2:]


def decoded(flow, unit, site, receiver, args, named):
    """decodeURIComponent(x)"""
    found = {}
    for (at, base, path, exact, lead, clean), trail in (
        args[0][0].items() if args else ()
    ):
        found[at, _decoded(base), path, exact, lead, clean] = trail
    return found


def formed(flow, unit, site, receiver, args, named):
    """form.parse(request, (error, fields, files) => ...) and its promise"""
    fields, files = (("input", s.kind, s.what, s.what) for s in (FIELD, FILE))
    given = [({}, False), ({entry(fields): ()}, False), ({entry(files): ()}, False)]
    for value, _ in args:
        for item in [*value]:
            if item[1][0] == "unit" and not item[0] and not item[2]:
                flow.enter(unit, site, item[1][1], None, given, {})
    return {entry(fields, at=("0",)): (), entry(files, at=("1",)): ()}


def streamed(flow, unit, site, receiver, args, named):
    """busboy.on("file", (field, stream, info) => ...)"""
    texts = [i[1][1] for i in args[0][0] if i[1][0] == "const"] if args else []
    if texts != ["file"]:
        return None
    name = {entry(("input", FILE.kind, FILE.what, FILE.what)): ()}
    for item in [*args[1][0]] if len(args) > 1 else ():
        if item[1][0] == "unit" and not item[0] and not item[2]:
            given = [({}, False), ({}, False), (name, False)]
            flow.enter(unit, site, item[1][1], None, given, {})
    return {}


def keys(flow, unit, site, receiver, args, named):
    """Object.keys(x). The names of fields that are known are no input."""
    found = {}
    for (at, base, path, _, lead, clean), trail in args[0][0].items() if args else ():
        if at and at[0] != EVERY:
            found[entry(("const", at[0]), at=(EVERY,))] = ()
        elif base[0] in ("input", "param"):
            clean = clean if at else NOTHING
            found[(EVERY,), base, path, False, lead, clean] = trail
    return found


def pairs(flow, unit, site, receiver, args, named):
    """Object.entries(x): [name, value] for each field"""
    found = {}
    for ((_, *at), *rest), trail in keys(
        flow, unit, site, receiver, args, named
    ).items():
        found[((EVERY, "0", *at), *rest)] = trail
    for (at, *rest), trail in flow.inside(args[0][0]).items() if args else ():
        found[((EVERY, "1", *at)[:5], *rest)] = trail
    return found


def template(flow, unit, site, receiver, args, named):
    """Handlebars.compile(text): {{x}} is escaped, {{{x}}} and {{&x}} are not."""
    texts = (
        [i[1][1] if i[1][0] == "const" else None for i in args[0][0]] if args else []
    )
    if not texts or None in texts or any("{{{" in t or "{{&" in t for t in texts):
        return None
    return {entry(("name", "handlebars.view")): ()}


def fetched(flow, unit, site, receiver, args, named):
    """_.get(object, "a.b", other)"""
    texts = [i[1][1] for i in args[1][0] if i[1][0] == "const"] if len(args) > 1 else []
    if len(texts) != 1 or not isinstance(texts[0], str):
        return None
    value = frozenset(args[0][0])
    for part in texts[0].replace("[", ".").replace("]", "").split("."):
        value = read(value, part)
    found = {item: args[0][0].get(item, ()) for item in value}
    return {**found, **(args[2][0] if len(args) > 2 else {})}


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


def listened(flow, unit, site, receiver, args, named):
    """addEventListener("message", f): f gets what any other page sends."""
    texts = [i[1][1] for i in args[0][0] if i[1][0] == "const"] if args else []
    if texts != ["message"]:
        return None
    return flow.handed_over(unit, site, args[1:], ("~browser.message",))


def unwrapped(flow, unit, site, receiver, args, named):
    """unref(x) is x.value if x is a ref, as everywhere in a template of Vue."""
    if not args:
        return {}
    value = args[0][0]
    found = {i: t for i, t in value.items() if not i[0]}
    found |= {(i[0][1:], *i[1:]): t for i, t in value.items() if i[0][:1] == ("value",)}
    return found


def came(flow, unit, site, receiver, args, named):
    """req.get("Referer") is the page a visitor comes from, to which he may go back."""
    texts = [i[1][1] for i in args[0][0] if i[1][0] == "const"] if args else []
    if not texts or not all(str(t).lower() in ("referer", "referrer") for t in texts):
        return None
    base = "input", HEADER.kind, HEADER.what, "~node.request.headers"
    clean = frozenset(("open-redirect",))
    return {((), base, ("referer",), True, "", clean): ()}


def answered(flow, unit, site, receiver, args, named):
    """client.post(url, input).json() is what the other side answers."""
    before = flow.solve(unit, flow.object(site))
    given = [item[5] for item in before if item[1][0] in ("input", "param")]
    # With nothing in it, this may be the request itself.
    return {} if given and not args and all("handled" in e for e in given) else None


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


PATTERN_ENDS = re.compile(
    r"/\^[^|]*\$/[a-ln-z]*|/\^\((?:[^()]|\([^()]*\))*\)\$/[a-ln-z]*"
)
# What a safe text may be made of: no slash, quote, space, angle bracket, colon or dot.
DANGER = re.compile(r"\\[SDWs]|\.(?![\w\\-]*\])|[/<>'\"\`;:@&|\s]|\[\^")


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
    **{
        f"~{start}.{name}": came
        for start in ("node.request", "koa.context", "koa.request", "hono.request")
        for name in ("get", "header")
    },
    "*.json": answered,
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
    "lodash.get": fetched,
    "lodash/get": fetched,
    "Object.assign": together,
    "Object.keys": keys,
    "Object.entries": pairs,
    "handlebars.compile": template,
    "Object.fromEntries": same(),
    "URLSearchParams": decoded,
    "decodeURIComponent": decoded,
    "decodeURI": decoded,
    "unescape": decoded,
    "querystring.parse": decoded,
    "qs.parse": decoded,
    **{
        f"{library}.parse": formed
        for library in (
            "formidable()",
            "formidable.formidable()",
            "formidable.IncomingForm()",
            "formidable.Formidable()",
            "multiparty.Form()",
        )
    },
    "busboy().on": streamed,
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
    "addEventListener": listened,
    "window.addEventListener": listened,
    **dict.fromkeys(("vue.computed", "computed"), computed),
    **dict.fromkeys(("vue.ref", "ref", "vue.reactive", "reactive"), same()),
    **dict.fromkeys(("vue.shallowRef", "vue.toRef", "vue.toRefs"), same()),
    **dict.fromkeys(("vue.unref", "unref"), unwrapped),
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


def _chosen(flow, value):
    """Whether a visitor has a say in it, as far as the calls of a function show."""
    bases = {item[1] for item in value}
    return any(b[0] == "input" or b[0] == "param" and flow.chosen(b) for b in bases)


def in_list(flow, unit, site, argument, holds, depth):
    """ALLOWED.includes(x), and !x.includes("..")"""
    if argument == 0 and holds:
        list_ = _object(flow, unit, site, depth)
        # A list that a caller hands over is his, unless it is what is looked for.
        wanted = {e[1] for e in flow.solve(unit, site.args[0][0], depth + 1)}
        if not _visitors(list_):
            return EVERYTHING
        bases = {e[1] for e in list_ if e[1][0] in ("input", "param")}
        own = wanted <= bases or any(b[0] == "input" or flow.chosen(b) for b in bases)
        return NOTHING if own else EVERYTHING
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
    if texts and not _chosen(flow, given):
        fixed = all(re.match(r"[a-z]+://[^/]+/|/[^/]", text) for text in texts)
        return _inside(flow, unit, site, depth) if fixed else NOTHING
    if _chosen(flow, given) or not given and not site.args:
        return NOTHING
    return _inside(flow, unit, site, depth)


def _inside(flow, unit, site, depth):
    """/files/../secret begins with /files, so a path has to be worked out before."""
    value = _object(flow, unit, site, depth)
    raw = any(i[1][0] == "input" and WORKED_OUT not in i[5] for i in value)
    return INSIDE - {"path-traversal"} if raw else INSIDE


# A part of the text that is worked out is \0. It names a host of the project's own.
FIRM = re.compile(
    r"/\^(?:https\??:|\(\?:https\??\)):?(?:\\/){2}"
    r"(?:\(\?:\[[\w-]+\][+*]\\\.\)[?*])?[\w\\.\0-]+(?:\\/|\$)"
)
SIGNS = re.compile(r"\\.|\[(?:\\.|[^\]\\])*\]|.", re.S)
SUBDOMAIN = re.compile(r"/\^[^|]*\\\.[a-z0-9-]+\\\.[a-z]+\$/[a-ln-z]*")


NO_PATH = frozenset(
    "command-injection sql-injection code-injection xss ssrf open-redirect".split()
)


def firm(text):
    """Whether each way through a pattern begins with one host, and only at the start
    of the text: not /^https:\\/\\/a\\.com\\/|x/, and with m each line is a start."""
    body, _, flags = text.rpartition("/")
    depth, starts = 0, [1]
    for part in SIGNS.finditer(body, 1):
        depth += (part[0] == "(") - (part[0] == ")")
        if part[0] == "|" and not depth:
            starts.append(part.end())
    return "m" not in flags and all(
        FIRM.match("/" + body[start : start + 300]) for start in starts
    )


def settled(text):
    """The rules for which a text is safe if this regular expression fits it."""
    if UNKNOWN in text:
        return AWAY if firm(text) else NOTHING
    if strict_pattern(text):
        first = re.match(r"/\^\(*\[([^\]]*)\]", text)
        inner = text[text.index("^") + 1 : text.rindex("$")]
        dots = first and "." in first[1] and not more_than_dots(inner)
        return NO_PATH if dots else EVERYTHING
    found = set()
    if PATTERN_ENDS.fullmatch(text):
        body = re.sub(
            r"\\\.|\[[^\]^]*\]", lambda m: "" if m[0] == "\\." else m[0], text
        )
        if not re.search(r"\\[SDW]|\.|\[\^", body):
            found.add("path-traversal")
    if firm(text) or SUBDOMAIN.fullmatch(text):
        found |= {"ssrf", "open-redirect"}
    body, _, flags = text.rpartition("/")
    if body.startswith("/^") and "m" not in flags:
        plain = re.sub(r"\\(.)", lambda m: "/" if m[1] == "/" else m[0], body[2:])
        found |= own_path(plain)
    return frozenset(found)


def _settled(texts):
    return frozenset.intersection(*map(_harmless, texts)) if texts else NOTHING


def _harmless(text):
    """A space alone starts no second command and no markup. Which signs can stand in
    a text does not depend on the order of (a|b), and not on a test of its length."""
    spaced = "command-injection", "xss"
    found = settled(text).union(spaced if strict_pattern(text.replace(" ", "")) else ())
    signs = _in_a_row(LENGTH.sub("", text))
    if UNKNOWN not in text and strict_pattern(signs.replace("\\/", "")):
        found |= NO_PATH - AWAY
    if signs != text and UNKNOWN not in text and PATTERN_ENDS.fullmatch(signs):
        if strict_pattern(signs):
            found |= settled(signs)
        elif not re.search(r"\\[SDW]|\.|\[\^", re.sub(r"\\\.(?!\\\.)", "", signs)):
            found |= {"path-traversal"}
    return found


LENGTH = re.compile(r"(?<=/\^)(?:\(\?=\.\{\d+(?:,\d*)?\}\$\))+")


def _in_a_row(text):
    """The pattern without the | in its groups."""
    depth, found = 0, []
    for part in SIGNS.findall(text):
        depth += (part == "(") - (part == ")")
        if part != "|" or not depth:
            found.append(part)
    return "".join(found)


REFUSES = re.compile(r"/\^(?:\[(?!\^|[^\]]*(?:\[|\\[SDW]))[^\]]+\]|[^|]*@(?![?*{]))")


def refuses(text):
    """Whether a regular expression does not fit "[object Object]", the text that a
    test makes of an object: it begins with other letters, or it wants an @."""
    for ahead in (r"\(\?<?[=!][^()]*\)", r"(?<=\^)\((?:\?:)?(?=\[[^\]]*\]\+?\)?\$)"):
        text = re.sub(ahead, "", text)
    if REFUSES.match(text) and "|" not in text:
        return True
    text, size = re.sub(r"\\.|\[(?:\\.|[^\]\\])*\]", "", text), -1
    while size != len(text):
        size, text = len(text), re.sub(r"\([^()]*\)", "", text)
    return bool(re.match(r"/\^[^|]*@(?![?*{])[^|]*$", text))


def matched(flow, unit, site, argument, holds, depth):
    """/^[a-z]+$/.test(x)"""
    if argument != 0 or not holds:
        return NOTHING
    texts = [
        e[1][1] for e in flow.solve(unit, site.func, depth + 1) if e[1][0] == "pattern"
    ]
    # An object is tested as the text "[object Object]".
    plain = ANY_TEXT if texts and all(map(refuses, texts)) else NOTHING
    return (_settled(texts) | plain) - _put_in(flow, unit, site.func, depth)


def matches(flow, unit, site, argument, holds, depth):
    """x.match(/^[a-z]+$/)"""
    if argument != -1 or not holds:
        return NOTHING
    texts = [i[1][1] for i in _given(flow, unit, site, depth) if i[1][0] == "pattern"]
    return _settled(texts) - _put_in(flow, unit, site.args[0][0], depth)


def _put_in(flow, unit, value, depth):
    """What new RegExp(`^https://${host}/`) does not prove if a visitor names the host."""
    for _, base, *_ in flow.solve(unit, value, depth + 1):
        if base[0] == "pattern" and len(base) > 2:
            maker = flow.units[base[2]]
            part = maker.sites[base[3]].args[0][0]
            if _chosen(flow, flow.solve(maker, part, depth + 1)):
                return AWAY
    return NOTHING


# Functions that say in their name that they check an address or a path. What they do
# is often out of sight, such as a look-up of the name.
ADDRESSED = re.compile(
    r"(?i)(?:is|has|assert|validate|check|ensure|verify|must|guard|allow|block|deny).*"
    r"(?:url|uri|host|ssrf|domain|origin|redirect|private|internal|public|callback)"
)
PLACED = re.compile(
    r"(?i)(?:is|assert|validate|check|ensure|verify|guard).*"
    r"(?:path|file|inside|within|traversal|under|root|contained)"
)


GIVES_SAFE = re.compile(
    r"(?i)(?:safe|sanitize|validate|assert|ensure|clean|allowed).*(url|uri|redirect|path|"
    r"file|host|origin)|(?:get|to|make|build|resolve)safe(url|redirect|path|file)"
)
LOOKS_UP = frozenset(
    "lookup resolve4 resolve6 isIP isIPv4 isIPv6 isPrivate isLoopback isPrivateIP".split()
)
AWAY = frozenset(("ssrf", "open-redirect"))


# What is looked up by a value is there, so the value is one that somebody stored.
FINDS = re.compile(
    r"(?i)(?:find|look_?up|select|query)(?!.*(?:file|path))."
    r"|(?:get|load|fetch)"
    r"(?!.*(?:file|path|ur[il]|page|content|html|template|image|asset|doc))."
)


def known_record(flow, unit, site, argument, holds, depth):
    """const user = await db.user.findUnique({ where: { id } }); if (!user) return"""
    return frozenset((DOUBT,)) if holds else NOTHING


SAYS = re.compile(r"(?:is|has|allows?|can)(?=[A-Z_])")
REFUSED = re.compile(
    r"(?i)private|internal|loopback|local|blocked|denied|forbidden|reserved|unsafe|"
    r"invalid|bad|evil|ssrf|traversal|outside|external|absolute|disallowed|not_?allowed"
)


def says(name):
    """sanitizeRedirect(x) and getSafeUrl(x)"""
    found = GIVES_SAFE.match(name)
    if not found:
        return NOTHING
    file = (found[1] or found[2]).lower() in ("path", "file")
    return frozenset(("path-traversal",)) if file else AWAY


def proves(flow, unit, kind, holds=None):
    """isSafeUrl(x) and assertPublicUrl(x). A name like checkUrl does not say whether
    true or false is the good answer, so both are taken."""
    name = unit.name.rpartition(".")[2]
    if holds is not None and SAYS.match(name):
        if holds == bool(REFUSED.search(name)):
            return NOTHING
    if not kind:
        return says(name)
    if FINDS.match(name) and (holds or kind == "done" and "Throw" in name):
        return frozenset((DOUBT,))
    if ADDRESSED.match(name):
        return NOTHING if anywhere(flow, unit) else AWAY
    if PLACED.match(name):
        return frozenset(("path-traversal",))
    return frozenset(("ssrf",)) if looks_up(flow, unit) else NOTHING


def anywhere(flow, unit):
    """Whether a function only asks if an address has some text anywhere in it, as in
    url.includes("shop.example"), which https://evil.example/?shop.example has, too."""
    known, names = False, set()
    for site in unit.sites:
        name = site.name or _last(site)
        base = {(e[1][0], e[2]) for e in site.func if not e[0]}
        if name in ("includes", "indexOf") and base == {("param", (name,))}:
            known = True
        else:
            names.add(name)
    return known and not names - {"debug", "info", "log", "warn", "error"}


def looks_up(flow, unit, depth=0):
    """Whether a function looks at the address behind a host name, as a check against
    requests to the own network does."""
    known = flow.notes.get(("looks up", unit.id))
    if known is None:
        flow.notes["looks up", unit.id] = False
        known = any(
            {base[1].rpartition(".")[2], *path[-1:]} & LOOKS_UP
            for site in unit.sites
            for _, base, path, *_ in site.func
            if base[0] == "name" or path
            if isinstance(base[1], str)
        ) or (
            depth < 2
            and any(looks_up(flow, flow.units[i], depth + 1) for i in flow.called(unit))
        )
        flow.notes["looks up", unit.id] = known
    return known


# Checks of express-validator that stand beside the code that uses the input.
CHECKED = {
    "checkBody": "~node.request.body",
    "checkQuery": "~node.request.query",
    "checkParams": "~node.request.params",
    "sanitizeBody": "~node.request.body",
    "sanitizeQuery": "~node.request.query",
    "sanitizeParams": "~node.request.params",
}
PLACES = {
    "body": ("body",),
    "query": ("query",),
    "param": ("params",),
    "check": ("body", "query", "params"),
}
# The page a visitor comes from. Nobody but that page can send him back to it.
BACK = {
    f"~{start}.{name}": frozenset(("open-redirect",))
    for start in ("node.request.headers", "koa.context.headers", "koa.request.headers")
    for name in ("referer", "referrer")
} | {
    f"~{start}.{name}": frozenset((OAUTH,))
    for start in ("node.request.query", "node.request.body", "koa.context.query")
    for name in ("redirect_uri", "redirectUri")
}
CONVERTS = frozenset(
    "toInt toFloat toBoolean toDate toString escape trim ltrim rtrim normalizeEmail "
    "toLowerCase toUpperCase whitelist blacklist stripLow".split()
)
NARROW = frozenset(
    "isUUID isInt isNumeric isAlphanumeric isAlpha isMongoId isIn isBoolean isDecimal "
    "isFloat isHexadecimal isISO8601 isDate isEmail toInt toFloat toBoolean toDate "
    "isSlug isLocale isPort isIP isIn isMobilePhone isPostalCode".split()
)


def settles(flow, unit, name):
    """The rules for which this part of the request is safe where a function reads it."""
    own, before = _own_checks(flow, unit), flow.memo.get(("before", unit.id))
    if before is None:
        before = flow.notes["routes"].settled(unit, checks)
        flow.memo["before", unit.id] = before
    found = own.get(name, NOTHING)
    if CUT.fullmatch(name) and not _with_folders(flow):
        found |= frozenset(("path-traversal",))
    if name.startswith("~node.request.query") and _flat(flow, unit.id[0]):
        found |= ANY_TEXT
    while before and "." in name:
        found |= before.get(name, NOTHING)
        if WROTE in found:
            break
        name = name.rpartition(".")[0]
    return found - ({DOUBT, KNOWN, WROTE} if KNOWN in found else {WROTE})


# Libraries for uploads cut the folders from the name of a file.
CUT = re.compile(r"~node\.request\.files?\b.*\.(?:originalname|name)")


def _with_folders(flow):
    """Whether { preservePath: true } is written somewhere."""
    if "folders" not in flow.notes:
        flow.notes["folders"] = any(
            item[0] == ("preservePath",)
            for facts in flow.files.values()
            for unit in facts.units
            for site in unit.sites
            for value, _ in site.args
            for item in value
        )
    return flow.notes["folders"]


# From these versions on, ?a[$ne]=1 is a field "a[$ne]" and no object.
FLAT = {"express": 5, "@nestjs/platform-express": 11}


def _flat(flow, path):
    """Whether the query of a request holds texts only, by the versions that the app
    asks for."""
    known = flow.notes.setdefault("flat", {})
    needs, folder = flow.project.names.needs, posixpath.dirname(path)
    if folder not in known:
        found = [needs[folder]] if folder in needs else []
        while folder:
            folder = posixpath.dirname(folder)
            found += [needs[folder]] if folder in needs else []
        names = {name for one in found for name in one}
        nested = "qs" in names or not names & FLAT.keys()
        for one in found:
            for name in FLAT.keys() & one.keys():
                numbers = re.findall(r"(?<![\d.])\d+", one[name])
                nested |= not numbers or min(map(int, numbers)) < FLAT[name]
        known[posixpath.dirname(path)] = not nested and not _parses(flow)
    return known[posixpath.dirname(path)]


def _parses(flow):
    """Whether app.set("query parser", "extended") is written somewhere."""
    if "parses" not in flow.notes:
        flow.notes["parses"] = any(
            item[1] == ("const", "query parser") and not item[0]
            for facts in flow.files.values()
            for unit in facts.units
            for site in unit.sites
            for value, _ in site.args[:1]
            for item in value
        )
    return flow.notes["parses"]


def _own_checks(flow, unit):
    """{full name of a field of the request: rules that a check made it safe for}"""
    found = flow.notes.get(("settled", unit.id))
    if found is not None:
        return found
    found = flow.notes["settled", unit.id] = dict(BACK)
    for site in unit.sites if ASKED in unit.valid else ():
        for start, names in _chain(flow, unit, site):
            for name in names if start in CHECKED else ():
                field = f"{CHECKED[start]}.{name}"
                place = "loose", *field.split(".")[2:4]
                if ONLY_VALID not in unit.valid and SEEN in unit.valid:
                    continue  # the errors stop nothing
                sure = ONLY_VALID in unit.valid and place not in unit.valid
                labels = _narrow(site.name) | ANY_TEXT if sure else {DOUBT}
                found[field] = found.get(field, NOTHING) | labels
    return found


def _narrow(method):
    if method in NARROW:
        return ALWAYS
    return frozenset(("xss",)) if method == "escape" else NOTHING


def _does(method):
    if method in CONVERTS:
        return _narrow(method) | ANY_TEXT, False
    if method in ("matches", "custom"):
        return frozenset((DOUBT,)), True
    return ANY_TEXT if method == "isString" else _narrow(method), True


def _chain(flow, unit, site):
    """body("name").trim().isEmail(): the first call and what it got as text."""
    for _ in range(12):
        name = site.name or _last(site)
        if name in CHECKED or name in PLACES:
            texts = [e[1][1] for v, _ in site.args[:1] for e in v if e[1][0] == "const"]
            yield name, [text for text in texts if isinstance(text, str)]
            return
        value = flow.object(site)
        inner = [e[1] for e in value if e[1][0] == "call" and e[1][1] == unit.id]
        if len(inner) != 1:
            return
        site = unit.sites[inner[0][2]]


def checks(flow, unit, base):
    """(part, field, rules, waits) for each check in body("a").trim().isInt(). waits:
    the request goes on after an error, until somebody asks for the errors."""
    found, turned = [], False
    while base[0] == "call" and base[1] == unit.id:
        step = unit.sites[base[2]]
        turned |= step.name in ("not", "if")
        for start, names in _chain(flow, unit, step):
            for name in names if start in PLACES else ():
                for part in PLACES[start]:
                    found.append((part, name, *_does(step.name)))
        inner = [e[1] for e in flow.object(step) if e[1][0] == "call"]
        base = inner[0] if len(inner) == 1 else ("none",)
    for part, name, labels, waits in found:
        yield part, name, frozenset((DOUBT,)) if turned else labels, waits


# Answers. What is sent as JSON, as a stream of events or as an image is no page.
SAYS_TYPE = frozenset(
    ("setHeader", "header", "set", "type", "contentType", "writeHead")
)
TYPED = "Does this answer say a content type that is no page, such as text/plain?"
PAGES = re.compile(r"(?i)html|svg")


def answers(flow, unit):
    """The content types that a function writes down for its answer."""
    found = flow.notes.get(("types", unit.id))
    if found is None:
        found = flow.notes["types", unit.id] = set()
        for site in unit.sites:
            if site.name not in SAYS_TYPE:
                continue
            values = [value for value, _ in site.args]
            if site.name in ("type", "contentType"):
                found |= _texts(values[:1]) or {"?"}
                continue
            if len(values) > 1 and "content-type" in map(str.lower, _texts(values[:1])):
                found |= _texts(values[1:2]) or {"?"}
            for value in values:
                for at, base, *_ in value:
                    if at and at[-1].lower() == "content-type":
                        text = base[0] == "const" and isinstance(base[1], str)
                        found.add(base[1] if text else "?")
    return found


def response(unit, site):
    """The unit that got the response on which this is called. A function inside sees
    it as a variable of that unit. None if that is not known."""
    for _ in range(8):
        bases = [e[1] for e in site.func if e[1][0] in ("param", "var", "call")]
        if not bases:
            break
        if bases[0][0] != "call" or bases[0][1] != unit.id:
            return bases[0][1]
        site = unit.sites[bases[0][2]]
    return unit.id


def _texts(values):
    return {
        e[1][1]
        for value in values
        for e in value
        if e[1][0] == "const" and isinstance(e[1][1], str) and not e[0]
    }


ANY_ADDRESS = (
    "May a visitor make this server call any address, also one inside your network? If "
    "not, compare the host with a list."
)
UNUSED = "No file of the project loads this one. Is it still used?"
NO_BUFFER = (
    "Uploads go to the disk in this app, so a file has no buffer. Does this run?"
)
# Where a framework or a host looks for files by itself.
FOUND_BY_PLACE = re.compile(
    r"(?i)(?:^|/)(?:(?:api|pages|app|functions?|server|routes?|netlify|lambdas?|handlers?)/|"
    r"(?:middleware|proxy|index|main|server|app|\w*worker)\.[cm]?[jt]s$)"
)


def admits(flow, unit):
    """app.post("/a", signedIn, authorize("admin"), handler), and what the handler asks"""
    known = flow.notes.setdefault("admits", {})
    if unit.id not in known:
        if "role" not in flow.notes:
            others = {"owner", "unsure"}  # the owner of a record gets there as well
            asked = [
                route
                for route in flow.project.routes
                if "role" in route.checks and others.isdisjoint(route.checks)
            ]
            flow.notes["role"] = {(route.path, route.line) for route in asked}
        routes = flow.notes["routes"]
        ways = routes.ways(unit)
        verdicts = [{routes.for_admins(*step) for step in way} for way in ways]
        asks = (unit.id[0], unit.line) in flow.notes["role"]
        known[unit.id] = bool(verdicts or asks) and all(
            True in found or asks and False not in found for found in verdicts
        )
    return known[unit.id]


def wonders(flow, unit, sink, way):
    """The question for a result that may be meant like this, or never run."""
    if _unused(flow, unit, way[0].path):
        return UNUSED
    return ANY_ADDRESS if sink.rule == "ssrf" else None


def _unused(flow, unit, path):
    """Whether a file with handlers of requests is loaded by no other."""
    if "loaded" not in flow.notes:
        flow.notes["loaded"] = _loaded(flow)
    loaded = flow.notes["loaded"]
    if loaded is None or path in loaded or FOUND_BY_PLACE.search(path):
        return False
    while unit.outer and unit.outer[1]:
        unit = flow.units[unit.outer]
    if unit.id[0] != path or not REQUESTS & {*unit.params[:1]}:
        return False
    routes, first = flow.notes["routes"], flow.files[path].units[0]
    if unit.id in routes.found or any(r.path == path for r in flow.project.routes):
        return False
    return not any(  # http.createServer(handler)
        end[1] == ("unit", unit.id)
        for site in first.sites
        if not any(e[1][1] in ("exports", "module") for e in site.func)
        for value, _ in site.args
        for item in value
        for _, end in routes.ends(first, item)
    )


def _loaded(flow):
    """The files that others name, or None if some name is not written down."""
    found, names = set(), flow.project.names
    for path, facts in flow.files.items():
        module = names.modules.get(path)
        if module is None or facts.language not in ("javascript", "typescript"):
            continue
        sources = {source for source, _ in module.imported.values()}
        sources |= {source for _, source in module.exported.values() if source}
        sources |= {*module.stars, *module.passed}
        for unit in facts.units:
            for site in unit.sites:
                called = {site.name} | {e[1][1] for e in site.func if not e[2]}
                if called & {"readdirSync", "readdir", "glob", "globSync"}:
                    return None
                if called & {"require", "import"}:
                    texts = _texts([value for value, _ in site.args[:1]])
                    if not texts:
                        return None
                    sources |= texts
        found |= {names.locate(path, source) for source in sources}
    return found


def _on_disk(flow):
    """Whether multer writes every upload to the disk."""
    if "on disk" not in flow.notes:
        names = [
            (site.name or _last(site), bool(site.args))
            for facts in flow.files.values()
            for unit in facts.units
            for site in unit.sites
        ]
        memory = {("memoryStorage", False), ("memoryStorage", True), ("multer", False)}
        flow.notes["on disk"] = ("diskStorage", True) in names and not memory & {*names}
    return flow.notes["on disk"]


def excused(flow, unit, site, sink):
    """Whether something beside the input makes a dangerous call harmless."""
    api = sink.api
    if api == "express.send" and site.args:
        value = flow.solve(unit, site.args[0][0])
        plain = [i for i in value if i[1][0] in ("input", "param") and not i[0]]
        if any(i[0] for i in value) and all(i[3] and not i[4] for i in plain):
            return True  # an object, which express sends as JSON
    if api in ("express.send", "http.write", "http.end"):
        types, owner = answers(flow, unit), response(unit, site)
        while not types and unit.outer and unit.id != owner:
            unit = flow.units[unit.outer]
            types = answers(flow, unit)
        if types or api == "express.send":  # express says text/html by itself
            return bool(types) and not any(map(PAGES.search, types))
        value = flow.solve(unit, site.args[0][0]) if site.args else {}
        written = {i[4] for i in value} | {i[1][1] for i in value if i[1][0] == "const"}
        return False if any("<" in str(text) for text in written) else TYPED
    if api in ("express.sendFile", "express.sendfile") and len(site.args) > 1:
        # Fastify, and express with { root }: the folder is given apart.
        value = flow.solve(unit, site.args[1][0])
        return bool(value) and not any(i[0] or i[1][0] == "unit" for i in value)
    if sink.rule == "path-traversal" and _on_disk(flow):
        if any(i[2][-1:] == ("buffer",) for value, _ in site.args for i in value):
            return NO_BUFFER
    if sink.rule == "ssrf":
        for value, _ in site.args:
            for item in flow.solve(unit, value):
                if item[0][:1] == ("lookup",):
                    return True
            for item in value:
                if item[0] == ("dispatcher",) and not _ordinary(flow, item[1]):
                    return True
        return looked_up(flow, unit, site)
    return False


# Fields of which nobody can guess the value. { $ne: null } fits without knowing it.
SECRET = re.compile(
    r"(?i)(?:pass(?:word|wd|code|phrase)?|pwd|secret|otp|pin|signature)$|token|"
    r"(?:reset|verif|activat|confirm|invit|recover|magic|api|access|auth|session|licen[sc]e)"
    r"\w*(?:key|code|hash|id|link|string)$|(?<![a-z])(?:code|key)$"
)
# Fields that say who somebody is
PERSON = re.compile(r"(?i)(?:mail|user_?name|login|phone|mobile|nick(?:name)?|handle)$")
OWNED = re.compile(
    r"(?i)(?:^|[a-z_])_?id$|author|owner|creator|customer|member|sender|receiver"
)
MANY = frozenset("find updateMany deleteMany remove distinct".split())
CHANGES = frozenset(("updateMany", "deleteMany", "remove"))
EXPECTED = "Does the app refuse an object where this query expects a text?"


def weighed(sink, args):
    """What { $ne: null } instead of a text can do in a query depends on the field. It
    stands in for a secret, and it fits all records at once. For one record by its id
    it is worth no more than the id of another record."""
    method = sink.api.rpartition(".")[2]
    if sink.what != OPERATOR or method == "aggregate" or not args:
        return (sink,)
    fields = {}
    for item in args[0][0]:
        at, size = item[0], 1
        while at[size - 1 : size] and at[size - 1][:1] == "$" and len(at) > size:
            size += 2
        if len(at) == size:
            fields[at] = at[-1].rpartition(".")[2]
    found = [replace(sink, args=(0,))]
    for at, name in sorted(fields.items()):
        one = replace(sink, args=((0, *at),))
        if SECRET.search(name) or method in CHANGES and len(fields) == 1:
            found.append(one)
        elif PERSON.search(name) or method in MANY and OWNED.search(name):
            if method not in ("count", "countDocuments", "exists"):
                found.append(replace(one, check=EXPECTED))
    return found


def _ordinary(flow, base):
    """new Agent() of undici without options connects to every address."""
    if base[0] != "call":
        return False
    site = flow.units[base[1]].sites[base[2]]
    names = {e[1][1].rpartition(".")[2] for e in site.func if e[1][0] == "name"}
    return names == {"Agent"} and not site.args


def looked_up(flow, unit, site):
    """Whether the address of this request, or its host, was looked up before."""
    if not looks_up(flow, unit):
        return False
    wanted = _origins(flow, unit, site)
    for other in unit.sites:
        if other is site:
            continue
        name = other.name or _last(other)
        if name not in LOOKS_UP and not any(
            target[0] == "unit" and looks_up(flow, flow.units[target[1]], 1)
            for target, _ in flow.targets(unit, other)
        ):
            continue
        if wanted & _origins(flow, unit, other):
            return True
    return False


def _last(site):
    for _, base, path, *_ in site.func:
        if path:
            return path[-1]
        if base[0] == "name":
            return base[1].rpartition(".")[2]
    return ""


def _origins(flow, unit, site):
    return {
        item[1]
        for value, _ in site.args
        for item in flow.solve(unit, value)
        if item[1][0] in ("input", "param")
    }


def of_all(wanted):
    """list.every(ok), and !list.some((one) => !ok(one)), speak about each entry."""

    def proof(flow, unit, site, argument, holds, depth):
        if argument != -1 or holds != wanted:
            return NOTHING
        found = []
        for item in _given(flow, unit, site, depth):
            if item[1][0] != "unit" or item[0]:
                return NOTHING
            callee = flow.units[item[1][1]]
            first = 1 if callee.owner else 0
            labels = callee.holds.get((first, holds), NOTHING)
            labels = flow.labels(callee, labels, depth + 1)
            found.append(labels | proves(flow, callee, "test", holds))
        return frozenset.intersection(*found) if found else NOTHING

    return proof


PROOFS = {
    **dict.fromkeys(
        ("*.findUnique", "*.findFirst", "*.findOne", "*.findById", "*.findByPk"),
        known_record,
    ),
    "*.every": of_all(True),
    "*.some": of_all(False),
    "*.includes": in_list,
    "*.has": in_list,
    "*.hasOwnProperty": in_list,
    "*.indexOf": in_list,
    "*.startsWith": begins,
    "~pattern.test": matched,
    "~pattern.exec": matched,
    "*.match": matches,
}
WHITELIST = re.compile(r"/\[\^([^\]]*)\]\+?/g?[a-z]*")


# Two slashes at the start, which would name another host
DOUBLE = re.compile(r"/\\/(?:(?:\\/)?\+|\{2,\})/g|/\^\\/(?:\\/)?\+/g?")
ESCAPING = re.compile(r"/\(?\[(?=[^\]^]*<)(?=[^\]]*[\"&])[^\]^]*\]\)?/g[a-z]*")
OPENING = re.compile(r"</?|/(?:<|\[[^\]^]*<[^\]]*\])/g[a-z]*")


def _signs(flow, unit):
    """replace(/[&<>"]/g, (sign) => SIGNS[sign]) with what stands in that table"""
    given = [item[1] for item in flow.solve(unit, unit.returns)]
    texts = [str(base[1]) for base in given if base[0] == "const"]
    if any(re.search("[<>\"']", text) for text in texts):
        return NOTHING
    return frozenset(("xss" if texts and len(texts) == len(given) else DOUBT,))


def replaced(flow, unit, site, receiver, args, named):
    """x.replace(/[^a-z0-9]/g, "") and x.replace(/</g, "&lt;")"""
    if len(args) < 2:
        return None
    patterns = [i[1][1] for i in args[0][0] if i[1][0] in ("pattern", "const")]
    texts = [i[1][1] for i in args[1][0] if i[1][0] == "const"]
    labels = ANY_TEXT
    if len(patterns) == 1 and ESCAPING.fullmatch(str(patterns[0])):
        for one in [i[1][1] for i in args[1][0] if i[1][0] == "unit"][:1]:
            labels |= _signs(flow, flow.units[one])
    if len(patterns) == 1 and len(texts) == 1 and isinstance(texts[0], str):
        listed = WHITELIST.fullmatch(str(patterns[0]))
        if listed and "g" in patterns[0].rpartition("/")[2]:
            if not DANGER.search(listed[1].replace("\\-", "")) and "." not in listed[1]:
                labels |= EVERYTHING
            elif (
                "/" not in listed[1]
                and "\\S" not in listed[1]
                and "\\W" not in listed[1]
            ):
                labels |= {"path-traversal", "xss"}
        elif OPENING.fullmatch(str(patterns[0])) and "<" not in texts[0]:
            labels |= {"xss"}
        elif DOUBLE.fullmatch(str(patterns[0])) and texts[0] in ("", "/"):
            labels |= {"does not begin with //"}
    result = {}
    # What is put in stands somewhere inside, so it does not choose the beginning.
    given = [
        ({(*i[:4], UNKNOWN + i[4], i[5]): t for i, t in value.items()}, spread)
        for value, spread in args[1:]
    ]
    flow.through(unit, site, "?.replace", receiver, given, named, labels, result)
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
    "addEventListener": (),  # see listened
}

RULES = TABLES
RULES.starts = starts
RULES.special = SPECIAL
RULES.proofs = PROOFS
RULES.hands = HANDS
RULES.proves = proves
RULES.settles = settles
RULES.says = says
RULES.excused = excused
RULES.wonders = wonders
RULES.admits = admits
RULES.weighed = weighed
RULES.passes = frozenset(
    "replace replaceAll concat join parse stringify format trim padStart padEnd render "
    "from decode encode append add push unshift splice toString assign text wrap compile "
    "markdown parseInline renderInline renderSync resolve with fill".split()
)
