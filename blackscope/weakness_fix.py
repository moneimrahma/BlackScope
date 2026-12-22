"""The form of one fix, shared by the tables of the languages."""

import re
from typing import NamedTuple


class Fix(NamedTuple):
    """How to repair one mistake with one library or framework.

    code is a short example in fixed text, or "" if words are enough.
    """

    text: str
    code: str
    sources: tuple


def fix(text, code, *sources):
    return Fix(text, code, sources)


SENT = r"return Response\.json\((.+), \{ status: (\d+) \}\);"
PLAIN = r"return Response\.json\((.+)\);"
WORDS = r"return new Response\('([^']+)', \{ status: (\d+) \}\);"
HEADER = r"request\.headers\.get\(('[^']+')\)"
RAW = r"await request\.text\(\)"
USER = r"\bsession\.user\.id\b"
ABORT = r"\babort\((\d+)\)"
EXPRESS = "\n\n// Express\n"

# How a framework answers and reads, where an example for a library or for the language
# is written for Next.js or Flask: (pattern, replacement) in this order.
WAYS = {
    "express": (
        (SENT, r"return res.status(\2).json(\1);"),
        (PLAIN, r"return res.json(\1);"),
        (WORDS, r"return res.status(\2).send('\1');"),
        (HEADER, r"req.get(\1)"),
        (RAW, "req.body"),
        (USER, "req.session.userId"),
    ),
    "fastify": (
        (SENT, r"return reply.code(\2).send(\1);"),
        (PLAIN, r"return reply.send(\1);"),
        (WORDS, r"return reply.code(\2).send('\1');"),
        (HEADER, r"request.headers[\1]"),
        (RAW, "request.body"),
        (USER, "request.session.userId"),
    ),
    "hono": (
        (SENT, r"return c.json(\1, \2);"),
        (PLAIN, r"return c.json(\1);"),
        (WORDS, r"return c.text('\1', \2);"),
        (HEADER, r"c.req.header(\1)"),
        (RAW, "await c.req.text()"),
        (USER, "c.get('user').id"),
    ),
    "nestjs": (
        (SENT, r"throw new HttpException(\1, \2);"),
        (PLAIN, r"return \1;"),
        (WORDS, r"throw new HttpException('\1', \2);"),
        (HEADER, r"req.get(\1)"),
        (RAW, "req.rawBody"),
        (USER, "req.user.id"),
    ),
    "fastapi": ((ABORT, r"raise HTTPException(status_code=\1)"),),
    "django": ((ABORT, r"return HttpResponse(status=\1)"),),
    "rest_framework": ((ABORT, r"return Response(status=\1)"),),
}
# Where the fields of a request stand, for an example that calls them body.
BODY = r"(?<![\w.'])body(?=\.\w|\))"
BODIES = {
    "express": "req.body",
    "fastify": "request.body",
    "hono": "await c.req.json()",
    "nestjs": "req.body",
}
# What the raw bytes of a request need besides: (words, source).
RAW_BODY = {
    "express": (
        " Put express.raw({ type: 'application/json' }) on this one route, and register the route before express.json. Then req.body holds the raw bytes.",
        "express-api",
    ),
    "fastify": (
        " Register the route in a plugin of its own, and call app.addContentTypeParser('application/json', { parseAs: 'buffer' }, (request, body, done) => done(null, body)) there. Then request.body holds the raw bytes.",
        "fastify-parser",
    ),
    "nestjs": (
        " Create the app with the option rawBody: true. Then req.rawBody holds the raw bytes.",
        "nest-raw-body",
    ),
}
OTHER_ABORT = " abort is a function of Flask. In another framework, answer with this status in its own way."
OTHER_WAY = " The example answers as in Next.js. Answer in the way of your own framework, in Express for example with res.status(400).json(...)."


def in_framework(one, framework):
    """The same fix with the answers of one framework, or with a note if it is unknown."""
    web, mark, own = one.code.partition(EXPRESS)
    if mark:
        only = {"next": web, "express": own}.get(framework)
        return one._replace(code=only) if only else one
    if framework in WAYS:
        code, text, sources = one.code, one.text, one.sources
        if framework in RAW_BODY and re.search(RAW, code):
            words, source = RAW_BODY[framework]
            text, sources = text + words, (*sources, source)
        for pattern, replacement in WAYS[framework]:
            code = re.sub(pattern, replacement, code)
        if (
            framework in BODIES
            and re.search(BODY, code)
            and "const body" not in one.code
        ):
            imports = re.match(r"(?:import .*\n+)*", code).end()
            line = f"const body = {BODIES[framework]};\n"
            code = code[:imports] + line + code[imports:]
        return Fix(text, code, sources)
    if framework != "next" and re.search("|".join((SENT, PLAIN, WORDS)), one.code):
        return one._replace(text=one.text + OTHER_WAY)
    if framework != "flask" and re.search(ABORT, one.code):
        return one._replace(text=one.text + OTHER_ABORT)
    return one
