"""The detector for missing sign-in and owner checks, tokens, webhooks and addresses.

It keeps the text of code files packed, and reads those again that belong to a route.
"""

from . import access, access_routes, weakness_code
from .crypto_analysis import COMPLEX
from .weakness import CHECK, RULES, Route, Step, Weakness

NAME = "access"
SCHEMAS = (".prisma", ".sql")
WHAT = {
    "changes-without-sign-in": "This route changes stored records, and no sign-in check was seen on the way there.",
    "starts-program-without-sign-in": "This route starts a program with what the visitor sent, and no sign-in check was seen on the way there.",
    "starts-job-without-sign-in": "This route starts a job, and no sign-in check was seen on the way there.",
    "writes-file-without-sign-in": "This route writes or deletes a file with what the visitor sent, and no sign-in check was seen on the way there.",
    "reads-without-sign-in": "This route reads private records, and no sign-in check was seen on the way there.",
    "check-without-effect": "The sign-in check stands above the route decorator, so it does not run for this route.",
    "reads-record-of-others": "An id from the request chooses the record, and the signed-in user is not compared with its owner.",
    "changes-record-of-others": "An id from the request chooses the record to change, and the signed-in user is not compared with its owner.",
    "neighbours-need-sign-in": "The routes beside this one have a check in front of them, and this one has none.",
    "neighbours-need-role": "The user is signed in, but the role that the routes beside this one need is not asked for.",
    "admin-without-role": "The address is meant for administrators, but only a sign-in is asked for.",
    "webhook-not-verified": "This webhook acts on a message without checking its signature.",
    "token-not-verified": "The content of a token is read without checking its signature.",
    "token-check-switched-off": "The signature check of a token is switched off.",
    "token-algorithm-none": "Tokens without a signature are accepted, because the algorithm none is allowed.",
    "address-forwarded": "A limit counts by an address from a header, which a visitor may be able to set.",
    "address-shared": "A limit counts by the address of the connection. Behind a proxy that is the same for everybody.",
}


CWE = {
    access.ROLE: 862,
    "webhook-not-verified": 345,
    "token-not-verified": 347,
    "token-check-switched-off": 347,
    "token-algorithm-none": 347,
}


def wants(path, head):
    return bool(weakness_code.language(path, head)) or path.lower().endswith(SCHEMAS)


def read(file):
    if file.language is None:
        return access_routes.tables(file.content)
    return access_routes.pack(file.content)


def _app(project):
    """The routes of a project are followed once, for connect and for routes."""
    app = getattr(project, "access", None)
    if app is None:
        sources = project.facts(NAME)
        app = access_routes.App(sources, project.names.locate)
        app.found = app.facts(project.is_test)
        project.access = app
    return app


def connect(project):
    app = _app(project)
    results = app.judge(app.found)
    for path in sorted(app.partly):
        project.partial(path, COMPLEX)
    names = {facts.place: facts.name for facts in app.found}
    for result in results:
        if result.rule not in RULES:
            continue
        facts = []
        if result.rule in (access.OWNER, access.ROLE):
            facts.append("needs-sign-in")
        if result.reason.startswith("reads-"):
            facts.append("read-only")
        if result.rule == access.ROLE and result.severity == access.HIGH:
            facts.append("changes-rights")
        if result.strength == 2:
            facts.append("others-ask")
        if result.question == access.FROM_SERVICE:
            facts.append("from-service")
        start = result.steps[0][0] if result.steps else result.place
        yield Weakness(
            result.rule,
            result.place.path,
            result.place.line,
            result.certainty,
            WHAT[result.reason],
            api=app.library(result) + result.reason,
            column=result.place.column,
            steps=tuple(Step(p.path, p.line, text) for p, text in result.steps),
            question=result.question if result.certainty == CHECK else None,
            framework=result.framework or None,
            facts=tuple(facts),
            cwe=CWE.get(
                result.rule if result.rule != access.UNVERIFIED else result.reason
            ),
            key=f"{result.method} {names.get(start, '')}",
        )


def routes(project):
    """Every function that a visitor can reach, for the other detectors."""
    app = _app(project)
    for entry, facts in zip(app.entries, app.found, strict=False):
        handler = app.function(entry)
        if handler is None:
            continue
        function, unit = handler
        checks = [
            word
            for word in ("signed", "role", "secret", "owner", "verified", "unsure")
            if getattr(facts, word)
        ]
        yield Route(
            unit.path,
            function.name or "",
            function.line or 1,
            entry.framework,
            (),  # the input flow knows better which parameters hold input, and their types
            entry.method,
            entry.pattern or None,
            tuple(checks),
        )
