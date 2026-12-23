"""Rate and order the results of the weakness scan and recommend fixes, by fixed rules.

The rules read only the fixed names in an entry: class, cwe, api, framework, language,
certainty and facts. Nothing here opens, runs or contacts anything, no model is used and
no line of the scanned code gets into a text.
"""

import re
from hashlib import sha256

from . import weakness_fixes_javascript as javascript
from . import weakness_fixes_others as others
from . import weakness_fixes_python as python
from .crypto_brief import shown
from .weakness import CHECK, FOUND, HIGH, LOW, MEDIUM, SEVERITIES
from .weakness_advice import ADVICE, CHECKED, SOURCES, answer
from .weakness_fix import in_framework

SOURCES = SOURCES | javascript.SOURCES | python.SOURCES | others.SOURCES
TABLES = {
    "javascript": javascript.FIXES,
    "typescript": javascript.FIXES,
    "python": python.FIXES,
    "go": others.FIXES,
    "java": others.FIXES,
}
EVERY = (others.FIXES, javascript.FIXES, python.FIXES)

# These have the CWE number of another advice.
BY_NAME = {
    "github.all-write-rights": "limit-workflow-rights",
    "github.action-from-a-branch": "pin-actions",
    "github.action-from-a-branch-with-secrets": "pin-actions",
}
# Which advice belongs to a class if the result does not name one CWE number.
BY_API = {
    "sql-injection": (
        ("^(mongo|pymongo|motor)", "allow-only-plain-values-in-filters"),
    ),
    "code-injection": (
        ("template|jinja|render|ejs|handlebars|pug", "keep-input-out-of-templates"),
    ),
    "unverified-token-or-webhook": (
        ("webhook|stripe|svix|signature", "verify-webhook"),
    ),
    "secret-in-code": (("public|browser|vite", "keep-secret-on-server"),),
    "unsafe-transport": (("http://|plain|cleartext", "use-encrypted-connection"),),
    "unsafe-cookie-or-cors": (
        ("cors|origin", "close-cross-origin"),
        ("csrf|xsrf", "require-same-site-requests"),
        ("", "protect-session-cookie"),
    ),
    "debug-in-production": (("error|stack|trace", "hide-error-details"),),
    "unsafe-container": (("secret|env|copy|arg$", "keep-secret-out-of-image"),),
    "unsafe-workflow": (("run$|script|expression", "keep-event-text-out-of-scripts"),),
    "client-decides": (("price|amount|role", "set-price-on-server"),),
    "private-data-exposed": (("log|print|console", "keep-private-data-out-of-logs"),),
}
DEFAULT = {
    "code-injection": "stop-running-input-as-code",
    "sql-injection": "use-query-parameters",
    "unverified-token-or-webhook": "verify-token",
    "secret-in-code": "remove-secret-from-code",
    "unsafe-transport": "check-certificates",
    "debug-in-production": "switch-debug-off",
    "unsafe-container": "drop-container-rights",
    "unsafe-workflow": "do-not-run-foreign-code",
    "client-decides": "name-allowed-fields",
    "private-data-exposed": "return-only-public-fields",
    "known-vulnerable-dependency": "update-package",
}

# The first part of an api or a framework, as detectors name it: the key of a fix.
SAME = {
    "@prisma/client": "prisma",
    "drizzle-orm": "drizzle",
    "mysql": "mysql2",
    "better-sqlite3": "sqlite",
    "node:sqlite": "sqlite",
    "mongodb": "mongoose",
    "@supabase/supabase-js": "supabase",
    "@supabase/ssr": "supabase",
    "@clerk/nextjs": "clerk",
    "next.js": "next",
    "nextjs": "next",
    "nextauth": "next-auth",
    "document": "browser",
    "dom": "browser",
    "element": "browser",
    "window": "browser",
    "location": "browser",
    "innerhtml": "browser",
    "outerhtml": "browser",
    "insertadjacenthtml": "browser",
    "next.router": "browser",
    "http.end": "express",
    "res": "express",
    "@fastify/multipart": "fastify",
    "drf": "rest_framework",
    "starlette": "fastapi",
    "flask_login": "flask",
    "flask_cors": "flask",
    "pyyaml": "yaml",
    # A call of the language itself, also inside a framework.
    "fs": "javascript",
    "bun.file": "javascript",
    "deno": "javascript",
    "os": "python",
    "shutil": "python",
    "aiofiles": "python",
    "gorm.io/gorm": "gorm",
    "dockerfile": "docker",
    "docker-compose": "compose",
    "actions": "github",
    "github-actions": "github",
    "firebase.database": "firebase-database",
    "firebase.storage": "firebase-storage",
    "firebase.firestore": "firestore",
    "puppeteer": "browser.sandbox",
    "playwright": "browser.sandbox",
}
# What to show as well if a fix stands under one of these names, because the code does not
# say whether the app uses this library or has this need.
USUAL = {
    "verify-webhook": ("stripe", ("javascript", "python", "java", "go")),
    "check-certificates": ("database", ("javascript",)),
    "protect-session-cookie": ("express-session", ("express",)),
    "tie-record-to-user": ("prisma", ("javascript",)),
    "limit-addresses-the-server-calls": ("any-address", ("javascript", "python")),
}
# Causes that also occur in code for the browser, where the framework of the server does
# not help.
IN_THE_BROWSER = {"show-input-as-text", "limit-redirect-targets"}
# What to try for a framework that is built on another one.
BUILT_ON = {"next": "react", "nestjs": "express", "rest_framework": "django"}
# Titles in a report. A library that is not here goes by its own name.
NAMES = {
    "any-address": "If visitors may name any address",
    "browser": "In the browser",
    "browser.sandbox": "Browser in a container",
    "bun": "Bun",
    "clerk": "Clerk",
    "database": "For a connection to a database",
    "compose": "Docker Compose",
    "django": "Django",
    "docker": "Docker",
    "docker.mount": "Folders of the host",
    "docker.port": "Open ports",
    "docker.privileged": "Privileged mode",
    "docker.user": "User in the image",
    "drizzle": "Drizzle",
    "echo": "Echo",
    "express": "Express",
    "fastapi": "FastAPI",
    "fastify": "Fastify",
    "firebase-database": "Firebase Realtime Database",
    "firebase-storage": "Firebase Storage",
    "firestore": "Firestore",
    "fly": "Fly.io",
    "headers": "Headers",
    "next.secret-for-the-browser": "Next.js",
    "settings": "Settings files",
    "supabase.function-without-sign-in": "Supabase functions",
    "supabase.stored-view-open": "Supabase, materialized view",
    "supabase.view-shows-accounts": "Supabase, view of accounts",
    "vercel": "Vercel",
    "flask": "Flask",
    "gin": "Gin",
    "github": "GitHub Actions",
    "go": "Go",
    "gorm": "GORM",
    "gradle": "Gradle",
    "hono": "Hono",
    "httpx": "HTTPX",
    "java": "Java",
    "javascript": "JavaScript and TypeScript",
    "jinja2": "Jinja",
    "knex": "Knex",
    "maven": "Maven",
    "mongoose": "MongoDB and Mongoose",
    "multer": "Multer",
    "mybatis": "MyBatis",
    "mysql2": "MySQL2",
    "nestjs": "NestJS",
    "next": "Next.js",
    "next-auth": "NextAuth.js",
    "numpy": "NumPy",
    "pdm": "PDM",
    "pg": "node-postgres",
    "pipenv": "Pipenv",
    "poetry": "Poetry",
    "postgres": "Postgres.js",
    "prisma": "Prisma",
    "psycopg": "Psycopg 3",
    "psycopg2": "Psycopg 2",
    "python": "Python",
    "react": "React",
    "requests": "Requests",
    "rest_framework": "Django REST framework",
    "sequelize": "Sequelize",
    "spring": "Spring",
    "sqlalchemy": "SQLAlchemy",
    "sqlite": "SQLite",
    "sqlite3": "SQLite",
    "stripe": "Stripe",
    "supabase": "Supabase",
    "supabase.storage": "Supabase Storage",
    "svix": "Svix",
    "tarfile": "Archives with tarfile",
    "torch": "PyTorch",
    "typeorm": "TypeORM",
    "vite": "Vite",
    "vue": "Vue",
    "yaml": "PyYAML",
    "yarn": "Yarn",
    "zipfile": "Archives with zipfile",
}

NEEDS_ACCOUNT = "It needs an account. If everybody can sign up, treat it as high."
NEEDS_ADMIN = "It needs an admin account, or an admin who is tricked."
DEVELOPMENT = "It is used only during development."
# The route decides who can reach these, so a sign-in or admin check lowers them.
BEHIND_ROUTES = {
    "command-injection",
    "code-injection",
    "sql-injection",
    "path-traversal",
    "xss",
    "unsafe-deserialization",
    "missing-sign-in-check",
    "client-decides",
    "private-data-exposed",
    "open-database-rules",
}
HARDENING = "It only matters after another mistake. This is hardening."
ADDS = "Strangers can add entries, but not read others."
PARTLY = "Only a part of the data is open, or somebody must know the address of a file."
STORES = ("supabase", "firestore", "firebase-storage", "firebase-database")
# Start of an api: (severity, reason), where it is worse or milder than its class.
SPECIAL = {
    "docker.user": (LOW, HARDENING),
    "docker.privileged.host-namespace": (LOW, HARDENING),
    "docker.privileged.container-guard-off": (LOW, HARDENING),
    "docker.port.open-database-without-password": (
        HIGH,
        "Everybody can reach the database and needs no real password.",
    ),
    "docker.port": (
        MEDIUM,
        "Everybody can reach the database, but still needs its password.",
    ),
    "headers.any-origin-with-cookies": (
        LOW,
        "Browsers refuse this pair, so it opens nothing. A quick repair could.",
    ),
    "github.stranger-code-fetched": (
        MEDIUM,
        "The code of a stranger is fetched, but no step was seen that runs it.",
    ),
    "github.own-machine-for-strangers": (
        MEDIUM,
        "A stranger can run code on a machine of yours.",
    ),
    "github.action-from-a-branch-with-secrets": (
        MEDIUM,
        "The owner of the action must change it first, but then has your secrets.",
    ),
    **{f"{store}.policy-anyone-adds": (MEDIUM, ADDS) for store in STORES},
    **{f"{store}.rules-anyone-adds": (MEDIUM, ADDS) for store in STORES},
    **{f"{store}.rules-everyone-reads-files": (MEDIUM, PARTLY) for store in STORES},
    "supabase.view-without-rules": (MEDIUM, PARTLY),
    "supabase.stored-view-open": (MEDIUM, PARTLY),
    "supabase.storage.public-bucket": (MEDIUM, PARTLY),
}
ADVISORY = {
    "advisory-critical": (HIGH, "The advisory rates it as critical."),
    "advisory-high": (
        MEDIUM,
        "The advisory rates it as high. Nobody checked whether your app uses the weak part.",
    ),
    "advisory-moderate": (LOW, "The advisory rates it as moderate."),
    "advisory-low": (LOW, "The advisory rates it as low."),
}
MALICIOUS = "malicious"
PACKAGE = re.compile(r"(?:@[a-z0-9._-]{1,60}/)?[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}")
CHANGES_RIGHTS = "changes-rights"
FROM_SERVICE = "from-service"
PROBABLE = "probable"
FOLLOWED = frozenset(
    "sql-injection command-injection code-injection path-traversal ssrf xss open-redirect "
    "unsafe-deserialization".split()
)
OTHERS_ASK = "others-ask"
NOT_SEEN = {
    "missing-sign-in-check": "No other route was seen that asks for a sign-in before it touches the same records.",
    "missing-owner-check": "No other route was seen that checks whose record it is before it touches the same records.",
    "missing-role-check": "No other route was seen that checks the role before it touches the same records.",
}
LOWER = {HIGH: MEDIUM, MEDIUM: LOW, LOW: LOW}


def _starts(api):
    """The api and its beginnings up to each dot, the longest first."""
    parts = (api or "").lower().split(".")
    return [".".join(parts[:count]) for count in range(len(parts), 0, -1)]


def advice(entry):
    """The name in ADVICE that fits one entry."""
    rule, api = entry["class"], (entry["api"] or "").lower()
    if MALICIOUS in entry["facts"]:
        return "remove-malicious-package"
    if api in BY_NAME:
        return BY_NAME[api]
    named = [name for name, text in ADVICE.items() if text.rule == rule]
    if len(entry["cwe"]) == 1:
        for name in named:
            if entry["cwe"][0] in ADVICE[name].cwes:
                return name
    for pattern, name in BY_API.get(rule, ()):
        if re.search(pattern, api):
            return name
    return DEFAULT.get(rule, named[0])


def _framework(entry):
    """The framework of an entry as the tables name it, or ""."""
    name = (entry["framework"] or "").lower()
    return SAME.get(name, name)


def _language(entry):
    """The language of an entry as the tables name it, or ""."""
    language = entry["language"] or ""
    return "javascript" if language == "typescript" else language


def _candidates(entry, topic):
    """Names under which a fix may stand, the most exact one first."""
    names, framework = _starts(entry["api"]), _framework(entry)
    # Headers are best set where the framework of the app sets them.
    names.insert(0 if names[-1] == "headers" else len(names), framework)
    for name in map(lambda name: SAME.get(name, name), names):
        # Only a path is checked in the same way in every framework.
        if name not in TABLES or topic == "keep-paths-in-their-folder":
            yield name
        if name in BUILT_ON:
            yield BUILT_ON[name]
    yield _language(entry)


def fixes(entry, name):
    """Return (key, Fix) for one entry and the name of its advice, or None."""
    own = TABLES.get(entry["language"])
    tables = [own, others.FIXES] if own else EVERY
    for key in _candidates(entry, name):
        for table in tables:
            if key in table.get(name, {}):
                return key, table[name][key]
    return None


def _examples(entry, name):
    """Yield (heading, Fix) for one entry, in the way of its framework."""
    key, one = fixes(entry, name) or (None, None)
    if not one:
        return
    framework = _framework(entry)
    usual, beside = USUAL.get(name, (None, ()))
    both = [(key, one)]
    if key in beside:
        both += [
            (usual, table[name][usual])
            for table in EVERY
            if key in table.get(name, {}) and usual in table[name]
        ]
    for key, one in both:
        heading, own = NAMES.get(key, key), one
        if key != framework:
            own = in_framework(one, framework)
        if own.code != one.code:
            within = NAMES[framework]
            heading = within if key in TABLES else f"{heading}, in {within}"
        yield heading, own


def group(entry):
    """FOUND, PROBABLE or CHECK. Probable is what follows an input to a dangerous call."""
    steps = entry["steps"]
    follows = len(steps) > 1 and steps[0]["what"].startswith("Input")
    if entry["certainty"] == CHECK and entry["class"] in FOLLOWED and follows:
        return PROBABLE
    return entry["certainty"]


def severity(entry):
    """Return (high, medium or low, the reason in one sentence)."""
    level, reason = _severity(entry)
    asks = entry["certainty"] == CHECK and entry["class"] in NOT_SEEN
    # A check that is written and never runs is a mistake, whoever else asks.
    ignored = (entry["api"] or "").endswith("check-without-effect")
    if not asks or ignored or "development-only" in entry["facts"]:
        return level, reason
    if OTHERS_ASK in entry["facts"]:
        return level, "Other routes ask before they touch the same records."
    return LOWER[level], NOT_SEEN[entry["class"]]


def _severity(entry):
    name, facts = advice(entry), entry["facts"]
    text = ADVICE[name]
    level, reason = text.level, text.reason
    if MALICIOUS in facts:
        return level, reason
    if "development-only" in facts:
        return LOW, DEVELOPMENT
    for fact, rated in ADVISORY.items():
        if fact in facts:
            return rated
    if name == "check-role" and CHANGES_RIGHTS in facts:
        return HIGH, "Anybody with an account can change accounts, rights or settings."
    if text.rule == "unsafe-workflow":
        if "read-only" in facts:
            return (
                LOW,
                "Anyone can start it, but it has no secret and only read rights.",
            )
        if level == HIGH and entry["certainty"] == CHECK:
            return MEDIUM, "A person, a label or an environment may keep strangers out."
    starts = _starts(entry["api"])
    for start in starts:
        if start in SPECIAL:
            return SPECIAL[start]
    if name == "switch-debug-off" and starts[-1] in ("flask", "werkzeug"):
        return HIGH, "The debug page of Flask can run code on the server."
    if name == "keep-private-data-out-of-logs" and "browser-only" in facts:
        return LOW, "Only the visitor can read this log, in the own browser."
    if level == HIGH and text.rule in BEHIND_ROUTES:
        if "needs-admin" in facts:
            return MEDIUM, NEEDS_ADMIN
        if "needs-sign-in" in facts:
            return MEDIUM, NEEDS_ACCOUNT
    return level, reason


def _count(number, word):
    return f"{number} {word}{'' if number == 1 else 's'}"


def found(entries):
    files = len({entry["path"] for entry in entries})
    text = f"{_count(len(entries), 'place')} in {_count(files, 'file')}."
    checks = sum(entry["certainty"] == CHECK for entry in entries)
    if checks == len(entries):
        text += " Each needs an answer from you first."
    elif checks:
        text += f" {checks} of them {'needs' if checks == 1 else 'need'} an answer from you first."
    return text


def wanted(entry):
    """Whether an entry gets a recommendation. A secret in a test is still a secret."""
    return not entry["test_code"] or entry["class"] == "secret-in-code"


def _package(entry):
    """The name of the package without its version, or "" for the other classes."""
    if entry["class"] != "known-vulnerable-dependency":
        return ""
    return (entry["subject"] or "").rpartition(" ")[0]


def ordinary(package):
    """Whether a name reads like one of a package and not like a sentence or address."""
    path = package.removeprefix("@").replace(":", "/")
    return bool(PACKAGE.fullmatch(package) and shown(path))


def _named(name, package):
    """Return (ID, title) of a recommendation, for a package with its name.

    The name is data of the scanned project, so only an ordinary one is shown.
    """
    title = ADVICE[name].title
    if not package:
        return name, title
    plain = package.lower() if ordinary(package) else ""
    plain = re.sub(r"[^a-z0-9]+", "-", plain).strip("-")[:50]
    # A name that ends like a hash gets one too, so that no two packages share an ID.
    if plain != package or re.search(r"-[0-9a-f]{8}$", plain):
        plain = f"{plain}-{sha256(package.encode()).hexdigest()[:8]}".strip("-")
    return f"{name}-{plain}", f"{title}: {package}" if ordinary(package) else title


def _one(name, package, entries):
    text = ADVICE[name]
    rated = [severity(entry) for entry in entries]
    level, reason = min(rated, key=lambda pair: SEVERITIES.index(pair[0]))
    checks = [entry["id"] for entry in entries if entry["certainty"] == CHECK]
    chosen = dict(shown for entry in entries for shown in _examples(entry, name))
    if name == "check-sign-in":
        chosen |= {
            f"Webhook, {heading}": one
            for entry in entries
            if FROM_SERVICE in entry["facts"]
            for heading, one in _examples(entry, "verify-webhook")
        }
    used = {source for one in chosen.values() for source in one.sources}
    identity, title = _named(name, package)
    return {
        "id": identity,
        "class": text.rule,
        "severity": level,
        "severity_reason": reason,
        "title": title,
        "found": found(entries),
        "why": text.why,
        "could": text.harm,
        "replacement": text.replacement,
        "libraries": [f"{heading}: {one.text}" for heading, one in chosen.items()],
        "examples": [
            {
                "for": heading,
                "text": one.text,
                "code": one.code.rstrip("\n"),
            }
            for heading, one in chosen.items()
        ],
        "first_step": f"{answer(name)} {text.first_step}"
        if checks
        else text.first_step,
        "also_change": list(text.also_change),
        "check": text.check,
        "avoid": list(text.avoid),
        "sources": [s for s in SOURCES if s in used.union(text.sources)],
        "items": [entry["id"] for entry in entries],
        "check_items": checks,
    }


def recommend(entries):
    """Return (recommendations, sources) for the entries of weakness_scan.

    One recommendation stands for one cause, for packages for one package, and each entry
    is in at most one. They are
    sorted by severity, then those with something found before those with questions only.
    A result without a framework gets the fix for the one that others in its file name,
    or else for the only one that the results in the same language name.
    sources holds what the recommendations cite.
    """
    groups = {}
    frameworks, of_language = {}, {}
    for entry in filter(wanted, filter(_framework, entries)):
        frameworks[entry["path"]] = entry["framework"]
        of_language.setdefault(_language(entry), set()).add(_framework(entry))
    for entry in filter(wanted, entries):
        name = advice(entry)
        if not entry["framework"]:
            known = frameworks.get(entry["path"])
            only = of_language.get(_language(entry), ())
            one_only = _language(entry) and len(only) == 1
            if not known and one_only and name not in IN_THE_BROWSER:
                known = next(iter(only))
            entry = entry | {"framework": known}
        groups.setdefault((name, _package(entry)), []).append(entry)
    order = list(ADVICE)
    causes = sorted(groups, key=lambda cause: (order.index(cause[0]), cause[1]))
    result = [_one(*cause, groups[cause]) for cause in causes]
    certain = {entry["id"] for entry in entries if entry["certainty"] == FOUND}
    result.sort(
        key=lambda one: (
            SEVERITIES.index(one["severity"]),
            certain.isdisjoint(one["items"]),
        )
    )
    cited = {source for one in result for source in one["sources"]}
    return result, [
        {"id": name, "title": title, "url": url, "checked": CHECKED}
        for name, (title, url) in SOURCES.items()
        if name in cited
    ]
