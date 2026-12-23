"""Decide which routes lack a check. The same rules for every language.

A finder for one language reads the code and fills in one Facts for each route: what the
route does with stored records, and which checks stand in front of it. This module knows
no language. It turns the facts of the whole project into results, because some answers
need all of them: whether the app has a sign-in at all, and which records have an owner.
"""

import re
from dataclasses import dataclass, field, replace

READ, CREATE, UPDATE, DELETE = "read", "create", "update", "delete"
# What a route does outside the stored records.
FILE, PROGRAM, JOB = "file", "program", "job"
FOUND, CHECK = "found", "check"
HIGH, MEDIUM, LOW = "high", "medium", "low"
SIGN_IN = "missing-sign-in-check"
OWNER = "missing-owner-check"
UNVERIFIED = "unverified-token-or-webhook"
ADDRESS = "spoofable-or-shared-client-address"
ROLE = "missing-role-check"
CLASSES = (SIGN_IN, OWNER, ROLE, UNVERIFIED, ADDRESS)
# What a token or an address does wrong, see Facts.tokens and Facts.addresses.
UNSIGNED, OFF, NONE = "not-verified", "check-switched-off", "algorithm-none"
FORWARDED, SHARED = "forwarded", "shared"

PART = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
# Records that belong to somebody in nearly every app.
PRIVATE = frozenset(
    "user account customer client member order invoice payment payout transaction "
    "subscription billing card bank receipt refund message conversation chat thread "
    "inbox mail email note document doc file attachment upload patient appointment "
    "prescription diagnosis medical health employee salary payroll contract lead contact "
    "address booking reservation cart basket wallet balance transfer credential secret token key "
    "session notification invite invitation team organization organisation workspace tenant "
    "project report task todo ticket application candidate resume statement expense budget "
    "loan claim policy journal diary entry draft submission grade student enrollment profile "
    "membership password passport identity audit log setting preference webhook".split()
)
# Reading these without a sign-in is often meant, so it stays a question.
OFTEN_PUBLIC = frozenset(
    "profile file upload attachment project team organization organisation document doc "
    "thread entry setting log contact address application report member chat task todo note "
    "webhook key token policy notification".split()
)
KEPT = frozenset("session token log audit event migration".split())
# One person's, as soon as people sign in.
PERSONAL = frozenset(
    "note document doc file attachment upload task todo chat address entry report key "
    "token thread".split()
)
# Never private, whatever else the name has.
OPEN = frozenset(
    "product post article category tag blog page faq event menu recipe country currency "
    "city language locale plan price feature banner review rating testimonial announcement "
    "changelog release job course lesson movie book song sitemap feed template "
    "public published".split()
)
# Routes that work before anybody is signed in.
PUBLIC = frozenset(
    "login logout signin signout signup register registration forgot reset recover recovery "
    "verify verification confirm confirmation activate callback oauth oauth2 sso saml oidc "
    "webhook webhooks health healthz healthcheck ping status newsletter subscribe unsubscribe "
    "notice about imprint impressum nodeinfo privacy terms legal opensearch manifest favicon version "
    "waitlist contact feedback public csrf captcha otp magic token refresh authenticate "
    "authentication nextauth auth session sessions track tracking analytics pageview views "
    "view vote like likes metrics seed cron share shared embed preview checkout demo "
    "sitemap robots rss feed search trpc graphql mfa totp 2fa password invite "
    "invitation accept setup install onboarding".split()
)
OWN = frozenset("account profile me my mine self own dashboard".split())
SIGNING = frozenset(
    "login logout signin signout signup register registration forgot reset recover verify "
    "verification callback oauth oauth2 sso saml oidc authenticate authentication mfa totp "
    "2fa otp magic activate activation".split()
)
JOINED = re.compile(r"(?i)sign-?_?(in|up|out)|log-?_?(in|out)")
HOOK = frozenset(("webhook", "webhooks"))
# Services that send messages, when the address is only their name: POST /api/stripe
SENDERS = frozenset(
    "stripe paddle lemonsqueezy github gitlab bitbucket slack twilio sendgrid mailgun "
    "postmark resend svix clerk shopify paypal mollie razorpay paystack telegram".split()
)
OWNERS = re.compile(
    r"(?i)(?:user|owner|author|creator|created_?by|account|customer|member|tenant|org|"
    r"organi[sz]ation|workspace|team|patient|uploaded_?by|clerk|profile)_?(?:id)?"
)


@dataclass(slots=True, frozen=True)
class Place:
    path: str
    line: int = 1
    column: int = 1


@dataclass(slots=True)
class Operation:
    """One access to stored records.

    model: the name of the table or class. by_request: an id from the request chooses the
    record. tied: the signed-in user is part of the query. governed: rules in the database
    decide who may do this, as with a Supabase client that acts for the visitor. Without
    asked, a neighbour that compares the owner is found by the model alone. by_name: the
    record is chosen by a name that everybody knows, such as a username. shown: only what
    is published is read, or the visitor has to know a code.
    """

    kind: str
    model: str
    place: Place
    by_request: bool = False
    tied: bool = False
    governed: bool = False
    asked: frozenset = frozenset()  # names under which the visitor sent the ids
    by_name: bool = False
    shown: bool = False
    idle: bool = False  # it is only looked whether the record is there
    joined: bool = False  # a new record points to it, and nobody gets to see it
    holds: frozenset = frozenset()  # CONTACT, SECRET: what is in the fields it reads


@dataclass(slots=True)
class Facts:
    """What the code shows about one route or action.

    framework: a fixed name, such as "Express". method: "GET", or "ACTION" for a server
    action, "PAGE" for a page, "ANY" when all methods arrive. pattern: the address as it is
    written, empty if unknown. It is used to judge and is not printed. name: the function.

    signed: a sign-in is needed: the request is refused without one, or the user is part
    of the query. role: a role or permission is needed. secret: a secret that another
    server knows is needed. owner: the user is compared with the record, or a helper does.
    unsure: something here may check the visitor, but the code does not show what it does.
    No result then says that a check is missing. ignored: a check is written, but it has
    no effect, for example because it stands above the route decorator.

    group: what the routes around it share, such as a router or a file. Empty stands for
    the file. If the neighbours need a role and this one does not, that is a result.

    verified: a signature of the message is checked. tokens and addresses: pairs of a
    Place and one of the words above.
    """

    framework: str
    method: str
    place: Place
    pattern: str = ""
    name: str = ""
    language: str = ""
    test: bool = False
    operations: list = field(default_factory=list)
    signed: bool = False
    role: bool = False
    secret: bool = False
    owner: bool = False
    unsure: bool = False
    ignored: bool = False
    verified: bool = False
    tokens: list = field(default_factory=list)
    addresses: list = field(default_factory=list)
    guards: list = field(default_factory=list)  # Places of the checks that were seen
    group: str = ""
    distant: bool = False  # only a list of addresses says that a sign-in is needed
    message: bool = False  # it looks like a message from another service arrives here
    before: tuple = ()  # names of what stands in front, to compare it with neighbours
    partial: bool = False  # the user is looked up with an id, but not for every record
    handed: bool = False  # the whole request goes to something that is not shown
    matched: bool = False  # what the visitor sent is compared with the stored record
    loose: bool = False  # nothing shows that it is part of the running app
    cut: bool = False  # the calls behind it were not followed to their end


@dataclass(slots=True, frozen=True)
class Result:
    """rule: one of CLASSES. place: where to look first. steps: (Place, fixed text) in the
    order in which the request goes. reason: a fixed word for the recommendation. question:
    what a person has to answer, only with CHECK. strength: 2 if other routes ask before they
    touch the same records, 1 if something else speaks for a check here, 0 if nothing does.
    Nothing in it is text from the code."""

    rule: str
    certainty: str
    severity: str
    place: Place
    reason: str
    framework: str = ""
    method: str = ""
    language: str = ""
    test: bool = False
    steps: tuple = ()
    question: str | None = None
    strength: int = 0


MESSAGES = {
    READ: "Stored records are read here",
    CREATE: "A stored record is made here",
    UPDATE: "A stored record is changed here",
    DELETE: "A stored record is deleted here",
    FILE: "A file is written or deleted here, with what the visitor sent",
    PROGRAM: "A program is started here, with what the visitor sent",
    JOB: "A job for later is started here",
}
ENTRY = "The request arrives here"


def words(text):
    """The parts of a name in small letters: getUserById is get, user, by, id."""
    return [part.lower() for part in PART.findall(text[:400])]


def single(word):
    if word.endswith("ies") and len(word) > 4:
        return word[:-3] + "y"
    if word.endswith(("sses", "xes", "ches")):
        return word[:-2]
    return word[:-1] if word.endswith("s") and not word.endswith("ss") else word


def model(name):
    """One spelling for a table, a class and a variable of the same records."""
    parts = [single(part) for part in words(name)]
    while len(parts) > 1 and parts[-1] in (
        *("repository", "repo", "model", "service", "table", "schema", "store", "db"),
        *("controller", "collection", "entity", "dao", "view", "manager", "list"),
    ):
        parts.pop()
    return "_".join(parts)


def private(name, owned=()):
    """2 for records that belong to somebody, 1 if that is likely, 0 if not known."""
    if name in owned:
        return 2
    parts = name.split("_")
    if not name or OPEN.intersection(parts):
        return 0
    known = PRIVATE.intersection(parts)
    return 0 if not known else 1 if known <= OFTEN_PUBLIC else 2


def level_open(name):
    return bool(OPEN.intersection(name.split("_")))


def signs_up(facts):
    """A route without a sign-in that makes a user is how people join."""
    made = {o.model for o in facts.operations if o.kind == CREATE}
    return bool(made & {"user", "account", "member", "customer"})


def is_public(facts):
    parts = {*words(facts.pattern), *words(facts.name)}
    named = JOINED.search(facts.pattern) or JOINED.search(facts.name)
    return bool(named or PUBLIC & parts)


def is_webhook(facts):
    parts = words(facts.pattern)
    return bool(
        HOOK & {*parts, *words(facts.name)} or "hooks" in parts or _named(facts)
    )


def _named(facts):
    parts = words(facts.pattern)
    return facts.method == "POST" and bool(SENDERS.intersection(parts[-1:]))


FROM_SERVICE = (
    "Does another service send messages to this address? "
    "If so, where is the signature of each message checked?"
)


def _result(
    rule,
    certainty,
    severity,
    facts,
    reason,
    place=None,
    steps=(),
    question=None,
    strength=0,
):
    if rule == SIGN_IN and facts.message:
        question = FROM_SERVICE
    return Result(
        rule,
        certainty,
        severity,
        place or facts.place,
        reason,
        facts.framework,
        facts.method,
        facts.language,
        facts.test,
        ((facts.place, ENTRY), *steps),
        question if certainty == CHECK else None,
        strength,
    )


CONTACT, SECRET = "contact", "secret"
HELD = {
    CONTACT: re.compile(
        r"(?i)(?:\w*_)?(?:phone|mobile|e_?mail|address|street|birth_?da(?:te|y)|date_?of_?birth|"
        r"dob|ssn|social_?security|passport|iban)(?:_?(?:number|no|line_?\d|address|\d))?"
    ),
    SECRET: re.compile(
        r"(?i)\w*(?:access|refresh|auth|api|bot|bearer)_?(?:token|key)|"
        r"(?:\w*_)?(?:secret|password)(?:_?(?:key|hash))?"
    ),
}


def held(names):
    """What fields with these names tell about a person, or give access to."""
    names = {name[:80] for name in names if name}
    return frozenset(
        word for word, known in HELD.items() if any(map(known.fullmatch, names))
    )


REACHED = "Can this be reached in the running app? Nothing in the code shows it."
UNREAD = "Is there a check in the code behind this route that the scan did not follow?"
MANY = 12  # routes from which on a project should show who owns what
ORDER = {PROGRAM: 0, DELETE: 0, UPDATE: 1, FILE: 1, READ: 2, CREATE: 3, JOB: 4}


def _guarded(routes):
    """Which records only people who are known get to: {record: places of routes}."""
    found = {}
    for facts in routes:
        if facts.signed or facts.role or facts.secret:
            for operation in facts.operations:
                name = getattr(operation, "model", "")
                found.setdefault(name, set()).add(facts.place)
    return found


def _worth(facts, operation, level, asked, most):
    """Whether it is worth a question that this happens without a sign-in.

    asked: another route wants to know who it is before it touches the same records.
    most: so do most of the routes beside this one.
    """
    named = private(operation.model)
    # A profile can be there for everybody, but not with a phone number.
    telling = CONTACT in operation.holds and named > 0
    telling = telling or SECRET in operation.holds and operation.by_request
    clear = named == 2 or telling
    own = clear or bool(PERSONAL.intersection(operation.model.split("_")))
    if operation.kind == READ:
        if operation.shown or operation.by_name or facts.handed:
            return False
        if not (level or telling):
            return False
        # A page is often behind a check that stands elsewhere.
        if clear:
            return asked or facts.method != "PAGE"
        return asked and (own or most and not private(operation.model))
    if operation.kind == JOB:
        return True
    if facts.method in ("GET", "PAGE"):
        # Reading a page may count, or keep something for later.
        if operation.kind in (CREATE, UPDATE) and not clear:
            return False
        return operation.by_request
    if operation.kind == CREATE:
        # Orders, messages and accounts of people who are not signed in are common.
        return False
    # Nobody chooses what is changed, and nothing says that it is private.
    return bool(operation.by_request or level or operation.kind in (PROGRAM, FILE))


def _sign_in(facts, owned, has_sign_in, near, guarded):
    if facts.signed or facts.role or facts.secret or facts.unsure or facts.verified:
        return None
    if is_webhook(facts):
        return None
    if is_public(facts):
        return None
    best = None
    checked = [f for f in near if f.signed or f.role or f.secret]
    most = bool(checked) and 2 * len(checked) >= len(near)
    for operation in facts.operations:
        if operation.governed or operation.tied or operation.idle:
            continue
        if not operation.by_request and KEPT.intersection(operation.model.split("_")):
            continue  # part of signing in, or of keeping track
        level = private(operation.model, owned)
        asked = bool(guarded.get(operation.model))
        if not facts.ignored and not _worth(facts, operation, level, asked, most):
            continue
        if operation.kind == READ:
            # An author is no reason to hide what was written.
            level = private(operation.model)
            open_ = level_open(operation.model) or not private(operation.model, owned)
            if not level and open_ and SECRET not in operation.holds:
                continue
            # Whoever knows several ids that belong together was given them, as in a link.
            sure = level == 2 and not operation.by_name and not facts.matched
            sure = sure and not operation.shown
        else:
            sure = operation.kind not in (CREATE, JOB) and (
                level or operation.by_request
            )
            # Reading a page may tidy up, but then nobody chooses what is changed.
            if facts.method in ("GET", "PAGE"):
                sure &= operation.by_request and (level or operation.kind != UPDATE)
        # Another route that asks who it is before it touches the same records speaks for a
        # check here, more than a private name does or one beside this one that writes.
        # Whoever has the id of one record may be meant to see it, as with a booking.
        same = bool(guarded.get(operation.model, set()) - {facts.place})
        if operation.kind in (PROGRAM, FILE):
            same = False
            proof = len(checked) > 1 and most
        elif operation.kind == READ:
            same = proof = same and not operation.by_request
        else:
            chosen = operation.by_request and private(operation.model) == 2
            chosen = chosen and facts.method not in ("GET", "PAGE")
            same = same and bool(level)
            proof = (
                same
                or bool(level)
                and (
                    chosen or any(o.kind != READ for f in checked for o in f.operations)
                )
            )
        sure = sure and has_sign_in
        proof = proof and not facts.handed
        strength = 0 if not (sure and proof) else 2 if same else 1
        rank = -strength, not sure, ORDER[operation.kind]
        if best is None or rank < best[0]:
            best = rank, operation
    if best is None:
        return None
    (strength, guess, _), operation = best
    guess = guess or signs_up(facts) or any(o.tied for o in facts.operations)
    if operation.kind == READ and near:
        # Nothing here asks for a sign-in: these records may be meant for everybody.
        guess |= not any(f.signed or f.role or f.secret or f.unsure for f in near)
    writes = operation.kind != READ
    question = (
        "Is this meant to work for people who are not signed in?"
        if has_sign_in
        else "No sign-in was recognised in this project. Who can reach this app?"
    )
    return _result(
        SIGN_IN,
        # Only a check that is written and never runs is surely a mistake.
        FOUND if facts.ignored and has_sign_in else CHECK,
        MEDIUM if operation.kind in (CREATE, JOB) else HIGH,
        facts,
        "check-without-effect"
        if facts.ignored
        else "starts-program-without-sign-in"
        if operation.kind == PROGRAM
        else "writes-file-without-sign-in"
        if operation.kind == FILE
        else "starts-job-without-sign-in"
        if operation.kind == JOB
        else "changes-without-sign-in"
        if writes
        else "reads-without-sign-in",
        steps=((operation.place, MESSAGES[operation.kind]),),
        question=question,
        strength=0 if guess else -strength,
    )


def _compared(operation, near):
    """Whether a route beside this one compares the owner of the same record."""
    return operation.by_request and any(
        other.by_request
        and (other.model == operation.model or other.asked & operation.asked)
        for facts in near
        if facts.owner
        for other in facts.operations
    )


def _owner(facts, owned, many, near, kept, foreign):
    if not facts.signed or facts.owner or facts.role or facts.secret or facts.unsure:
        return
    named = {*words(facts.pattern), *words(facts.name)}
    if SIGNING & named or "public" in named:
        return  # here people show who they are, or it is open on purpose
    seen = set()
    around = any(o.tied and o.by_request and o.kind != CREATE for o in facts.operations)
    for operation in sorted(facts.operations, key=lambda o: ORDER[o.kind]):
        if operation.governed or operation.tied or not operation.by_request:
            continue
        if operation.kind not in (READ, UPDATE, DELETE) or operation.model in seen:
            continue
        if operation.model in foreign or operation.shown or operation.idle:
            continue
        level = private(operation.model, owned)
        beside = _compared(operation, near)
        if operation.kind == READ and not level and not beside:
            continue
        seen.add(operation.model)
        admin = "admin" in words(facts.pattern)
        # If owners have a field in this project, only a record with one is surely
        # somebody's.
        mine = level == 2 or PERSONAL.intersection(operation.model.split("_"))
        # An app of some size without such a field has one user, or does not show it.
        sure = bool(operation.model in owned or not owned and mine and not many)
        sure |= beside and (operation.kind != READ or level > 0)
        # The team is looked up here, and other routes look for the record in the team.
        writes = operation.kind != READ
        others = kept.get((operation.model, "any"), set()) - {facts.place}
        sure |= around and writes and bool(others)
        if not sure and not (writes and level):
            continue
        # Another route here ties the same records to the user. Who may read one is often
        # wider than who may change it.
        unknown = facts.distant and facts.method == "PAGE"
        unknown = unknown or facts.handed and facts.partial
        if unknown or many and not (owned or kept):
            continue  # too much of this route is not known, or the app has one user
        proof = others and (writes or private(operation.model) == 2)
        proof = proof or kept.get((operation.model, "one"), set()) - {facts.place}
        yield _result(
            OWNER,
            CHECK,
            MEDIUM,
            facts,
            "reads-record-of-others" if not writes else "changes-record-of-others",
            operation.place,
            ((operation.place, MESSAGES[operation.kind]),),
            "May every signed-in user do this with every record?",
            2
            if proof
            and not (admin or facts.distant or facts.partial or operation.joined)
            else 0,
        )


def _alone(facts, near, asks):
    """Nothing shows what this route does. It is the only one here without the role."""
    writes = facts.method not in ("GET", "PAGE")
    alike = [f for f in near if (f.method not in ("GET", "PAGE")) == writes]
    if len(asks) < 4 or 4 * len(asks) < 3 * len(near) or len(alike) < 2:
        return None
    if not all(f.role for f in alike) or facts.pattern in ("", "/"):
        return None  # the first page is often meant for everybody
    return _result(
        ROLE,
        CHECK,
        MEDIUM,
        facts,
        "neighbours-need-role",
        question="May every signed-in user do this, although the routes beside it need a role?",
    )


def _role(facts, near, owned):
    """near: the other routes of the group. A role that most of them need is missing."""
    known = [other for other in near if other.signed or other.role or other.unsure]
    asks = [other for other in known if other.role]
    around = len(asks) > 1 and 2 * len(asks) >= len(known)
    others = {
        o.model for f in near if not f.role for o in f.operations if o.kind != READ
    }
    kept = {o.model for f in asks for o in f.operations if o.kind != READ} - others
    mixed = {o.model for f in asks if f.owner for o in f.operations}
    shared = {name for other in asks for name in other.before}
    if facts.role or facts.secret or facts.owner or is_public(facts) or facts.verified:
        return None
    if facts.unsure and not (
        around and facts.before and shared.issuperset(facts.before)
    ):
        return None  # what is not understood here also stands in front of the others
    if not facts.signed and not facts.unsure:
        return None
    acts = [
        o
        for o in facts.operations
        if not (
            o.tied or o.governed or o.kind == JOB or o.kind == CREATE and facts.handed
        )
    ]
    if not acts:
        return _alone(facts, near, asks) if around and not facts.operations else None
    operation = min(acts, key=lambda o: ORDER[o.kind])
    writes = operation.kind != READ
    if any(_compared(o, near) for o in acts):
        return None  # what is missing is a look at the owner
    own = [o for o in facts.operations if o.tied]
    if own and (not writes or any(o.by_request for o in own)):
        return None  # the visitor works with what is his
    if around and not writes:
        # Members may often read what only a few may change.
        reads = [f for f in near if f.method in ("GET", "PAGE")]
        around = 2 * sum(f.role for f in reads) >= max(len(reads), 2)
    # Everything else here that changes these records needs a role.
    if operation.kind in (UPDATE, DELETE) and operation.model in kept - mixed:
        around |= not (operation.by_request and operation.model in owned)
    named = {*words(facts.pattern), *words(facts.name)}
    admin = "admin" in named
    if OWN & named and not admin and not any(o.by_request for o in acts):
        return None  # /account shows or changes the visitor's own
    if not around and not (admin and (writes or private(operation.model, owned))):
        return None
    if not writes and not private(operation.model):
        # Members may often read what only a few may change. It is a question only if
        # everything else that reads here asks for a role.
        reads = [f for f in near if f.method in ("GET", "PAGE")]
        if len(asks) < 3 or not reads or not all(f.role for f in reads):
            return None
    strong = {"user", "account", "role", "permission", "setting", "member", "config"}
    sure = writes and (
        operation.model in kept - mixed
        or strong.intersection(operation.model.split("_"))
    )
    # Who places an order for himself also lowers the stock.
    sure = sure and not any(
        o.kind == CREATE and o.tied and not KEPT.intersection(o.model.split("_"))
        for o in facts.operations
    )
    # Adding something is often open to more people than changing it.
    if operation.kind == CREATE:
        sure = operation.model in kept - mixed
    if around and not sure and (writes or private(operation.model) == 1):
        return None
    return _result(
        ROLE,
        CHECK,
        HIGH if writes and strong.intersection(operation.model.split("_")) else MEDIUM,
        facts,
        "neighbours-need-role" if around else "admin-without-role",
        None,
        ((operation.place, MESSAGES[operation.kind]),),
        "May every signed-in user do this, although the routes beside it need a role?"
        if around
        else "May every signed-in user use this address for administrators?",
        2
        if sure
        and around
        and operation.kind != CREATE
        and operation.model in kept - mixed
        else 0,
    )


def _beside(facts, near):
    """A route without any check, although nearly all routes around it have one."""
    if facts.signed or facts.role or facts.secret or facts.unsure or facts.verified:
        return None
    if (
        facts.owner
        or facts.method not in ("POST", "PUT", "PATCH", "DELETE")
        or is_webhook(facts)
        or is_public(facts)
    ):
        return None
    # All others that are not meant for everybody have the same check in front, and
    # nothing here says what this one does.
    near = [f for f in near if not is_public(f)]
    asks = all(f.signed or f.role or f.secret for f in near)
    if len(near) < 3 or not asks or facts.operations or facts.handed:
        return None
    fronts = [set(f.before) for f in near]
    if any(fronts) and not set.intersection(*fronts) - set(facts.before):
        return None
    return _result(
        SIGN_IN,
        CHECK,
        HIGH,
        facts,
        "neighbours-need-sign-in",
        question="Is this meant to work without the check that the routes beside it have?",
    )


def _webhook(facts):
    if not is_webhook(facts) or facts.verified or facts.signed or facts.secret:
        return None
    if facts.unsure or facts.role or facts.method in ("GET", "PAGE", "ACTION"):
        return None
    writes = [o for o in facts.operations if o.kind != READ]
    return _result(
        UNVERIFIED,
        FOUND if writes and not facts.handed and not _named(facts) else CHECK,
        HIGH if writes else MEDIUM,
        facts,
        "webhook-not-verified",
        steps=tuple((o.place, MESSAGES[o.kind]) for o in writes[:1]),
        question="Does something in front of this app check who sent the message?",
    )


def _others(facts):
    for place, word in facts.tokens:
        yield _result(
            UNVERIFIED,
            FOUND,
            HIGH,
            facts,
            "token-" + word,
            place,
            ((place, "The token is read here without a check of its signature"),),
        )
    for place, word in sorted(facts.addresses, key=lambda a: a[1] != FORWARDED)[:1]:
        forwarded = word == FORWARDED
        yield _result(
            ADDRESS,
            CHECK,
            MEDIUM if forwarded else LOW,
            facts,
            "address-" + word,
            place,
            ((place, "The limit counts by this address"),),
            "Does the server in front of this app always replace this header?"
            if forwarded
            else "Is there a proxy in front of this app? Then all visitors share its address.",
        )


def _kept(routes):
    """Which routes tie which records to the user: {(record, how): places of routes}.

    how: "any", or "one" when one record is read by an id that the visitor sent.
    """
    kept = {}
    for facts in routes:
        for operation in facts.operations:
            if not getattr(operation, "model", "") or operation.kind == CREATE:
                continue
            one = operation.kind == READ and operation.by_request
            if operation.tied or facts.owner and one:
                kept.setdefault((operation.model, "any"), set()).add(facts.place)
                if one:
                    kept.setdefault((operation.model, "one"), set()).add(facts.place)
    return kept


def _about(facts, others, owned, has_sign_in, many, kept, foreign, guarded, roles):
    """All results for one route."""
    role = _role(facts, others, owned) if roles else None
    entrance = _sign_in(facts, owned, has_sign_in, others, guarded)
    entrance = entrance or _beside(facts, others)
    records = () if role else _owner(facts, owned, many, others, kept, foreign)
    return [
        result
        for result in (entrance, _webhook(facts), role, *records, *_others(facts))
        if result is not None
    ]


def judge(routes, owned=(), has_sign_in=None, failed=None, foreign=(), roles=True):
    """Return the results for all routes of a project, each place and rule once.

    owned: names, as model() writes them, of records with a field for their owner.
    has_sign_in: whether the project has a sign-in, if the finder knows it otherwise.
    failed: a set that gets the paths of routes that could not be judged. foreign: names of
    records that are known to belong to nobody who can sign in.
    roles: whether to compare the roles of neighbours, if the language does not do it.
    """
    if has_sign_in is None:
        has_sign_in = any(facts.signed or facts.role for facts in routes)
    found, groups = {}, {}
    kept, guarded = _kept(routes), _guarded(routes)
    for facts in routes:
        groups.setdefault(facts.group or facts.place.path, []).append(facts)
    for facts in routes:
        near = groups[facts.group or facts.place.path]
        others = [f for f in near if f is not facts]
        try:
            results = _about(
                facts,
                others,
                owned,
                has_sign_in,
                len(routes) > MANY,
                kept,
                foreign,
                guarded,
                roles,
            )
        except Exception:
            if failed is None:
                raise
            failed.add(facts.place.path)
            continue
        for result in results:
            if facts.loose or facts.cut:
                question = REACHED if facts.loose else UNREAD
                if result.certainty == FOUND or result.strength == 2:
                    result = replace(result, certainty=CHECK, question=question)
                result = replace(result, strength=0)
            key = result.rule, result.place
            shares = result.rule == SIGN_IN and result.severity == MEDIUM
            if result.certainty == CHECK and (shares or result.method == "PAGE"):
                # Many pages that share one helper are one question, and so are routes
                # that all write down the same thing.
                key = result.rule, result.steps[-1][0]
            if result.rule == SIGN_IN and not has_sign_in:
                # Without any sign-in the app is one question, not one a route.
                key = result.rule, None
            known = found.get(key)
            rank = result.certainty == FOUND, result.strength
            if known is None or rank > (known.certainty == FOUND, known.strength):
                found[key] = result
    place = lambda r: (r.place.path, r.place.line, r.place.column, r.rule)  # noqa: E731
    return sorted(found.values(), key=place)
