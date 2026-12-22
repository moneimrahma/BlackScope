"""The detector for missing sign-in, owner and role checks in Java.

It collects the facts of every route: who may come here, by annotations, by what stands
in front of all routes and by the code behind it, and which stored records it touches.
The rules of access then decide, as for every other language.
"""

import re
from dataclasses import replace
from time import monotonic

from . import access, weakness_java, weakness_java_gates
from .access import CREATE, DELETE, FILE, READ, UPDATE, Facts, Operation, Place
from .crypto_analysis import COMPLEX
from .weakness import CHECK, FOUND, RULES, Step, Weakness
from .weakness_access import CWE, WHAT
from .weakness_java_gates import OPEN, ROLE, SIGNED, UNSURE, Gates
from .weakness_java_routes import SERVLET, handlers, named
from .weakness_java_rules import BODY, FIELD, QUERY

NAME = "java-access"
SECONDS = 25
MAX_UNITS = 600
MAX_DEEP = 20
STORES = frozenset(
    "JpaRepository CrudRepository PagingAndSortingRepository ListCrudRepository "
    "ListPagingAndSortingRepository MongoRepository ReactiveMongoRepository "
    "ReactiveCrudRepository R2dbcRepository Repository JpaRepositoryImplementation "
    "JpaSpecificationExecutor BaseMapper Mapper IService ServiceImpl".split()
)
STORE_NAME = re.compile(r"(?:Mapper|Dao|DAO|Repository|Repo)$")
STORE_MARKS = frozenset(("Mapper", "Repository", "RepositoryRestResource"))
MANAGERS = frozenset(("EntityManager", "Session", "HibernateTemplate", "MongoTemplate"))
KINDS = (
    (
        DELETE,
        re.compile(r"(?:logic|batch|physical)?(?:delete|remove|destroy|purge)", 2),
    ),
    (
        READ,
        re.compile(r"(?:find|get|select|query|list|search|load|fetch|read|page)", 2),
    ),
    (
        UPDATE,
        re.compile(
            r"(?:batch)?(?:update|modify|edit|set|change|reset|disable|enable|merge|"
            r"saveOrUpdate|upsert|lock|unlock)",
            2,
        ),
    ),
    (CREATE, re.compile(r"(?:batch)?(?:save|insert|add|create|persist|put)", 2)),
)
# Changes that only keep track of who read something.
COUNTING = re.compile(r"(?i)view|read|hits?|count|visit|click|increment|time|last|log")
SQL = re.compile(
    r"(?is)^\W*(?:(delete\s+from|update|insert\s+into)\s+|select\b.*?\bfrom\s+)"
    r"[`\"\[]?([a-z_][\w.]*)"
)
SQL_KINDS = {"delete": DELETE, "update": UPDATE, "insert": CREATE}
SQL_CALLS = frozenset(
    "update execute query queryForObject queryForList queryForMap queryForRowSet "
    "batchUpdate prepareStatement executeQuery executeUpdate createNativeQuery "
    "createQuery createSQLQuery".split()
)
ID = re.compile(
    r"(?:.*(?:[iI][dD]s?|I[dD]s?|[uU]uid|UUID|[kK]ey|No|Code)|id|no|code|sn|name)"
)
FILTERS = frozenset(
    "page size status type limit offset sort lang locale pageNum".split()
)

ROLES = re.compile(
    r"(?i)role|perm(?!it)|admin|owner|(?<!copy)right|authorit|access(?!log)|"
    r"privilege|\bscope|haspri"
)
SIGNS = re.compile(r"(?i)login|logon|sign_?in|signed|auth|token|secured|subject|user")
MARKS_ROLE = frozenset(
    "Secured RolesAllowed RequiresPermissions RequiresRoles SaCheckRole "
    "SaCheckPermission DenyAll PreAuthorize PostAuthorize PreFilter".split()
)
MARKS_SIGNED = frozenset(
    "RequiresAuthentication RequiresUser SaCheckLogin Authenticated LoginRequired".split()
)
MARKS_OPEN = re.compile(
    r"(?i)anon|permitall|ignore(?:auth|token|login|security|url)|passtoken|noauth|"
    r"no(?:t)?login|public|saignore|skipauth|nottoken|notoken|requiresguest"
)
# A setting that turns the check of an annotation off, as in @Limit(login = false).
ASKING = re.compile(
    r"(?i)limit|login|auth|sign|need|required?|check|valid|enable|value"
)
MARKS_ELSE = re.compile(r"(?i)api|operation|swagger|log$|syslog|json|table|entity")
SELF = re.compile(
    r"(?i)(?:get|current|find|load|obtain|resolve|fetch|require|check|verify|valid(?:ate)?|"
    r"assert|has|is|ensure|parse|authenticate|authorize)\w*(?:login|logged|current|"
    r"session|principal|permission|permitted|perms|token|auth|role|owner|privilege|"
    r"subject|access|allowed|admin|remoteuser)\w*|authenticate\w*|authorize\w*"
)
SELF_SHORT = re.compile(
    r"get(?:User|Member|Customer|Account|Admin|LoginUser)(?:Id|Name|Info|Dto|DTO)?"
)
# A look-up of the owner of a pet or a house says nothing about who asks.
OWNERS = re.compile(r"(?i)(?:get|find|load|obtain|resolve|fetch|parse)\w*owner\w*")
LOGS = re.compile(r"trace|debug|info|warn|error|log|println|printf")
SESSION = frozenset(("getAttribute", "getValue"))
USER_TYPES = frozenset(
    "Principal Authentication UserDetails OAuth2User OidcUser Jwt SecurityContext "
    "KeycloakAuthenticationToken OAuth2AuthenticationToken JwtAuthenticationToken".split()
)
USER_MARKS = re.compile(r"(?i)user|login|principal|member|auth|session|account|admin")
ASKS = re.compile(
    r"(?:check|valid|is|has|exist|next|preview|count|list|get|find|query|search|select)"
    r"(?![a-z])|validate"
)
STAFF = "Routes beside this one look at who asks for such records. May everybody who is signed in do this?"
HIDDEN = "Not everything in front of this route or behind it was understood. Is there a check that is not seen here?"
ELSEWHERE = "No such check was seen for this route. Is there one in another place, or is it open on purpose?"
MISSING = access.SIGN_IN, access.OWNER, access.ROLE
REFUSED = "The project opens this address to everybody on purpose. Is that right for what it does?"


def wants(path, head):
    low = path.lower()
    return weakness_java.is_code(path) or low.endswith(weakness_java_gates.SETTINGS)


def read(file):
    if not weakness_java.is_code(file.path):
        return weakness_java_gates.settings(file)
    return weakness_java_gates.read(file.code().body)


def last(name):
    return name.removesuffix("()").rpartition(".")[2]


class Look:
    """What lies behind one route."""

    def __init__(self):
        self.operations, self.seen = {}, set()
        self.identity = self.role = self.verified = self.cut = False
        self.signed = False  # an annotation asks for a sign-in, and for no more


class Finder:
    def __init__(self, project):
        self.project = project
        self.space = weakness_java.classes(project)
        self.calls = weakness_java.calls(project)
        files = project.facts(NAME)
        self.gates = Gates(f for p, f in files.items() if not project.is_test(p))
        self.stores = {}
        self.end = monotonic() + SECONDS
        self.owned = {*self.owners()}
        self.hidden = set()  # routes that something unknown can protect

    def owners(self):
        """Records with a field for the one they belong to."""
        for facts in self.space.files.values():
            for name, shape in facts.classes.items():
                marks = {last(n) for n, _ in shape.marks}
                kept = marks & {"Entity", "Table", "TableName", "Document"}
                front = f".{facts.package}."
                kept = kept or any(
                    part in front for part in (".entity.", ".domain.", ".pojo.")
                )
                if kept and any(
                    access.OWNERS.fullmatch(f) and f not in ("profile", "account")
                    for f in shape.fields
                ):
                    yield access.model(name.rpartition(".")[2])

    # Stored records

    def store(self, kind):
        """The model that a class keeps, "" if it is not known, or None."""
        if kind not in self.stores:
            self.stores[kind] = self._store(kind)
        return self.stores[kind]

    def _store(self, kind):
        shape = self.space.shape(kind)
        if shape is None:
            return None
        bases = self.space.bases(kind)
        library = {last(name) for path, name in bases if path is None}
        name = shape.name.rpartition(".")[2]
        marks = {last(n) for n, _ in shape.marks}
        known = library & STORES
        if not known and not (
            shape.kind == "interface"
            and (marks & STORE_MARKS or STORE_NAME.search(name))
        ):
            return None
        for one in (kind, *(b for b in bases if b[0] is not None)):
            other = self.space.shape(one)
            for base, inner in zip(other.bases, other.inner, strict=False):
                if last(base) in STORES or STORE_NAME.search(last(base)):
                    given = inner[-1:] if last(base) == "ServiceImpl" else inner[:1]
                    for written in given:
                        target = self.space.resolve(one[0], written)
                        if target is not None and len(last(written)) > 1:
                            return access.model(last(written))
        return access.model(STORE_NAME.sub("", name))

    def operation(self, unit, site, given, method):
        """The Operations of one call."""
        for at, base, path, *_ in site.func:
            if at or not path:
                continue
            name = path[-1]
            for kind in self.calls.kinds(unit, base, path[:-1]):
                if kind[0] == "new":
                    own = self.space.methods(kind[1:], name, len(site.args))
                    if any(not u.open for u in own):
                        continue
                    model = self.store(kind[1:])
                    if model is None and own and given and self.elsewhere(kind[1:]):
                        # Reading is too common to say that it reaches stored records.
                        if any(k in (DELETE, UPDATE) for k in self.does(name)):
                            model = access.model(last(kind[2]))
                    if model is not None:
                        yield from self.record(name, model, site, given, method)
                elif kind[0] == "name" and last(kind[1]) in MANAGERS and site.args:
                    for value, _ in site.args[:1]:
                        for _, b, p, *_ in value:
                            for held in self.calls.kinds(unit, b, p):
                                if held[0] == "new":
                                    model = access.model(last(held[2]))
                                    yield from self.record(
                                        name, model, site, given, method
                                    )
            if name in SQL_CALLS and site.args:
                for one in site.args[0][0]:
                    text = one[1][1] if one[1][0] == "const" else one[4]
                    if isinstance(text, str) and (found := SQL.match(text)):
                        verb = (found[1] or "").split()
                        kind = SQL_KINDS[verb[0].lower()] if verb else READ
                        place = Place(unit.id[0], site.line, site.column)
                        table = access.model(found[2].rpartition(".")[2])
                        yield Operation(kind, table, place, "id" in given)
            if name == "transferTo" and self.uploads(unit, base, path[:-1], site):
                place = Place(unit.id[0], site.line, site.column)
                yield Operation(FILE, "", place)

    @staticmethod
    def does(name):
        return (kind for kind, wanted in KINDS if wanted.match(name))

    def elsewhere(self, kind):
        """Whether an interface has nothing in the project that does its work."""
        shape = self.space.shape(kind)
        if shape is None or shape.kind != "interface" or self.space.subs(kind):
            return False
        return not any("Client" in name for name, _ in shape.marks)

    def uploads(self, unit, base, path, site):
        """Whether transferTo writes a file here. A stream has a method of that name."""
        for value, _ in site.args:
            for _, held, *_ in value:
                if held[0] == "call" and "Stream" in self.called(
                    self.calls.units[held[1]].sites[held[2]]
                ):
                    return False
        kinds = [
            last(k[1]) for k in self.calls.kinds(unit, base, path) if k[0] == "name"
        ]
        return not kinds or any(re.search("File|Part|upload", name) for name in kinds)

    def record(self, name, model, site, given, method):
        kind = next(self.does(name), None)
        if kind is None or re.match(r"(?i)\w*count(?:$|By)|exist", name):
            return
        if kind == CREATE and method in ("PUT", "PATCH"):
            kind = UPDATE
        if method == "GET" and kind in (CREATE, UPDATE) and COUNTING.search(name):
            return
        chosen = "id" in given or "body" in given and kind in (UPDATE, DELETE)
        yield Operation(kind, model, site, chosen)

    # What the request brings

    def carries(self, unit, value, params, deep=0, seen=None):
        """ "id" and "body", if a value holds such input."""
        found, seen = set(), set() if seen is None else seen
        for _, base, path, *_ in value:
            key = base[:3]
            if base[0] not in ("param", "call", "var") or key in seen or deep > 12:
                continue
            seen.add(key)
            if base[0] == "param":
                if base[1] == unit.id and base[2] in params:
                    kind = params[base[2]]
                    found.add("id" if path and ID.fullmatch(str(path[-1])) else kind)
            elif base[0] == "var" and base[1] == unit.id:
                more = unit.vars.get(base[2], ())
                found |= self.carries(unit, more, params, deep + 1, seen)
            elif base[0] == "call" and base[1] == unit.id:
                site = unit.sites[base[2]]
                name = self.called(site)
                if name in ("getParameter", "getPathInfo", "getParameterValues"):
                    texts = [
                        e[1][1] for v, _ in site.args for e in v if e[1][0] == "const"
                    ]
                    if not texts or any(ID.fullmatch(str(t)) for t in texts):
                        found.add("id")
                    continue
                getter = re.match(r"get([A-Z]\w*)", name)
                parts = [v for v, _ in site.args]
                front = frozenset((a, b, p[:-1], *r) for a, b, p, *r in site.func if p)
                got = self.carries(unit, front, params, deep + 1, seen)
                if got and getter:
                    got = {"id"} if ID.fullmatch(getter[1]) else got - {"id"}
                found |= got
                for part in parts:
                    found |= self.carries(unit, part, params, deep + 1, seen)
        return found

    @staticmethod
    def called(site):
        return next((str(e[2][-1]) for e in site.func if e[2]), "")

    # Who comes here

    def uses(self, unit, number):
        """Whether a method does more with its user than to write the name to a log."""
        told, used = set(), set()
        for place, site in enumerate(unit.sites):
            front = frozenset((a, b, p[:-1], *r) for a, b, p, *r in site.func if p)
            parts = [front, *(value for value, _ in site.args)]
            if not any(self.carries(unit, part, {number: "user"}) for part in parts):
                continue
            if LOGS.fullmatch(self.called(site)):
                told |= {
                    base[2]
                    for v, _ in site.args
                    for _, base, *_ in v
                    if base[0] == "call"
                }
            else:
                used.add(place)
        name = "var", unit.id, unit.params[number]
        within = any(
            base[:3] == name or base[:3] == ("param", unit.id, number)
            for inner in self.calls.inner.get(unit.id, ())
            for site in self.calls.units[inner].sites
            for value in (site.func, *(value for value, _ in site.args))
            for _, base, *_ in value
        )
        return within or bool(used - told)

    def look(self, unit, params, method, found, deep=0):
        key = unit.id, frozenset(params.items())
        if key in found.seen:
            return
        if len(found.seen) > MAX_UNITS or deep > MAX_DEEP:
            found.cut = True
            return
        found.seen.add(key)
        self.marks(unit.notes, found)
        for number, site in enumerate(unit.sites):
            if site.kind == "return":
                continue
            given = set()
            for value, _ in site.args:
                given |= self.carries(unit, value, params)
            name = self.called(site)
            self.identity(unit, site, name, found)
            for one in self.operation(unit, site, given, method):
                place = one.place
                if not isinstance(place, Place):
                    place = Place(unit.id[0], site.line, site.column)
                key = one.kind, one.model, place
                old = found.operations.get(key)
                one = replace(one, place=place)
                if old is None or one.by_request > old.by_request:
                    found.operations[key] = one
            for target in self.calls.targets(unit, number):
                if target[0] != "unit":
                    continue
                callee = self.calls.units[target[1]]
                shift = callee.owner is not None and "static" not in callee.flags
                shift = callee.params[:1] == ["this"] if shift else False
                more = {}
                for index, (value, _) in enumerate(site.args):
                    got = self.carries(unit, value, params)
                    if got:
                        more[index + shift] = "id" if "id" in got else "body"
                if re.fullmatch(SELF_SHORT, name) and not self.is_getter(callee, name):
                    found.identity = True
                self.look(callee, more, method, found, deep + 1)
        for inner in self.calls.inner.get(unit.id, ()):
            self.look(self.calls.units[inner], {}, method, found, deep + 1)

    def is_getter(self, unit, name):
        field = name[3:4].lower() + name[4:]
        return (
            unit.owner is not None and self.space.field(unit.owner, field) is not None
        )

    def identity(self, unit, site, name, found):
        if name in SESSION:
            texts = [e[1][1] for v, _ in site.args for e in v if e[1][0] == "const"]
            if not texts or any(USER_MARKS.search(str(t)) for t in texts):
                found.identity = True
        elif name in ("getUserPrincipal", "getRemoteUser", "getSubject", "getContext"):
            found.identity = True
        elif name in ("isUserInRole", "hasRole", "hasAuthority", "isPermitted"):
            found.role = True
        elif name in ("checkRole", "checkPermission", "checkPermissions", "checkRoles"):
            found.role = True
        elif SELF.fullmatch(name) and not OWNERS.fullmatch(name):
            found.identity = True
        if re.search(
            r"(?i)verify\w*sign|valid\w*sign|check\w*sign|constructEvent", name
        ):
            found.verified = True

    def marks(self, marks, found):
        """What annotations of a method behind the route say."""
        kind = marked(marks)
        found.role |= kind == ROLE
        found.signed |= kind == SIGNED

    def is_unknown(self, path, name):
        """Whether the project itself makes this annotation, and it can be a check."""
        known = MARKS_ELSE.search(last(name))
        return not known and self.space.kind_of(path, name) == "@"

    def route(self, one):
        unit = one.unit
        facts = Facts(
            one.framework,
            one.method,
            Place(unit.id[0], unit.line or 1, 1),
            one.pattern,
            unit.name.rpartition(".")[2],
            "java",
        )
        said = marked(one.marks) or marked(one.above)
        gate, exact = self.gates.ask(one.method, one.pattern)
        look, params = Look(), {}
        for number, name in enumerate(unit.params):
            source, marks = one.inputs.get(number), named(unit.given.get(name, ()))
            if source in (BODY, FIELD):
                params[number] = "body"
            elif name in FILTERS or name == "this":
                continue
            elif (
                {"PathVariable", "PathParam"} & {*marks}
                or source
                and source is not QUERY
            ):
                params[number] = "id"
            elif ID.fullmatch(name) and one.framework != SERVLET:
                params[number] = "id"
        self.look(unit, params, one.method, look)
        if look.cut:
            self.project.partial(unit.id[0], COMPLEX)
        behind = {self.calls.units[key].id[0] for key, _ in look.seen}
        if (
            self.gates.veiled
            or look.cut
            or not behind.isdisjoint(self.project.parts)
            or any(self.is_unknown(unit.id[0], n) for n, _ in (*one.marks, *one.above))
        ):
            self.hidden.add(facts.place)
        known = False
        for number, name in enumerate(unit.params):
            kind = last(unit.types.get(number, ("",))[0])
            marks = [n for n in named(unit.given.get(name, ())) if USER_MARKS.search(n)]
            if kind in USER_TYPES or marks or re.match(r"(?i)(?:login|current)", name):
                known = True
                look.identity = look.identity or self.uses(unit, number)
        facts.operations = [*look.operations.values()]
        facts.role = said == ROLE or gate == ROLE or look.role
        facts.signed = facts.role or look.identity or look.signed or known
        facts.signed = facts.signed or SIGNED in (said, gate)
        facts.owner = look.identity
        facts.verified = look.verified
        facts.unsure = UNSURE in (said, gate)
        opened = said == OPEN or gate == OPEN and exact
        if said == OPEN and not look.identity and not facts.role:
            facts.signed = False
        return facts, opened


def marked(marks):
    """What the annotations say: ROLE, SIGNED, OPEN, UNSURE or None."""
    found = None
    for name, values in marks:
        name = last(name)
        texts = " ".join(str(t) for some in values.values() for t in some)
        if name == "PreAuthorize" and "permitAll" in texts or MARKS_OPEN.search(name):
            return OPEN
        if name == "PreAuthorize" and re.fullmatch(r"\W*isAuthenticated\(\)\W*", texts):
            found = found or SIGNED
        elif name in MARKS_ROLE:
            return ROLE
        elif name in MARKS_SIGNED:
            found = SIGNED
        elif MARKS_ELSE.search(name):
            continue
        elif ROLES.search(name) or any(ROLES.search(key) for key in values):
            flags = [some[0] for some in values.values() if len(some) == 1]
            if flags and all(flag is False for flag in flags):
                return OPEN if any(map(ASKING.search, values)) else SIGNED
            return ROLE
        elif SIGNS.search(name) and not name.endswith(("Mapping", "Param")):
            found = SIGNED
    return found


def connect(project):
    space = weakness_java.classes(project)
    if not space.files:
        return
    finder = Finder(project)
    every, opened = [], set()
    for one in handlers(space):
        if monotonic() > finder.end:
            project.partial(one.unit.id[0], COMPLEX)
            continue
        facts, is_open = finder.route(one)
        every.append(facts)
        if is_open:
            opened.add(facts.place)
    names = {facts.place: facts.name for facts in every}
    guards = finder.gates.guards.values()
    known = any(f.signed or f.role for f in every) or bool(finder.gates.chains)
    known = known or any(kind == SIGNED for kind, *_ in guards)
    models = {o.place: o.model for f in every for o in f.operations}
    # Making a user without a sign-in is how people join. This holds for this route only.
    joins = set()
    for f in every:
        if access.signs_up(f):
            made = {o.model for o in f.operations if o.kind == CREATE}
            for o in f.operations:
                saves = o.kind == UPDATE and f.method == "POST" and o.model in made
                if o.kind == CREATE or saves:
                    joins.add((f.place, o.place))
    # Records that a route beside this one looks at with the user in mind.
    personal = {(f.place.path, o.model) for f in every if f.owner for o in f.operations}
    roles = sum(f.role for f in every) > 2
    for result in access.judge(every, finder.owned, known):
        if result.rule not in RULES:
            continue
        if len(result.steps) < 2 and ASKS.match(names.get(result.place, "")):
            continue  # nothing is known of it but its name, and that only asks
        if result.rule == access.SIGN_IN and (
            (result.steps[0][0], result.steps[-1][0]) in joins
        ):
            continue
        certainty, question = result.certainty, result.question
        if result.rule == access.OWNER and roles:
            # Here roles decide who may do what, and staff see the records of others.
            model = models.get(result.place)
            near = (result.steps[0][0].path, model) in personal
            changes = result.reason.startswith("changes-")
            if not (changes and near and model in finder.owned):
                continue
            certainty, question = CHECK, STAFF
        if result.rule == access.SIGN_IN and result.place in opened:
            certainty, question = CHECK, REFUSED
        elif result.strength and result.steps[0][0] in finder.hidden:
            certainty, question = CHECK, HIDDEN
        elif certainty == access.FOUND and result.rule in MISSING:
            certainty, question = CHECK, ELSEWHERE
        facts = []
        if result.rule in (access.OWNER, access.ROLE):
            facts.append("needs-sign-in")
        if result.reason.startswith("reads-"):
            facts.append("read-only")
        if result.rule == access.ROLE and result.severity == access.HIGH:
            facts.append("changes-rights")
        if result.strength == 2 and question == result.question:
            facts.append("others-ask")
        start = result.steps[0][0] if result.steps else result.place
        yield Weakness(
            result.rule,
            result.place.path,
            result.place.line,
            FOUND if certainty == access.FOUND else CHECK,
            WHAT[result.reason],
            api=result.reason,
            column=result.place.column,
            steps=tuple(Step(p.path, p.line, text) for p, text in result.steps),
            question=question if certainty == CHECK else None,
            framework=result.framework or None,
            facts=tuple(facts),
            cwe=CWE.get(
                result.rule if result.rule != access.UNVERIFIED else result.reason
            ),
            key=f"{result.method} {names.get(start, '')}",
        )
