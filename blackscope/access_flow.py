"""Follow a request through a project: who is known, what is checked, which records move.

This goes through the functions that a route reaches, also in other files. It does not
work out what the program does. It keeps marks on values, such as "comes from the
request" or "is the signed-in user", and writes down stored records and checks.
"""

import re
from dataclasses import dataclass, replace
from itertools import zip_longest

from .access import (
    CREATE,
    DELETE,
    FILE,
    FORWARDED,
    JOB,
    NONE,
    OFF,
    OWNERS,
    PROGRAM,
    READ,
    SHARED,
    UNSIGNED,
    UPDATE,
    Place,
    held,
    model,
    private,
    single,
    words,
)
from .access_reader import HOLDERS, Compare, From, Not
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
    Node,
    Return,
    Table,
    Try,
    Typed,
)
from .crypto_javascript_reader import Other

ENDS = re.compile(
    r"(?i)next|redirect|abort|not_?found|forbidden|unauthori[sz]ed|sendstatus|end|send|json|"
    r"status|throw.*|reject|exit|permanent_?redirect|code|deny|fail|error|"
    r"(?:permission|access)_?denied"
)
MAX_CALLS = 24  # functions inside each other
FEW_CALLS = 9  # the same in a project that takes long
MAX_STEPS = 60_000  # nodes for one route
MAX_DONE = 50_000  # calls that are remembered
LEFT = 40  # calls that are followed after something that may be a check
MAX_PATH = 8
MAX_PARTS = 2000  # values inside each other in a key for a call
MAX_NAME = 80  # letters of a name that are looked at
MAX_HOPS = 12  # files that pass a name on

# Marks of a value.
REQ = "request"  # chosen by the visitor
USER = "user"  # the signed-in user, or part of it
ROLE = "role"
CRED = "credential"  # sent by the visitor to show who he is; nothing is checked yet
REC = "record"  # out of the store
ENV = "secret"  # a setting of the server
ADDR = "forwarded"  # an address from a header
DEFAULT = "default"  # how a library counts if nothing else is said
PEER = "peer"  # the address of the connection
SERVICE = "service"  # a client that passes the rules of the database
NOBODY = frozenset()

REQUEST_PARTS = frozenset(
    "params query body nextUrl searchParams url json formData form args values data text "
    "GET POST FILES files file query_params path_params query_string view_args get_json "
    "arrayBuffer blob param queries parseBody valid kwargs rawBody raw path originalUrl "
    "bodyUsed stream get_data getvalue pathname content".split()
)
CREDENTIALS = frozenset(
    "headers cookies header META COOKIES authorization cookie signedCookies get_signed_cookie "
    "auth_header".split()
)
SAME_REQUEST = frozenset("req request raw_request _request ctx context event".split())
USERS = re.compile(
    r"(?i)(?:current_?|auth(?:enticated)?_?|session_?|signed_?in_?|logged_?in_?)?"
    r"(?:user|member|account|admin|customer|principal|identity|uid|staff)(?:_?(?:id|name|info|data|email))?"
    r"|auth|passport|logged_?in|is_?authenticated|jwt_?payload|token_?payload|email|sub"
)
ROLES = re.compile(
    r"(?i)(?:is_?|has_?)?(?:role|roles|admin|superuser|staff|super_?admin|permission|permissions|"
    r"role_?\w+|scope|scopes|org_?role|user_?role|access_?level|privileges?|moderator|rights|"
    r"capabilit(?:y|ies)|abilit(?:y|ies))s?"
)
DECIDES = re.compile(
    r"(?i).*(?:allow|permit|permission|role|can|access|authori[sz]e|own|policy|enforce).*"
)
ADDRESSES = re.compile(
    "url_for|url_path_for|reverse|reverse_lazy|redirect|path|re_path"
)
LOOKS = re.compile("(?:is|has|can|may|was|check|verify)(?:_|[A-Z])")
SEEN_BY_ALL = re.compile("(?i)public|published")
# Other words say so only in a field for who may see it, not in the status of a ticket.
WHO_SEES = re.compile("(?i)(?:[a-z]+_?)?(?:visibility|privacy|access)")
SEEN_AS_SAID = re.compile("(?i)approved|active|open|everyone|anyone")
FOR_ALL = re.compile(
    "(?i)(?:is_?)?(?:featured|published|public|visible|listed|approved)(?:_?at)?"
)
MAY = frozenset(
    "can may allow allows allowed permit permits permitted permission permissions authorize "
    "authorized authorise authorised enforce owns".split()
)
# What may be read before a signature is checked: how to check it, and until when.
PEEKS = frozenset("exp iss kid aud iat nbf alg header typ".split())
# Something in front of the views puts this on the request, by who is signed in.
TENANT = re.compile(
    r"(?i)(?:current_?)?(?:space|tenant|team|org|organi[sz]ation|workspace|company|household|"
    r"project|shop|issuer|api_?key_?(?:owner|user))(?:_?id)?"
)
# Functions of libraries, or that the code does not show, whose name says they check.
AUTH = re.compile(
    r"(?i).*(?:auth(?!or(?!iz|is))|(?:get|validate|verify|require|check|fetch|load|read|use|"
    r"current|server|iron|ensure|with).*session|sign_?ed_?in|log_?ged_?in|log_?in_?required|"
    r"current_?user|get_?user(?!s|_?by|_?with|_?name|_?list|_?model|_?agent|_?count)|get_?claims|(?:require|ensure|assert|with|need).*(?:user|admin|role|login|member|"
    r"account|permission)|(?:verify|validate|check|decode).*(?:token|jwt|user|access|credential|"
    r"api_?key)|jwt|passport|permission|is_?admin|admin_?only|protect|guard|access_?control|"
    r"can_?access|bearer|token_?required|roles?_?required|user_?passes_?test).*"
)
DB_SESSION = re.compile(
    r"(?!getSession$)(?i:(?:get|make|create|use|with|start)?_?(?:db|async|sync|sql|database)?_?session(?:_?(?:maker|local|factory))?|start_?session|session)"
)
# get_permission, set_token: they are about rights and do not say that they check them.
ABOUT_RIGHTS = re.compile(
    r"(?i)_?(?:get|fill|list|build|set|insert|update|create|delete|format|parse|migrate|normalize|"
    r"custom|count|add|remove|send|make|save|find)_?(?!.*(?:current|session|auth_?user|claims)).*"
)
SIGNATURE = re.compile(
    r"(?i)(?:verify|check|valid|assert|ensure|require|with).*(?:signature|qstash|webhook|hmac).*"
)
NO_CHECK = re.compile(
    r"(?i)(?:.*(?:denied|exception|error|forbidden|unauthori[sz]ed)|.*(?:csrf|xsrf|frame_?guard|throttl|rate_?limit|captcha|turnstile|_?schema|_?input|_?dto).*|"
    r"initialize|session|start_?session|create_?session|destroy_?session|cookie_?session|"
    r"clerk_?middleware|clerk_?express_?with_?auth|next_?auth|better_?auth|to_?next_?js_?handler|"
    r"to_?node_?handler|create_?auth.*|.*oauth.*(?:scheme|bearer|client).*|o_?auth.*|sign_?(?:in|up|out)|"
    r"log_?(?:in|out)(?:_?user)?|http_?bearer|api_?key_?(?:header|query|cookie)|http_?basic|"
    r"login_?manager|jwt_?manager|jwt|register.*|get_?auth_?url|author.*|serialize_?user|"
    r"deserialize_?user|set_?auth.*|set_?access_?token|create_?(?:access_?)?token|create_?jwt|"
    r"auth_?provider|session_?provider|use_?user|use_?auth|.*router|.*service|get_?users)"
)
THROWS = re.compile(
    r"(?i)(?:require|ensure|assert|enforce|protect|must|verify|authenticate|authorize|check|"
    r"validate|with|guard|only|is_?admin|admin).*|.*(?:required|only|guard)|(?:express_?|koa_?)?jwt|bearerauth|basicauth"
)
ALLOWS = re.compile(
    r"(?i)(?:can|cannot|may|authorize|allow|ensure|assert|require|check|verify|has|is|user|enforce)_?.*"
    r"(?:access|owner|owns|ownership|permission|permitted|perm|member|membership|belongs|allowed|"
    r"authorized|can|edit|view|role|policy)s?.*|can|cannot|authorize|owns|equals|includes|has|"
    r"contains|has_perm|has_object_permission|check_object_permissions|enforce"
)
VERIFIES = re.compile(
    r"(?i)construct_?event(?:async)?|.*(?:verify|validate|check|valid|compare).*(?:signature|"
    r"webhook|hmac).*|(?:verify|validate)_?(?:request|payload|event|headers?|message)|"
    r".*signature.*(?:valid|verify|check|match).*|compare_?digest|"
    r"timing_?safe_?equal|unwrap|verify_?key|parse_?event|unsign.*|.*unsign"
)
DIGEST = re.compile("(?i)sig|digest|hmac|hash|mac$|expected|computed|calculated")
# Without a record these do not come back.
INSISTS = re.compile(
    r"(?i).*_?or_?(?:throw|fail|404|abort)|one|scalar_?one|one_?or_?raise"
)
LOGS = frozenset("console logger log logging winston pino print".split())
SENT = frozenset("body json formData form query params searchParams args".split())
PRIVILEGED = re.compile(r"(?i)(?:super_?)?admin(?:istrator)?|superuser|moderator|staff")
STORE = re.compile(r"(?i)_?(?:db|database|conn|connection|cursor|pool|sql|pg)")
# Decorators that check nothing.
PLAIN = frozenset(
    "property staticmethod classmethod wraps lru_cache cache cached_property contextmanager "
    "asynccontextmanager override overload abstractmethod dataclass fixture validator "
    "field_validator model_validator receiver task shared_task atomic setter".split()
)
METHODS = frozenset(
    "get post put patch delete route api_route websocket middleware setter getter task".split()
)
STRINGS = frozenset(
    "replace split trim slice substring strip lstrip rstrip lower upper toLowerCase toString "
    "startswith startsWith removeprefix get has log info debug warn warning error print decode "
    "encode string str String parse at pop json status send int Number parseInt Boolean bool len "
    "partition test match append set exists".split()
)
# shelf.raise_not_deletable(user), note.visible_to(user)
CASTS = frozenset("Number parseInt String int str UUID BigInt ObjectId".split())
SAME_TEXT = frozenset("toString trim strip lower upper toLowerCase toUpperCase".split())
RECORD_CHECKS = re.compile(
    r"(?i)(?:raise|check|ensure|assert|require|verify|is|can|has|user)_?.*|"
    r".*(?:able|allowed|visible|belongs)_?(?:to|by|for)?"
)
RECORD_RAISES = re.compile(
    r"(?i)(?:raise|check|ensure|assert|require|verify|can|may)_?.*"
)
LIMITS = re.compile(
    r"(?i).*(?:rate_?limit|limiter|throttle|attempt|brute|lockout|too_?many|ban(?:ned)?$|blocked|failures).*"
)
# A plain list or map that counts visits: hits[ip] += 1
COUNTERS = re.compile(
    r"(?i)\w*(?:hits|buckets?|counters?|counts|visits|windows|requests)|seen|limits?"
)
LIBRARY_LIMIT = re.compile(r"(?i)(?:express[_-]?)?rate[_-]?limit(?:er)?")
FORWARD = frozenset(
    "x-forwarded-for x-real-ip x-client-ip forwarded true-client-ip "
    "http_x_forwarded_for http_x_real_ip x_forwarded_for x_real_ip".split()
)
ROOTS = re.compile(
    r"(?i).*(?:prisma|db|database|knex|orm|repo|repository|model|models|collection|client|pool|conn|"
    r"connection|tx|trx|manager|mongo|mongoose|sequelize|drizzle|store|dao|entities|payload|sql|sqlite|pg|"
    r"postgres|cursor|cur|supabase|engine|session|transaction|table)"
)
ONLY_ROOT = re.compile(
    r"(?i)(?:this|self|ctx|context|prisma|_?db|database|knex|orm|client|tx|trx|\$?transaction|pool|conn|connection|"
    r"em|entity_?manager|manager|mongo|mongoose|sequelize|drizzle|query|models?|\(\)|\w*prisma\w*|"
    r"\w*client|session|repo|repository|default|supabase\w*|req|app|locals|state|store|with|\$extends|c|"
    r"payload|server|fastify|instance|datasource|data_?source|globalthis|global|cursor|engine)"
)
CLIENT = re.compile(r"(?i)\w*prisma\w*|_?db|database|tx|trx|orm|query|\(\)")
READS = frozenset(
    "findUnique findUniqueOrThrow findFirst findFirstOrThrow findMany groupBy findOne findById "
    "findByPk findAll findAndCountAll findOneBy findOneOrFail findBy findAndCount "
    "findOneByOrFail findByIds find aggregate count".split()
)
UPDATES = frozenset(
    "update updateMany upsert updateOne findByIdAndUpdate findOneAndUpdate replaceOne "
    "findOneAndReplace updateManyAndReturn increment decrement".split()
)
DELETES = frozenset(
    "delete deleteMany deleteOne findByIdAndDelete findByIdAndRemove findOneAndDelete destroy "
    "remove softDelete softRemove".split()
)
CREATES = frozenset(
    "create createMany insertMany insertOne insert bulkCreate createManyAndReturn save".split()
)
KINDS = {
    **dict.fromkeys(READS, READ),
    **dict.fromkeys(UPDATES, UPDATE),
    **dict.fromkeys(DELETES, DELETE),
    **dict.fromkeys(CREATES, CREATE),
}
# These names are common outside databases, so the object in front has to look like one.
LOOSE = frozenset(
    "find aggregate count update upsert delete remove destroy create insert save increment "
    "decrement groupBy findAll".split()
)
BY_ID = frozenset(
    "findById findByPk findByIdAndUpdate findByIdAndDelete findByIdAndRemove get get_or_404 "
    "get_one doc findByIds".split()
)
# What the later calls of a query do to it.
FILTERS = frozenset(
    "where andWhere orWhere eq match filter filter_by is in or contains whereIn get doc get_or_404 "
    "first_or_404 all run get_one get_one_or_none exclude having find findOne some and_ in_ "
    "has pop innerJoin leftJoin join textSearch containedBy params bind execute".split()
)
CHAIN = {
    **KINDS,
    **dict.fromkeys(
        "first one one_or_none scalar scalars all get exists fetchone fetchall values_list "
        "select single maybeSingle limit order_by orderBy execute getOne getMany first_or_404 "
        "get_or_404 paginate last latest earliest toArray some every map pluck has".split(),
        READ,
    ),
    **dict.fromkeys(
        "bulk_create get_or_create push append add unshift insert_one insert_many".split(),
        CREATE,
    ),
    **dict.fromkeys(
        "set update_or_create update_one update_many bulk_update".split(), UPDATE
    ),
    **dict.fromkeys(
        "del pop clear delete_one delete_many splice find_one_and_delete".split(),
        DELETE,
    ),
}
SQL = re.compile(
    r"(?is)\s*(?:with\b.*?\)\s*)?(select|insert|update|delete|replace)\b(?:.*?\b(?:from|into)\s+|"
    r"\s+(?:or\s+\w+\s+into\s+)?)[\"`\[]?(?:\w+[\"`]?\.[\"`]?)?([a-z_]\w*)"
)
COUNTED = re.compile(r"(?i)\s*select\s+(?:count|exists)\s*\(")
WRITTEN_OUT = re.compile(
    "(?i)(?:as|to)_?(?:dict|json|object)|serialize|model_dump(?:_json)?"
)
FROM = re.compile(r"(?i)\bfrom\b")
FIELD = re.compile(r"[A-Za-z_]\w*")
MAX_LIST = 4000  # letters of a list of fields
MAX_HELD = 1000
WHERE = re.compile(r"(?i)\bwhere\b(.*)", re.S)
SIGNS = re.compile(r"\?|%s|\$(\d{1,4})\b")
COLUMN = re.compile(r"(?i)([a-z_]\w*)[\"`\])]*\s*(?:=|in\b|<@|~~|like\b)")
SQL_KINDS = {
    "select": READ,
    "insert": CREATE,
    "replace": UPDATE,
    "update": UPDATE,
    "delete": DELETE,
}
FILES = frozenset(
    "writeFile writeFileSync appendFile appendFileSync createWriteStream unlink unlinkSync "
    "rmSync rm rename renameSync outputFile remove rmtree write_text write_bytes".split()
)
RUNS = frozenset(
    "exec execSync execFile execFileSync spawn spawnSync Popen check_output check_call "
    "system popen create_subprocess_exec create_subprocess_shell".split()
)
COUNTS = frozenset(("count", "exists", "aggregate"))
QUERIES = frozenset(
    "query execute executemany raw $queryRaw $executeRaw $queryRawUnsafe $executeRawUnsafe "
    "prepare unsafe run get all each exec fetch fetchrow fetchval fetch_one fetch_all sql "
    "exec_driver_sql one oneOrNone any none many manyOrNone text scalar scalars values "
    "queryRow select begin".split()
)
IDS = re.compile(r"(?i)id|pk|uuid|guid|key|number|.*[a-z_]id|.*Id|.*_?uuid|.*_pk|_id")
# The visitor sends the password of the account he works with.
PASSWORDS = re.compile(
    r"(?i)(?:check|verify|compare|validate|is_?valid|match)_?password(?:_?hash)?|password_?(?:verify|matches)"
)
COMPARES = frozenset("eq like ilike arrayContains equal".split())
JOINS = frozenset("and or and_ or_ Q not not_".split())
TABLES = frozenset(
    "pgTable sqliteTable mysqlTable table define model pgTableCreator createTable".split()
)
SEARCHES = frozenset(
    "select insert update delete exists get_object_or_404 get_list_or_404 aget_object_or_404".split()
)
STORES = frozenset(("Map", "dict", "defaultdict", "OrderedDict", "list", "Set"))


@dataclass(slots=True, eq=False)
class Query:
    """A stored record or a list of them on its way through calls."""

    model: str
    place: Place
    kind: str | None = None
    marks: frozenset = NOBODY
    by_request: bool = False
    governed: bool = False
    memory: bool = False
    of: object = None  # the class of the records, as a Value
    keys: frozenset = NOBODY  # fields that are looked for
    asked: frozenset = NOBODY  # names of what the visitor sent and is looked for
    own: bool = False  # the new record gets the user as its owner
    shown: bool = False  # only what everybody may see is looked for


@dataclass(slots=True, eq=False)
class Value:
    """marks: see above. path: names as in ("req", "query"), for what is not known better.

    made: a Function, Class or unit of the project. env: the names around a function.
    own: the object that this or self means. table: known fields. text: known text.
    kind: "request", "session", "user-client" or "row". column: a field of a query.
    """

    marks: frozenset = NOBODY
    path: tuple = ()
    made: object = None
    unit: object = None
    env: object = None
    own: object = None
    table: dict | None = None
    text: str | None = None
    query: Query | None = None
    kind: str | None = None
    column: str | None = None
    given: dict | None = None
    inner: tuple = ()  # functions that were handed to an unknown wrapper


EMPTY = Value()
NULL = Value(kind="null")  # None or null, which matters only in what is looked for


def nothing(value):
    return value is EMPTY or value.kind == "null"


class Names:
    __slots__ = ("around", "known", "own", "unit")

    def __init__(self, unit, around=None, own=None):
        self.unit, self.around, self.known = unit, around, {}
        self.own = own if own is not None or around is None else around.own

    def find(self, name):
        scope = self
        while scope is not None:
            if name in scope.known:
                return scope
            scope = scope.around
        return None


# Ways to answer a request instead of letting it on.
REFUSES = re.compile(
    r"(?i)status|send_?status|send|json|end|redirect|code|throw|rewrite|respond|abort|"
    r"unauthori[sz]ed|forbidden|deny|(?:permission|access)_?denied"
)
ON_REQUEST = ("request", "session")
FLAGS = (
    *("signed", "role", "secret", "owner", "unsure", "verified", "identified"),
    "proved",
    "maybe",
)


class Seen:
    """What one route did so far."""

    def __init__(self):
        self.queries, self.guards = [], {}
        self.signed = self.role = self.secret = self.owner = False
        self.unsure = self.verified = self.identified = False
        self.maybe = False  # something may check who this is, and nothing else
        self.tokens, self.addresses = {}, {}
        self.refused = False  # something here can end the request
        self.hashed = False  # a signature is computed, which is no check yet
        self.proved = False  # the signature of a token is checked
        self.sent = set()  # Places where a token out of a form or address is read
        self.proof = False  # the signature of such a token is checked
        self.placed = {}  # what the server itself put on the request
        self.steps = 0
        self.testing, self.touched = 0, None
        self.calls = []
        self.outside = 0  # calls of functions that the code does not show
        self.cut = False  # a call was left out, because it goes on within itself or
        self.deep = False  # because it was too deep
        self.enough = False  # around this call it is known that something may check
        self.scopes = []  # counts that look for the user and an id together
        self.links = set()  # names of ids that were seen to belong together
        self.decided = set()  # Places of look-ups whose result decides what follows
        self.handed = False  # the whole request goes to something that is not shown
        self.reads = False  # something here looks at the request
        self.given = set()  # Places of records that are handed on or answered with
        self.joined = set()  # and of those that only a new record points to
        self.held = set()  # (Place, name) of read fields, "" if a list names them

    def take(self, other):
        """Add what was seen somewhere in front of this route."""
        for name in FLAGS:
            setattr(self, name, getattr(self, name) or getattr(other, name))
        self.guards |= other.guards
        self.placed |= other.placed
        self.tokens |= other.tokens
        self.sent |= other.sent
        self.proof |= other.proof
        self.addresses |= other.addresses
        self.scopes += other.scopes
        self.links |= other.links
        self.decided |= other.decided
        self.handed |= other.handed
        self.reads |= other.reads
        self.given |= other.given
        self.joined |= other.joined
        self.held |= other.held

    def add(self, other, copies):
        """Add what was seen in a call. copies: None, or the queries copied so far."""
        self.take(other)
        self.queries += [copied_query(query, copies) for query in other.queries]
        self.refused |= other.refused
        self.hashed |= other.hashed
        self.outside += other.outside
        self.touched = other.touched or self.touched
        self.cut |= other.cut
        self.deep |= other.deep


class TooLong(Exception):
    pass


class NotKnown(Exception):
    pass


def spelled(value, depth=0, left=None):
    """A value as a key: two values with the same key lead to the same results."""
    table, left = value.table, left or [MAX_PARTS]
    left[0] -= 1
    if (
        value.query is not None
        or value.given
        or depth > 4
        or left[0] < 0
        or (table is not None and len(table) > 60)
        or (value.env is not None and value.env.around is not None)
    ):
        raise NotKnown
    return (
        value.marks,
        value.path,
        value.kind,
        value.text,
        value.column,
        id(value.made) if value.made is not None else 0,
        value.own and spelled(value.own, depth + 1, left),
        table is not None
        and tuple((k, spelled(v, depth + 1, left)) for k, v in table.items()),
        tuple(spelled(v, depth + 1, left) for v in value.inner),
    )


def copied_query(query, copies):
    if copies is None:
        return query
    if id(query) not in copies:
        copies[id(query)] = replace(query)
    return copies[id(query)]


def copied(value, copies, depth=0):
    """The same value with queries and tables of its own."""
    if value.query is None and value.table is None:
        return value
    place = id(value), depth
    if copies is not None and place in copies:
        return copies[place]
    table = value.table
    if table is not None and depth < 6:
        table = {k: copied(v, copies, depth + 1) for k, v in table.items()}
    query = value.query and copied_query(value.query, copies)
    result = replace(value, query=query, table=table)
    if copies is not None:
        copies[place] = result
    return result


def request():
    return Value(kind="request", path=("request",))


def chosen(name=""):
    return Value(marks=frozenset((REQ,)), path=(name,))


def marks(value):
    """The marks of a value, with what its query says about it."""
    query = value.query
    if query is None:
        return value.marks
    found = {REC} | value.marks
    if {USER, CRED} & query.marks:
        found.add(USER)
    elif REQ in query.marks:
        found.add(REQ)
    return frozenset(found)


def merged(values):
    """One value that can be any of these, or has all of them in it."""
    values = [value for value in values if value is not None and not nothing(value)]
    if len(values) < 2:
        return values[0] if values else EMPTY
    first = next((v for v in values if v.kind == "request"), None) or next(
        (v for v in values if v.made or v.query or v.kind or v.table), values[0]
    )
    known = frozenset().union(*map(marks, values))
    table = first.table
    if table is not None:
        table = dict(table)
        for value in values:
            for name, item in (value.table or {}).items():
                if nothing(table.get(name, EMPTY)):  # { user: null } says nothing
                    table[name] = item
    return replace(first, marks=known, table=table)


def inside(value, most):
    """(name, value) of what is in a table, down to a depth. What stands in several
    places comes once for each name, or tables in tables would take forever."""
    level, seen = [(None, value)], set()
    for depth in range(most + 1):
        following = []
        for name, one in level:
            if (name, id(one)) not in seen:
                seen.add((name, id(one)))
                yield name, one, depth
                if depth < most:
                    following += (one.table or {}).items()
        level = following


def by_request(value, name=None):
    """Whether this part of a query looks for an id that the visitor chose."""
    return any(
        _by_request(one, name if key is None else key)
        for key, one, depth in inside(value, 5)
        if one.table is None or depth == 5
    )


def _by_request(value, name):
    if REQ not in marks(value) or USER in marks(value):
        return False
    if name is None or name.isdigit():
        return True
    name = name.split("__")[-1]
    # The id of an app that asks for a sign-in is no secret and no record of a person.
    return bool(IDS.fullmatch(name)) and not re.fullmatch("(?i)client_?id", name)


def conditions(value):
    """The marks of every condition inside what is read together with a record."""
    found = [everything(one) for key, one, _ in inside(value, 6) if key == "where"]
    return NOBODY.union(*found)


def asked(value):
    """The names under which the visitor sent what is in this condition."""
    found = set()
    for _, one, depth in inside(value, 5):
        if one.table is not None and depth < 5:
            continue
        if one.query is not None:
            found |= one.query.asked  # version.id, of the version that was asked for
        elif REQ in one.marks and USER not in one.marks:
            found.add(one.path[-1] if one.path else "")
    return frozenset(found - {"", "()"})


def fields_of(value):
    """The names of the fields in a condition."""
    return frozenset(key for key, _, _ in inside(value, 5) if key and not key.isdigit())


def for_all(value):
    """Whether a condition finds only what is published, and the visitor cannot say no."""
    if value.kind in ("false", "null") or REQ in marks(value):
        return False
    said = [*(value.table or {}).items()]
    if len(said) == 1 and (said[0][0] or "").lower() in ("not", "ne", "$ne"):
        return said[0][1].kind in ("false", "null")
    return all(for_all(one) for key, one in said if key in ("equals", "eq", "$eq"))


def shown(value, name=None):
    """{ where: { id, isPublic: true } }, but not { NOT: { isPublic: true } }."""
    left = [(name, value, 0)]
    while left:
        key, one, depth = left.pop()
        first, _, how = (key or "").partition("__")
        if FOR_ALL.fullmatch(first):
            if (
                how == "isnull"
                and one.kind == "false"
                or how != "isnull"
                and for_all(one)
            ):
                return True
        elif one.text and (
            SEEN_BY_ALL.fullmatch(one.text)
            or WHO_SEES.fullmatch(first)
            and SEEN_AS_SAID.fullmatch(one.text)
        ):
            return True  # privacy="public"
        elif depth < 4 and first.lower() not in ("not", "nor", "$nor", "or", "$or"):
            for k, v in (one.table or {}).items():
                # { visibility: { equals: "open" } }
                same = k in ("equals", "eq", "$eq")
                left.append((key if same else k, v, depth + 1))
    return False


def everything(value):
    return NOBODY.union(*(marks(one) for _, one, _ in inside(value, 6)))


def of_session(value):
    """{ where: { UUID: req.session.UUID } } looks for the visitor, by whatever name."""
    found = any(one.kind == "session" for _, one, _ in inside(value, 5))
    return frozenset((USER,)) if found else NOBODY


class Flow:
    def __init__(self, project):
        self.most = MAX_CALLS
        self.deep = set()  # files of the calls of one route that were too deep
        self.project = project
        self.modules, self.busy = {}, set()
        self.fields_of = {}
        self.reads = {}  # {function: names that are read in it}
        self.done = {}  # calls that were followed: what was seen, and the result
        self.unread = set()  # names from files that could not be read
        self.absent = {}  # {(file, name): steps after which it was not found there}
        self.classes = {}  # classes by their names, for those that others are built on
        self.owned = set()  # models with a field for an owner
        self.cursors = {}  # what a database cursor was asked last
        self.seen = Seen()
        self.unit = None
        self.left = LEFT
        self.peeked = {}  # {place: fields that were read from a token without a check}

    # Names of files

    def module(self, unit):
        """The names of a file, worked out when they are needed."""
        names = self.modules.get(unit.path)
        if names is None:
            names = self.modules[unit.path] = Names(unit)
        return names

    def member(self, unit, name, hops=0):
        """What a file gives to others under this name."""
        if hops > MAX_HOPS:
            self.project.partly.add(unit.path)
            return EMPTY
        if unit.python:
            if name in unit.names:
                return self.named(unit, name, hops)
        else:
            node = unit.exports.get(name)
            if node is not None:
                if isinstance(node, Name) and node.name in unit.names:
                    return self.named(unit, node.name, hops)
                if isinstance(node, From):
                    return self.imported(unit, node, hops)
                return self.once((unit.path, "export", name), node, unit)
            whole = unit.exports.get("default")
            if (
                isinstance(whole, Table)
                or isinstance(whole, Name)
                and name != "default"
            ):
                value = (
                    self.member(unit, "default", hops + 1)
                    if name != "default"
                    else EMPTY
                )
                if value.table and name in value.table:
                    return value.table[name]
            if name in unit.names and not unit.exports:
                return self.named(unit, name, hops)
        if hops >= self.absent.get((unit.path, name), MAX_HOPS + 1):
            return EMPTY
        for module in unit.stars:
            other = self.project.find(unit, module)
            if other is not None and other is not unit:
                value = self.member(other, name, hops + 1)
                if not nothing(value):
                    return value
        if unit.stars:
            self.absent[unit.path, name] = hops
        return EMPTY

    def imported(self, unit, node, hops=0):
        other = self.project.find(unit, node.module)
        if other is None and unit.python and node.member:
            other = self.project.find(unit, self.below(node.module, node.member))
            if other is not None:
                return Value(made=other, path=(node.member,))
        if other is None:
            parts = tuple(node.module.replace("/", ".").split(".")[-3:])
            if unit.python:
                parts = tuple(node.module.split("."))[-3:]
            return self.library((*parts, node.member) if node.member else parts)
        if node.member is None and other.common:
            node = From(node.line, node.column, node.name, node.module, "default")
        if node.member is None:
            return Value(made=other, path=(node.name or "",))
        # from . import db in __init__.py is the file db.py beside it.
        itself = other is unit and unit.names.get(node.member) is node
        value = EMPTY if itself else self.member(other, node.member, hops + 1)
        if nothing(value) and unit.python:
            below = self.project.find(unit, self.below(node.module, node.member))
            if below is not None:
                return Value(made=below, path=(node.member,))
        if nothing(value) and other.problem:
            # Part of that file was not read, so this may be a check.
            self.seen.unsure = True
            return Value(kind="unread", path=(node.member or node.name or "",))
        if nothing(value) and node.member == "default":
            return Value(made=other, path=(node.name or "",))
        if nothing(value):
            return Value(path=(node.module.rpartition("/")[2], node.member))
        if not value.path:
            value = replace(
                value,
                path=(node.member if node.member != "default" else node.name or "",),
            )
        return value

    @staticmethod
    def library(path):
        """What a library offers under this name."""
        if path[-2:] == ("flask", "request"):
            return request()
        if path[-2:] in (("flask", "session"), ("flask", "g")):
            return Value(kind="session", path=path)
        if path[-1] == "current_user":
            return Value(marks=frozenset((USER,)), path=path)
        return Value(path=path)

    @staticmethod
    def below(module, member):
        return module + member if module.endswith(".") else f"{module}.{member}"

    def named(self, unit, name, hops=0):
        node = unit.names[name]
        if isinstance(node, From):
            return self.imported(unit, node, hops)
        value = self.once((unit.path, name), node, unit)
        if isinstance(node, (Table, Group)) or (
            isinstance(node, Call)
            and isinstance(node.func, Name)
            and node.func.name in STORES
        ):
            # A list or map in memory is a small store of records.
            spelled = model(name)
            kept = single(words(name)[-1]) if words(name) else ""
            if private(kept) and value.query is None and records(node):
                value = replace(
                    value, query=Query(spelled, self.place(node, unit), memory=True)
                )
        if not value.path or value.path[-1] == "()":
            value = replace(value, path=(*value.path, name)[-MAX_PATH:])
        return value

    def once(self, key, node, unit):
        """The value of a statement at the top of a file. It belongs to no route."""
        names = self.module(unit)
        if key in names.known:
            return names.known[key]
        if key in self.busy or len(self.busy) > 40:
            return EMPTY
        self.busy.add(key)
        seen, self.seen = self.seen, Seen()
        before, self.unit = self.unit, unit
        try:
            value = self.value(node, names)
        except TooLong:
            value = EMPTY
        finally:
            seen.unsure |= self.seen.unsure and unit.problem is not None
            self.seen, self.unit = seen, before
            self.busy.discard(key)
        names.known[key] = value
        return value

    def place(self, node, unit=None):
        unit = unit or self.unit
        return Place(unit.path, node.line or 1, node.column or 1)

    # Statements and values

    def many(self, nodes, names):
        return [self.value(node, names) for node in nodes if node is not None]

    def value(self, node, names):
        if node is None:
            return EMPTY
        seen = self.seen
        seen.steps += 1
        if seen.steps > MAX_STEPS:
            raise TooLong
        method = HANDLERS.get(type(node))
        if method is not None:
            return method(self, node, names)
        if isinstance(node, Other):
            return self._other(node, names)
        for part in ("items", "body"):
            if hasattr(node, part):
                return merged(self.many(getattr(node, part), names))
        return EMPTY

    def _const(self, node, names):
        if isinstance(node.value, (str, int)) and not isinstance(node.value, bool):
            return Value(text=str(node.value)[:2000])
        return EMPTY

    def _name(self, node, names):
        name = node.name
        if (
            name in ("this", "self")
            and (scope := names.find(name)) is None
            and names.own
        ):
            return names.own
        scope = names.find(name)
        if scope is not None:
            return scope.known[name]
        unit = names.unit
        if name in unit.names:
            value = self.named(unit, name)
            if not nothing(value):
                return value
        for module in unit.stars if unit.python else ():
            other = self.project.find(unit, module)
            if other is not None and name in other.names:
                return self.named(other, name)
        if name in ("this", "self") and names.own:
            return names.own
        return Value(path=(name[:MAX_NAME],))

    def _attr(self, node, names):
        return self.attribute(self.value(node.base, names), node.name, node)

    def attribute(self, base, name, node=None):
        """base.name, for every kind of base."""
        if name is None:
            return EMPTY
        name = name[:MAX_NAME]
        made = base.made
        if base.kind == "token" and base.given and name != "get":
            self.peeked.setdefault(base.given["token"], set()).add(name)
        if base.table is not None and name in base.table:
            return base.table[name]
        if name in self.seen.placed and (base.kind in ON_REQUEST or REQ in base.marks):
            return self.seen.placed[name]
        if base.kind == "request":
            return self.of_request(base, name)
        if base.kind == "session":
            if ROLES.fullmatch(name):
                return Value(marks=frozenset((USER, ROLE)), path=(*base.path, name))
            if USERS.fullmatch(name):
                return Value(marks=frozenset((USER,)), path=(*base.path, name))
            return replace(base, path=(*base.path, name)[-MAX_PATH:])
        if base.kind == "row":
            role = {ROLE} if ROLES.fullmatch(name) else set()
            return Value(
                marks=base.marks | role if USER in base.marks else base.marks,
                column=name,
                path=(name,),
            )
        if isinstance(made, Class):
            found = self.of_class(base, name)
            if found is not None and self.is_property(found):
                return self.enter(found, [], {}, node, name)
            if found is not None:
                return found
        elif made is not None and hasattr(made, "exports"):
            value = self.member(made, name)
            if not nothing(value):
                return value
        path = (*base.path, name)[-MAX_PATH:]
        found = marks(base)
        if name in ("headers", "cookies") and REQ in found and base.query is None:
            return Value(marks=frozenset((CRED,)), path=path)
        if name in ("query", "objects") and made is None and names_class(base):
            return Value(query=Query(model(base.path[-1]), Place("", 1)), path=path)
        if name in ("env", "environ") or ENV in found:
            return Value(marks=found | {ENV}, path=path, text=name)
        if path[-2:] in (("flask", "session"), ("fastapi", "session")):
            return Value(kind="session", path=path)
        if len(path) > 1 and path[-2] == "locals" and USERS.fullmatch(name):
            return Value(marks=found | {USER}, path=path)
        if path[-1] == "current_user" or path[-2:] in (
            ("g", "user"),
            ("g", "current_user"),
        ):
            return Value(marks=found | {USER}, path=path)
        if USER in found and ROLES.fullmatch(name):
            found = found | {ROLE}
        if CRED in found and name in ("session", "user"):
            found = found | {USER}
        if base.query is not None:
            if len(self.seen.held) < MAX_HELD and held((name,)):
                self.seen.held.add((base.query.place, name))
            return Value(marks=found, path=path, query=base.query, column=name)
        column = name if base.kind == "model" else None
        return Value(
            marks=found,
            path=path,
            column=column,
            text=base.text if name in STRINGS else None,
        )

    @staticmethod
    def is_property(value):
        """Whether reading this name already calls the function."""
        if value.own is None or not isinstance(value.made, Function):
            return False
        above = (
            value.unit.decorators.get(id(value.made), ()) if value.unit.python else ()
        )
        return any(
            getattr(d, "name", "") in ("property", "cached_property") for d in above
        )

    def of_request(self, base, name):
        path = (*base.path, name)[-MAX_PATH:]
        if name in SAME_REQUEST:
            return base
        self.seen.reads |= name != "method"
        if name in ("session", "var", "locals", "state"):
            return Value(kind="session", path=path)
        if name in ("user", "auth", "userId", "user_id", "currentUser", "jwt", "uid"):
            return Value(marks=frozenset((USER,)), path=path)
        if name == "is_authenticated":
            return Value(marks=frozenset((USER,)), path=path)
        if name in CREDENTIALS:
            return Value(marks=frozenset((CRED,)), path=path)
        if name in (
            "ip",
            "remote_addr",
            "client",
            "remoteAddress",
            "socket",
            "connection",
        ):
            return Value(marks=frozenset((PEER,)), path=path)
        if name == "ips":
            return Value(marks=frozenset((ADDR,)), path=path)
        if name in REQUEST_PARTS:
            return Value(marks=frozenset((REQ,)), path=path)
        if TENANT.fullmatch(name):
            return Value(marks=frozenset((USER,)), path=path)
        if USERS.fullmatch(name):
            return Value(marks=frozenset((USER,)), path=path)
        return Value(path=path)

    def of_class(self, base, name):
        """A method or field of a class of the project."""
        node, unit, hops = base.made, base.unit, 0
        if base.kind == "object" and base.unit.python and name in ("request", "kwargs"):
            return request() if name == "request" else chosen(name)
        while isinstance(node, Class) and hops < 6:
            for item in node.body:
                if isinstance(item, Function) and item.name == name:
                    own = base if base.kind == "object" else None
                    return Value(
                        made=item,
                        unit=unit,
                        env=self.module(unit),
                        own=own,
                        path=(node.name or "", name),
                    )
            fields = self.fields(node, unit)
            if name in fields:
                found = fields[name]
                if isinstance(found.made, Function) and base.kind == "object":
                    # show = async (req) => ... keeps the object it was made in.
                    return replace(found, own=base)
                if base.kind == "object" and found.made is None:
                    # What went into the object comes out of its fields.
                    return replace(found, marks=found.marks | base.marks)
                return found
            parent = self.parent(node, unit)
            if (
                parent is None
                or parent.made is node
                or not isinstance(parent.made, Class)
            ):
                break
            node, unit, hops = parent.made, parent.unit, hops + 1
        if base.kind != "object" and name in (
            "query",
            "objects",
            "findOne",
            "find",
            "findById",
        ):
            return (
                None
                if name.startswith("find")
                else self.handle(base.made.name, base.made, base.unit)
            )
        return Value(
            path=(base.made.name or "", name),
            column=name,
            marks=marks(base),
            query=base.query,
        )

    def parent(self, node, unit):
        bases = node.bases
        if not bases and node.body and isinstance(node.body[0], Assign):
            first = node.body[0]
            if isinstance(first.target, Name) and first.target.name == "super":
                bases = [first.value]
        for base in bases[:3]:
            value = self.once((unit.path, "base", id(base)), base, unit)
            if isinstance(value.made, Class):
                return value
        return None

    def bases(self, node, unit, hops=0):
        """The last names of all classes that this one is built on."""
        found = set()
        for base in node.bases if hops < 6 else ():
            value = self.once((unit.path, "base", id(base)), base, unit)
            if value.path:
                found.add(value.path[-1])
            if value.kind == "unread":
                self.unread.add(value.path[-1])
            if isinstance(value.made, Class) and value.made is not node:
                self.classes[value.path[-1] if value.path else ""] = value.made
                self.classes[value.made.name] = value.made
                found.add(value.made.name)
                found |= self.bases(value.made, value.unit, hops + 1)
        return found

    def fields(self, node, unit):
        known = self.fields_of.get(id(node))
        if known is not None:
            return known
        known = self.fields_of[id(node)] = {}
        for item in node.body:
            if isinstance(item, Assign) and isinstance(item.target, Name):
                if item.target.name != "super":
                    value = item.value
                    if isinstance(value, Typed) and value.value is None:
                        known[item.target.name] = self.typed(
                            value.type, item.target.name, unit
                        )
                    else:
                        known[item.target.name] = self.once(
                            (unit.path, "field", id(item)), value, unit
                        )
        for item in node.body:
            if not isinstance(item, Function) or item.name not in (
                "constructor",
                "__init__",
            ):
                continue
            names = Names(unit, self.module(unit))
            for name, default in item.parameters:
                kind = default.type if isinstance(default, Typed) else None
                if unit.python:
                    kind = unit.kinds.get(id(item), {}).get(name)
                names.known[name] = (
                    request()
                    if name in ("request", "req") and not unit.python
                    else self.typed(kind, name, unit)
                )
            for part in item.body:
                if isinstance(part, Assign) and isinstance(part.target, Attr):
                    if isinstance(part.target.base, Name) and part.target.base.name in (
                        "this",
                        "self",
                    ):
                        seen, self.seen = self.seen, Seen()
                        before, self.unit = self.unit, unit
                        try:
                            value = self.value(part.value, names)
                        except TooLong:
                            value = EMPTY
                        finally:
                            self.seen, self.unit = seen, before
                        known.setdefault(part.target.name, value)
        return known

    def typed(self, kind, name, unit):
        """An object that is handed in. Its written type says what it is."""
        if isinstance(kind, Either) and kind.items:
            kind = kind.items[0]
        if isinstance(kind, Index):
            held = getattr(kind.key, "name", None)
            if held and getattr(kind.base, "name", None) in HOLDERS:
                # orders: Repository<Order>, and users: Model<UserDocument>
                held = held.removesuffix("Document") or held
                return Value(kind="model", path=(held[:MAX_NAME],))
            kind = kind.base
        value = (
            self.once((unit.path, "type", id(kind)), kind, unit)
            if kind is not None
            else EMPTY
        )
        if isinstance(value.made, Class):
            return Value(made=value.made, unit=value.unit, kind="object", path=(name,))
        last = value.path[-1] if value.path else ""
        return Value(path=(last, name) if last and ROOTS.fullmatch(last) else (name,))

    def handle(self, name, node, unit):
        query = Query(model(name or ""), self.place(node, unit))
        query.of = Value(made=node, unit=unit, path=(name or "",))
        return Value(query=query, path=(name or "",))

    def _index(self, node, names):
        base = self.value(node.base, names)
        key = self.value(node.key, names) if node.key is not None else EMPTY
        if {ADDR, PEER} & marks(key):
            self.limited("", base, [key], node)
        if (
            CRED in marks(key)
            and base.kind not in ON_REQUEST
            and CRED not in marks(base)
        ):
            # sessions[token] is whoever has that token.
            return Value(marks=frozenset((USER,)), path=base.path)
        if node.key is None:
            return replace(base, table=None) if base.query or base.marks else EMPTY
        if base.query is not None and base.query.kind is None and base.table is None:
            return self.step(base, "get", [key], {}, node)
        if base.query is not None and base.query.kind is None and REQ in marks(key):
            return self.step(replace(base, table=None), "get", [key], {}, node)
        if key.text is not None:
            if CRED in marks(base) and key.text.lower() in FORWARD:
                return Value(marks=frozenset((ADDR,)), path=base.path)
            if CRED in marks(base) and key.text == "REMOTE_ADDR":
                return Value(marks=frozenset((PEER,)), path=base.path)
            if not key.text.isdigit():
                return self.attribute(base, key.text, node)
        return replace(base, marks=marks(base) | (marks(key) & {USER}), table=None)

    def _group(self, node, names):
        values = self.many(node.items, names)
        table = {str(i): value for i, value in enumerate(values[:50])}
        known = frozenset().union(*map(marks, values)) if values else NOBODY
        inner = tuple(v for v in values if isinstance(v.made, Function))
        return Value(marks=known, table=table, inner=inner)

    def _table(self, node, names):
        table, known = {}, set()
        for key, item in node.pairs:
            value = self.value(item, names)
            known |= marks(value)
            if key is None:
                table.update(value.table or {})
                if value.table is None and marks(value):
                    table["..."] = value
                continue
            name = key.value if isinstance(key, Const) else self.value(key, names).text
            table[str(name) if name is not None else f"[{len(table)}]"] = value
            if isinstance(item, Assign):
                value = self.value(item.value, names)
        return Value(marks=frozenset(known), table=table)

    def _join(self, node, names):
        values = self.many(node.items, names)
        self.hands_on(*values)
        text = "".join(v.text if v.text is not None else " ? " for v in values)
        return Value(marks=frozenset().union(*map(marks, values)), text=text[:4000])

    def _either(self, node, names):
        first = node.items[0] if node.items else None
        if type(first) is Other or isinstance(first, (Compare, Not)):
            role = self.seen.role
            self.tested(self.value(first, names), first)
            values = self.many(node.items[1:], names)
            if only_fields(node.items[1:]) and not any(
                {USER, ROLE} & marks(value)
                or REQ in marks(value)
                and not value.query
                and REC not in marks(value)
                for value in values
            ):
                self.seen.role = role  # member ? item.reduced : item.price
            return merged(values)
        values = self.many(node.items, names)
        if self.seen.testing or any(isinstance(n, Call) for n in node.items[1:]):
            self.decides(*values)  # invoice ?? notFound()
        return merged(values)

    def _other(self, node, names):
        items = node.items
        if (
            len(items) == 2
            and isinstance(items[0], (Name, Attr))
            and isinstance(items[1], (Join, Const))
        ):
            # A template with a name in front: sql followed by text.
            if not isinstance(items[1], Const) or isinstance(items[1].value, str):
                last = items[0].name.lower()
                if "sql" in last or "raw" in last or last == "query":
                    place = items[0].line, items[0].column
                    return self._call(Call(*place, items[0], [items[1]]), names)
        values = self.many(items, names)
        known = frozenset().union(*map(marks, values)) if values else NOBODY
        if len(values) == 1:
            return values[0]
        if not self.seen.testing:
            self.hands_on(*values)
        return Value(marks=known)

    def _not(self, node, names):
        value = merged(self.many(node.items, names))
        self.tested(value, node)
        self.decides(value)
        return Value(marks=marks(value))

    def _compare(self, node, names):
        values = self.many(node.items, names)
        sides = [everything(value) for value in values]
        self.decides(*values)
        for i, side in enumerate(sides):
            others = frozenset().union(*(s for j, s in enumerate(sides) if j != i))
            if len(values) == 2 and i and all(map(asked, values)):
                # note.team_id != team_id: whoever may use one may use the other.
                self.seen.links.add(asked(values[0]) | asked(values[1]))
            if USER in side and {REC, REQ} & others:
                self.seen.owner = True
                self.tested(Value(marks=frozenset((USER,))), node)
            owned = values[i - 1] if len(values) == 2 else EMPTY
            if USER in side and owned.query and OWNERS.fullmatch(owned.column or ""):
                self.owned.add(owned.query.model)
            other = values[i - 1] if len(values) == 2 else EMPTY
            if USER in side and not others and other.path:
                if OWNERS.fullmatch(other.path[-1]):
                    self.seen.owner = True  # this.get_object().owner == request.user
            if ROLE in side or (
                (USER in side or values[i].kind == "session")
                and len(values) == 2
                and PRIVILEGED.fullmatch(other.text or "")
            ):
                self.seen.role = True  # g.user[1] != "admin"
            if CRED in side and (ENV in others or REC in others):
                self.seen.secret = self.seen.verified = True
            if (
                CRED in side
                and len(values) == 2
                and not others
                and values[i - 1].path
                and values[i - 1].text is None
                and not re.fullmatch(
                    "(?i)none|null|undefined|scheme", values[i - 1].path[-1]
                )
            ):
                # What it is compared with is fixed for the whole server.
                self.seen.secret = True
            if ENV in side and REQ in others:
                self.seen.secret = self.seen.verified = True
        known = frozenset().union(*sides)
        if self.seen.hashed and {REQ, CRED} & known:
            # Only a comparison with what was computed says that the message is genuine.
            self.seen.verified |= any(
                "createHmac" in value.path
                or DIGEST.search(getattr(n, "name", "") or "")
                for n, value in zip(node.items, values, strict=False)
            )
        if any(v.kind == "session" for v in values):
            if any(v.text and USERS.fullmatch(v.text) for v in values):
                known |= {USER}
        if USER in known:
            self.tested(Value(marks=known & {USER}), node)
        for i, value in enumerate(values):
            if value.column is not None and len(values) == 2:
                return Value(marks=sides[1 - i], table={value.column: values[1 - i]})
        return Value(marks=known)

    def tested(self, value, node):
        """Something depends on this value. If it is the user, that is a sign-in check."""
        known = marks(value)
        if USER in known:
            self.seen.identified = True
            if self.seen.testing:
                self.seen.touched = node
            else:
                self.signed(node)
        if ROLE in known:
            self.seen.role = True

    def decides(self, *values):
        """What follows depends on whether these records are there."""
        for value in values:
            if value.query is not None:
                self.seen.decided.add(value.query.place)

    def hands_on(self, *values, into=None):
        """These values go to a call or into the answer, and are not only looked at."""
        into = self.seen.given if into is None else into
        for value in values:
            for _, one, _ in inside(value, 4):
                if one.query is not None:
                    into.add(one.query.place)

    def signed(self, node):
        self.seen.signed = True
        if getattr(node, "line", 0) and self.unit:
            self.seen.guards.setdefault(self.place(node))

    def _branch(self, node, names):
        seen = self.seen
        for test, path in zip_longest(node.first, node.paths):
            if test is None:
                break
            before, seen.touched = seen.touched, None
            role, owner = seen.role, seen.owner
            tells = only_tells(node.paths)
            if tells:
                kept = seen.links.copy(), seen.decided.copy()
            seen.testing += 1
            count = len(seen.queries)
            found = self.value(test, names)
            self.tested(found, test)
            self.decides(found)

            seen.testing -= 1
            at, seen.touched = seen.touched, before
            # if not remove(note): flash("..."), and the check is inside remove().
            tells = tells and all(q.kind == READ for q in seen.queries[count:])
            if only_sets(node.paths):
                seen.role = role  # a lower price for some, but nobody is kept out
            elif tells:
                # What follows is written down or counted, and the request goes on.
                known, refused = len(seen.queries), seen.refused
                seen.refused = False
                self.many([n for path in node.paths for n in path], names)
                idle = not seen.refused and not any(
                    query.by_request for query in seen.queries[known:]
                )
                seen.refused |= refused
                if idle:
                    seen.role, seen.owner = role, owner
                    seen.links, seen.decided = kept
                    continue
            if at is None:
                continue
            inner = test
            while type(inner) is Other and len(inner.items) == 1:
                inner = inner.items[0]
            if isinstance(inner, Not) and only_on(path or []):
                continue  # who is not signed in may go on as well
            if leaves(node.paths):
                self.signed(at)
        return merged(
            [self.value(n, names) for path in node.paths for n in path if n is not None]
        )

    def _block(self, node, names):
        values = self.many(node.body, names)
        self.many(node.orelse, names)
        if node.scoped and node.body and type(node.body[-1]) is Other:
            return values[-1]  # [note.text for note in notes]
        return EMPTY

    def _try(self, node, names):
        before, self.seen.identified = self.seen.identified, False
        self.many(node.body, names)
        if self.seen.identified and any(refusal(path) for path in node.handlers):
            self.signed(node)  # try: user = read_token(...) except: return "", 401
        self.seen.identified |= before
        for path in node.handlers:
            self.many(path, names)
        self.many(node.orelse, names)
        self.many(node.last, names)
        return EMPTY

    def _function(self, node, names):
        value = Value(made=node, unit=names.unit, env=names, path=(node.name or "",))
        if node.name and not node.method or node.name and names.unit.python:
            decorators = (
                names.unit.decorators.get(id(node)) if names.unit.python else None
            )
            for decorator in reversed(decorators or ()):
                self.value(decorator, names)
            names.known[node.name] = value
        return value

    def _class(self, node, names):
        value = Value(made=node, unit=names.unit, path=(node.name or "",))
        if node.name and node.name not in names.unit.names:
            names.known[node.name] = value
        return value

    def _import(self, node, names):
        member = node.target[len(node.full) :].lstrip(".") or None
        self._from(From(node.line, node.column, node.name, node.full, member), names)
        return EMPTY

    def _from(self, node, names):
        value = self.imported(names.unit, node)
        if node.name:
            names.known[node.name] = value
        return value

    def _typed(self, node, names):
        return self.value(node.value, names)

    def _adjust(self, node, names):
        target = self.value(node.target, names)
        value = self.value(node.value, names)
        if isinstance(node.target, Attr) and target.query is not None:
            self.changed(target, node.target)
        return merged([target, value])

    def _exit(self, node, names):
        self.seen.refused |= not node.loop
        return EMPTY

    def _return(self, node, names):
        value = self.value(node.value, names)
        self.hands_on(value)
        if self.seen.calls:
            self.seen.calls[-1][1].append(value)
        return value

    def _assign(self, node, names):
        if self.unused(node, names):
            # allowed = note.owner == user, and nobody looks at allowed.
            before = [getattr(self.seen, name) for name in FLAGS]
            kept = self.seen.links.copy(), self.seen.decided.copy()
            value = self.value(node.value, names)
            for name, known in zip(FLAGS, before, strict=True):
                setattr(self.seen, name, known)
            self.seen.links, self.seen.decided = kept
        else:
            value = self.value(node.value, names)
        self.store(node.target, value, names, node)
        return value

    def unused(self, node, names):
        """Whether a comparison is kept under a name that the function never reads."""
        if (
            not isinstance(node.value, Compare)
            or not isinstance(node.target, Name)
            or not self.seen.calls
            or not node.declares
            and names.find(node.target.name) is not None
        ):
            return False
        function = self.seen.calls[-1][0]
        if id(function) not in self.reads:
            self.reads[id(function)] = names_read(function)
        return node.target.name not in self.reads[id(function)]

    def store(self, target, value, names, node):
        if isinstance(target, Assign):  # {name = default}
            default = self.value(target.value, names)
            self.store(
                target.target, value if value is not EMPTY else default, names, node
            )
        elif isinstance(target, Name):
            scope = None if node.declares else names.find(target.name)
            if scope is None or scope.around is None:
                names.known[target.name] = value
            else:
                scope.known[target.name] = merged([value, scope.known[target.name]])
        elif isinstance(target, Table):
            for key, item in target.pairs:
                name = key.value if isinstance(key, Const) else None
                self.store(
                    item, self.attribute(value, name) if name else value, names, node
                )
        elif isinstance(target, Group):
            for i, item in enumerate(target.items):
                if item is not None:
                    part = (value.table or {}).get(str(i)) if value.table else None
                    self.store(item, part or replace(value, table=None), names, node)
        elif isinstance(target, Attr):
            self.hands_on(value)
            base = self.value(target.base, names)
            if base.kind in ON_REQUEST or REQ in base.marks and base.query is None:
                if marks(value) - {REQ, CRED}:
                    self.seen.placed[target.name] = value
            elif base.query is not None:
                self.changed(base, target)
            elif base.table is not None and len(base.table) < 200:
                base.table[target.name] = value
        elif isinstance(target, Index):
            self.hands_on(value)  # data["note"] = note
            base = self.value(target.base, names)
            key = self.value(target.key, names)
            if base.query is not None and base.query.kind is None:
                self.step(replace(base, table=None), "update", [key], {}, target)
            elif base.query is not None:
                self.changed(base, target)

    def changed(self, base, node):
        """A field of a stored record is set. In JavaScript only save() stores it."""
        plain = not self.unit.path.endswith(".py") and not base.query.memory
        if base.query.kind == READ and not plain:
            found = replace(base.query, kind=UPDATE, place=self.place(node))
            self.seen.queries.append(found)

    # Calls

    def _call(self, node, names):
        func, base = node.func, None
        if isinstance(func, Attr):
            base = self.value(func.base, names)
            name = func.name
            target = self.attribute(base, name, func)
        else:
            target = self.value(func, names)
            name = target.path[-1] if target.path else ""
            if name in ("", "()", "default") and isinstance(func, Name):
                name = func.name
        seen = self.seen
        logs = target.made is None and target.path and target.path[0] in LOGS
        if logs:
            kept = seen.links.copy(), seen.decided.copy(), seen.owner, seen.role
        args = self.many(node.args, names)
        name = (name or "")[:MAX_NAME]
        named = {key: self.value(item, names) for key, item in node.named.items()}
        if logs:
            # What is only written down decides nothing.
            seen.links, seen.decided, seen.owner, seen.role = kept
        value = self.apply(target, base, name or "", args, named, node, names)
        if value.query is not None and value.query.kind == CREATE:
            self.hands_on(*args, *named.values(), into=self.seen.joined)
        else:
            self.hands_on(*args, *named.values())
        if value.query is not None and (
            INSISTS.fullmatch(name)
            or name == "get"
            and names.unit.python
            and base is not None
            and base.query is not None
            and "query" not in base.path
        ):
            self.decides(value)
        return value

    def apply(self, target, base, name, args, named, node, names):
        everyone = [*args, *named.values()]
        made = target.made
        if target.kind == "unread":
            self.seen.unsure = True
        if (
            PASSWORDS.fullmatch(name)
            or "bcrypt" in "".join(target.path).lower()
            and (name in ("compare", "compareSync", "checkpw", "verify"))
        ):
            self.seen.secret = True
        if name == "next" and args or REFUSES.fullmatch(name) or "jwtVerify" in name:
            self.seen.refused = True
        if name in ("require", "import") and base is None and args and args[0].text:
            module = From(node.line, node.column, None, args[0].text)
            return self.imported(names.unit, module)
        if name in ("Depends", "Security") and names.unit.python:
            return self.dependency(everyone[0] if everyone else EMPTY, node)
        if isinstance(made, Function):
            if target.unit.python and (above := target.unit.decorators.get(id(made))):
                self.decorated(target, above, args)
            return self.enter(target, args, named, node, name)
        if name == "bind" and base is not None and isinstance(base.made, Function):
            return base
        if isinstance(made, Class) and target.kind != "object":
            return Value(
                made=made,
                unit=target.unit,
                kind="object",
                path=target.path,
                marks=frozenset().union(*map(marks, everyone))
                - (NOBODY if plain(made) else {USER, CRED})
                if everyone
                else NOBODY,
                query=Query(model(made.name or ""), self.place(node), CREATE)
                if names.unit.python or not made.body
                else None,
            )
        if self.limited(name, base, everyone, node):
            return EMPTY
        if LIBRARY_LIMIT.fullmatch(name) and "express-rate-limit" in target.path:
            if not args or "keyGenerator" not in (args[0].table or {}):
                # Without a function for the key it counts by the address.
                self.seen.addresses.setdefault(self.place(node), DEFAULT)
        if name in FILES or name in RUNS:
            self.outside_store(target, name, everyone, node)
        if name == "get" and base is not None and base.kind == "token" and base.given:
            self.attribute(base, args[0].text if args else None)
        known = frozenset().union(*map(everything, everyone)) if everyone else NOBODY
        around = marks(base) if base is not None else NOBODY
        around |= target.marks & {ROLE}  # user.is_admin()
        if base is not None and base.query is not None and WRITTEN_OUT.fullmatch(name):
            self.hands_on(base)
        if base is not None and base.query is not None and base.query.of is not None:
            method = self.of_class(replace(base.query.of, kind="object"), name)
            if REC in around and USER in known and RECORD_RAISES.fullmatch(name):
                self.seen.owner = True
            if method is not None and isinstance(method.made, Function):
                if not LOOKS.match(name):
                    self.hands_on(base)  # trip.as_dict() shows the trip
                known_as = Value(marks=marks(base) | {REC}, kind="row", path=(name,))
                return self.enter(
                    replace(method, own=known_as), args, named, node, name
                )
        if REC in around and USER in known and RECORD_CHECKS.fullmatch(name):
            self.seen.owner = True
        if (
            base is None
            or base.kind not in ("request", "session")
            or base.path
            and STORE.fullmatch(base.path[-1])  # g.db, req.db, request.state.db
        ):
            found = self.database(target, base, name, args, named, node)
            if found is not None:
                return found
        if (
            VERIFIES.fullmatch(name)
            or name == "verify"
            and any(
                p.lower() in ("webhook", "webhooks", "svix", "wh") for p in target.path
            )
        ):
            self.seen.verified = True
        self.seen.hashed |= name in ("createHmac", "create_hmac")
        found = self.token(target, name, args, named, node, known)
        if found is not None:
            return found
        if name == "decode" and "jws" in target.path and CRED in known:
            return Value(marks=frozenset((USER,)), path=("token",))
        if REQ in around and base.query is None and name in ("get", "pop", "getlist"):
            if args and args[0].text and base.kind is None:
                return Value(marks=around, path=(*base.path, args[0].text)[-MAX_PATH:])
        if REQ in around and name in SAME_TEXT and base.query is None and not everyone:
            return replace(base, table=None, text=None)
        if name in CASTS and base is None and len(args) == 1 and REQ in args[0].marks:
            return replace(args[0], table=None, text=None)
        if base is not None and base.kind == "request":
            return self.of_call(base, name, target, args, node)
        if base is not None and base.kind == "session":
            text = args[0].text if args else None
            if name in ("get", "pop") and text:
                return self.attribute(base, text)
            return Value(kind="session", path=(*target.path, "()")[-MAX_PATH:])
        if ALLOWS.fullmatch(name) and USER in known | around:
            if {REC, REQ} & (known | around):
                self.seen.owner = True
                self.signed(node)
            elif (
                not re.fullmatch("(?i)has|includes|contains|equals|is_?.*", name)
                or ROLE in known | around
            ):
                self.seen.role = True
        if CRED in around and args and args[0].text and args[0].text.lower() in FORWARD:
            return Value(marks=frozenset((ADDR,)), path=target.path)
        if target.path[-1:] == ("getenv",) or name == "getenv":
            return Value(marks=frozenset((ENV,)), text=args[0].text if args else None)
        if self.is_check(target, name):
            return self.checked(target, name, args, everyone, node, names)
        if name in ("get", "find", "lookup") and CRED in known and CRED not in around:
            return Value(marks=frozenset((USER,)), path=target.path)
        # url_for(show) and reverse(show) only make the address.
        for value in () if ADDRESSES.fullmatch(name) else everyone:
            for function in (value, *value.inner):
                if isinstance(function.made, Function):
                    row = Value(
                        marks=(around | known) - {ENV},
                        kind="row" if REC in around else None,
                    )
                    result = self.enter(
                        function,
                        [row, row]
                        if around | known
                        else [self.given_name(function, 0)],
                        {},
                        node,
                        "",
                    )
                    known |= marks(result)
        self.seen.outside += 1
        if (
            self.seen.testing
            and {REQ, REC} & (known | around)
            and MAY.intersection(words(name))
        ):
            # if RolePermission(role_id).can(): a library decides, and nobody sees how.
            self.seen.unsure = True
        if (
            name not in STRINGS
            and CRED in known
            and not re.fullmatch("(?i).*(cookie|header|next|redirect|response).*", name)
        ):
            # Somebody else gets what shows who the visitor is, and may check it.
            if re.search("(?i)b64|base64|atob", name):
                return Value(marks=known, path=target.path)
            if re.fullmatch(
                "(?i).*(?:user|session|token|auth|decode|decrypt|unseal|verify).*", name
            ):
                user = frozenset((USER,))
                self.seen.identified = True
                return Value(marks=user, path=(*target.path, "()")[-MAX_PATH:])
            if "crypto" in target.path:
                return Value(marks=known, path=(*target.path, "()")[-MAX_PATH:])
            if REQ in known or DECIDES.fullmatch(name):
                self.seen.unsure = True
            self.seen.maybe = True
        if any(v.kind == "request" for v in everyone):
            self.seen.handed |= name not in STRINGS
            if any(re.search("(?i)auth(?!or)", part) for part in target.path[:-1]):
                self.seen.unsure = True  # options.httpAuth.credentials(req)
            # A library reads something from the request, such as a cookie.
            if re.search("(?i)cookie|token|header|bearer", name):
                return Value(marks=frozenset((CRED,)), path=target.path)
        if name in ("cookies", "headers") and not known:
            return Value(marks=frozenset((CRED,)), path=target.path)
        inner = tuple(v for v in everyone if isinstance(v.made, Function))
        path = (*target.path, "()")[-MAX_PATH:]
        kind = None
        if (
            name in TABLES
            and args
            and args[0].text
            or name in TABLES
            and args
            and args[0].path
        ):
            spelled = args[0].text or args[0].path[-1]
            for value in args[1:3]:
                self.columns(spelled, value)
            return Value(kind="model", path=(spelled,))
        if name == "Schema" and args and args[0].table:
            return Value(kind="schema", table=args[0].table, path=path)
        text = (
            args[0].text if name in ("text", "sql", "String", "str") and args else None
        )
        marked = (known | around) - ({ENV} if name != "get" else set())
        if self.is_client(name, target) and args:
            service = self.service(args)
            marked, kind = NOBODY, None if service else "user-client"
            if service:
                marked = frozenset((SERVICE,))
            path = ("supabase",)
        return Value(marks=marked, path=path, inner=inner, text=text, kind=kind)

    def decorated(self, target, decorators, args):
        """What stands above a function that another one calls."""
        around = self.module(target.unit)
        for decorator in decorators:
            func = decorator.func if isinstance(decorator, Call) else decorator
            name = getattr(func, "name", None) or ""
            if name in PLAIN or isinstance(func, Attr) and name in METHODS:
                continue
            value = self.value(decorator, around)
            if isinstance(value.made, Function):
                inner = self.enter(
                    value, [replace(target, given=None)], {}, decorator, name
                )
                if isinstance(inner.made, Function) and inner.made is not target.made:
                    self.enter(inner, args, {}, decorator, name)
            elif self.is_check(value, name):
                self.signed(decorator)

    def given_name(self, function, index):
        parameters = function.made.parameters
        name = parameters[index][0] if index < len(parameters) else ""
        return Value(path=(name,))

    @staticmethod
    def is_client(name, target):
        return bool(
            re.fullmatch(
                r"(?i)create_?(?:server|browser|admin|route_?handler|middleware)?_?(?:component_?)?_?client(?:components?)?",
                name,
            )
            and any("supabase" in part.lower() for part in target.path)
        )

    @staticmethod
    def service(args):
        """Whether a Supabase client gets the key that passes every rule."""
        texts = [v.text or "" for v in args if ENV in marks(v)]
        return any(re.search(r"(?i)service|secret|admin", text) for text in texts)

    def columns(self, name, value):
        """Remember that records of this table have an owner."""
        table = value.table or {}
        if any(OWNERS.fullmatch(key) for key in table if key):
            self.owned.add(model(name))

    def of_call(self, base, name, target, args, node):
        """A method of the request, such as c.get("user") or req.header("x")."""
        text = args[0].text if args else None
        if name in ("switchToHttp", "getRequest"):
            return base  # the ExecutionContext of NestJS
        if name in ("get", "header") and text:
            if text.lower() in FORWARD:
                return Value(marks=frozenset((ADDR,)), path=target.path)
            if USERS.fullmatch(text):
                return Value(marks=frozenset((USER,)), path=target.path)
            return Value(marks=frozenset((CRED,)), path=target.path)
        if name in ("isAuthenticated", "jwtVerify", "getUser", "currentUser"):
            self.seen.identified = True
            if name == "jwtVerify":
                self.signed(node)
            return Value(marks=frozenset((USER,)), path=target.path)
        if target.kind == "request" or marks(target):
            return target
        if AUTH.fullmatch(name) and not NO_CHECK.fullmatch(name):
            self.signed(node)
            return Value(marks=frozenset((USER,)), path=target.path)
        return Value(path=target.path)

    def dependency(self, value, node):
        """Depends(f) of FastAPI: f runs before the route, and its result comes in."""
        if isinstance(value.made, Function):
            return self.enter(value, [], {}, node, value.path[-1] if value.path else "")
        if isinstance(value.made, Class):
            if value.kind == "object":
                call = self.of_class(value, "__call__")
                if call is not None and isinstance(call.made, Function):
                    return self.enter(call, [], {}, node, value.made.name or "")
            return value
        name = next((p for p in reversed(value.path) if p != "()"), "")
        if re.fullmatch(r"(?i)oauth2.*|http(?:bearer|basic|digest)|apikey\w*", name):
            return Value(marks=frozenset((CRED,)), path=("token",))
        if any(
            re.fullmatch(r"(?i)oauth2.*|http(?:bearer|basic|digest)|apikey\w*", p)
            for p in value.path
        ):
            return Value(marks=frozenset((CRED,)), path=("token",))
        if self.is_check(value, name):
            self.signed(node)
            return Value(marks=frozenset((USER,)), path=value.path)
        return Value(path=value.path)

    @staticmethod
    def is_check(target, name):
        if name == "()" or not AUTH.fullmatch(name) or NO_CHECK.fullmatch(name):
            return target.path[-2:] == ("auth", "getSession")
        return not DB_SESSION.fullmatch(name)

    def checked(self, target, name, args, everyone, node, names):
        """A library checks the visitor. The code names it but does not show it."""
        self.seen.refused = True
        self.seen.identified = True
        functions = [
            f for v in everyone for f in (v, *v.inner) if isinstance(f.made, Function)
        ]
        attaches = name in ("auth", "getAuth", "withSession")
        if functions and not attaches or THROWS.fullmatch(name):
            self.signed(node)
        if re.search(r"(?i)role|admin|permission", name):
            self.seen.role = True
        user = frozenset((USER,))
        for function in functions:
            if name == "user_passes_test":  # lambda user: user.is_superuser
                self.tested(
                    self.enter(function, [Value(marks=user)], {}, node, ""), node
                )
                continue
            self.enter(function, [request(), Value(marks=user)], {}, node, "")
        return Value(
            marks=user, path=(*target.path, "()")[-MAX_PATH:], inner=tuple(functions)
        )

    def token(self, target, name, args, named, node, known):
        """Reading a token without a check of its signature."""
        whole = [part.lower() for part in target.path]
        jwt = (
            any("jwt" in part or part in ("jose", "jsonwebtoken") for part in whole)
            or "jwt" in name.lower()
        )
        if not jwt:
            return None
        user, lower = Value(marks=frozenset((USER,)), path=("token",)), name.lower()
        word = None
        options = [v for v in (*args[1:], *named.values()) if v.table]
        if lower in (
            "decodejwt",
            "jwtdecode",
            "jwt_decode",
            "decode_jwt",
            "get_unverified_claims",
        ) or (lower == "decode" and not target.unit and not self.unit.python):
            word = UNSIGNED
        elif lower in (
            "decode",
            "verify",
            "verifyasync",
            "jwtverify",
            "decode_complete",
        ):
            for value in options:
                checks = value.table.get("verify_signature")
                if checks is not None and checks.kind == "false":
                    word = OFF
                names = value.table.get("algorithms")
                if names is not None and names.table:
                    if any(
                        (v.text or "").lower() == "none" for v in names.table.values()
                    ):
                        word = NONE
            for key in ("verify", "options"):
                if key in named and named[key].kind == "false":
                    word = OFF
            listed = named.get("algorithms")
            if listed is not None and listed.table:
                if any((v.text or "").lower() == "none" for v in listed.table.values()):
                    word = NONE
            after = [v for v in args if isinstance(v.made, Function)]
            for function in after:
                # (error, content) => ...: a test of either is a test of the token.
                self.enter(function, [user, user], {}, node, "")
            if not after:
                self.signed(node)
        else:
            return None
        self.seen.identified = True
        self.seen.proved |= word is None
        sent = bool(args and SENT.intersection(args[0].path))
        self.seen.proof |= sent and word is None
        if word:
            if sent:
                self.seen.sent.add(self.place(node))
            self.seen.tokens.setdefault(self.place(node), word)
            return replace(user, kind="token", given={"token": self.place(node)})
        return user

    def limited(self, name, base, everyone, node):
        """Whether a limit counts by an address that says little."""
        known = frozenset().union(*map(everything, everyone)) if everyone else NOBODY
        if any(v.path[-1:] == ("get_remote_address",) for v in everyone):
            known |= {PEER}
        if not {ADDR, PEER} & known:
            return False
        parts = [name, *(base.path if base is not None else ())]
        if base is not None and base.query is not None:
            parts.append(base.query.model)
        counts = base is not None and any(map(COUNTERS.fullmatch, base.path[-2:]))
        if counts or any(LIMITS.fullmatch(part) for part in parts if part):
            word = FORWARDED if ADDR in known else SHARED
            self.seen.addresses.setdefault(self.place(node), word)
        return False

    def enter(self, target, args, named, node, name):
        """Go through a function of the project, once for each kind of arguments."""
        if self.seen.unsure or self.seen.enough:
            # No missing check is reported any more. Look a little further for tokens.
            self.left -= 1
            if self.left < 0:
                self.seen.cut = True
                return EMPTY
        key = self.key(target, args, named, name)
        if key is None:
            return self.follow(target, args, named, name)
        seen, known = self.seen, self.done.get(key)
        if known is not None:
            seen.steps += 1
            copies = {}
            seen.add(known[0], copies)
            return copied(known[1], copies)
        fresh = self.seen = Seen()
        fresh.placed, fresh.calls = dict(seen.placed), seen.calls
        fresh.steps, fresh.testing = seen.steps, seen.testing
        fresh.enough = seen.enough or seen.unsure
        try:
            result = self.follow(target, args, named, name)
        finally:
            self.seen = seen
            seen.steps = fresh.steps
            seen.add(fresh, None)
        if not fresh.cut and len(self.done) < MAX_DONE:
            # What is given may have been changed on the way. Then nothing is kept.
            if self.key(target, args, named, name) == key:
                copies, kept = {}, Seen()
                kept.add(fresh, copies)
                self.done[key] = kept, copied(result, copies)
        return result

    def key(self, target, args, named, name):
        """What the result of a call depends on, or None if that is not known."""
        if target.given or target.env is None or target.env.around is not None:
            return None
        if any(target.made is known for known, _ in self.seen.calls):
            return None
        try:
            return (
                id(target.made),
                name,
                bool(self.seen.testing),
                target.own and spelled(target.own),
                tuple(spelled(value) for value in args),
                tuple((k, spelled(value)) for k, value in named.items()),
                tuple((k, spelled(value)) for k, value in self.seen.placed.items()),
            )
        except NotKnown:
            return None

    def follow(self, target, args, named, name):
        function, seen = target.made, self.seen
        again = any(function is known for known, _ in seen.calls)
        if again or len(seen.calls) >= self.most:
            seen.cut = True
            if not again:
                seen.deep = True
                self.deep.add(target.unit.path)
            known = (
                frozenset().union(*map(marks, (*args, *named.values())))
                if args or named
                else NOBODY
            )
            return Value(marks=known) if known else EMPTY
        names = Names(target.unit, target.env, target.own)
        before = seen.signed, seen.identified, seen.outside, seen.role, seen.secret
        around, self.unit = self.unit, target.unit
        seen.calls.append((function, results := []))
        try:
            self.bind(target, args, named, names)
            maker = target.own is None and not target.unit.python and makes(function)
            if maker:
                # function Notes(db) { this.list = ... } makes an object.
                names.known["this"] = Value(table={}, path=(function.name or "",))
            hoisted = [n for n in function.body if isinstance(n, Function)]
            self.many(hoisted, names)
            for part in function.body:
                if not isinstance(part, Function):
                    self.value(part, names)
        finally:
            seen.calls.pop()
            self.unit = around
        after = seen.signed, seen.identified, seen.outside, seen.role, seen.secret
        result = merged(results)
        if maker and nothing(result):
            result = names.known["this"]
        if SIGNATURE.fullmatch(name or "") and (
            before[0] != after[0] or after[2] > before[2]
        ):
            # Another server signed this request. No visitor is signed in by that.
            seen.verified = seen.secret = True
        checks = (
            name
            and AUTH.fullmatch(name)
            and not NO_CHECK.fullmatch(name)
            and not DB_SESSION.fullmatch(name)
            and not ABOUT_RIGHTS.fullmatch(name)
        )
        # A function that comes back, as from a decorator, is followed on its own.
        checks = checks and not isinstance(result.made, Function)
        if checks and before[:2] == after[:2] and before[3:] == after[3:]:
            if after[2] > before[2] or USER in marks(result):
                # The name says that it checks, but not how. That is not for us to deny.
                seen.unsure = seen.unsure or not {USER, CRED} & marks(result)
        return result

    def bind(self, target, args, named, names):
        function, unit = target.made, target.unit
        parameters = list(function.parameters)
        if (
            unit.python
            and function.method
            and parameters
            and parameters[0][0] in ("self", "cls")
        ):
            first = parameters.pop(0)[0]
            names.known[first] = target.own or Value(path=(first,))
        given, kinds = target.given or {}, unit.kinds.get(id(function), {})
        for index, (name, default) in enumerate(parameters):
            value = args[index] if index < len(args) else None
            value = named.get(name, value)
            if name in given and (
                value is None
                or nothing(value)
                or not (marks(value) or value.kind or value.made or value.table)
            ):
                value = given[name]
            if value is None:
                value = self.missing(name, default, kinds.get(name), unit, names)
            names.known[name] = value

    def missing(self, name, default, kind, unit, names):
        """A parameter that no call fills in."""
        if isinstance(default, Typed):
            kind = kind or default.type
            default = default.value
        if unit.python:
            found = self.injected(kind, unit)
            if found is not None:
                return found
            last = kind.name if isinstance(kind, (Name, Attr)) else ""
            if last in ("Request", "HttpRequest", "WebSocket") or name == "request":
                return request()
        if default is not None:
            return self.value(default, names)
        return Value(path=(name,))

    def injected(self, kind, unit, hops=0):
        """Annotated[X, Depends(f)], also under a name of its own."""
        if isinstance(kind, Name) and hops < 4:
            node, home = unit.names.get(kind.name), unit
            if isinstance(node, From) and node.member:
                home = self.project.find(unit, node.module)
                node = home.names.get(node.member) if home else None
                if node is None and home and home.problem:
                    self.seen.unsure = True
            if isinstance(node, Index) or isinstance(node, Name):
                return self.injected(node, home, hops + 1)
            return None
        if isinstance(kind, Index) and getattr(kind.base, "name", "") == "Annotated":
            for item in getattr(kind.key, "items", ())[1:]:
                if isinstance(item, Call) and getattr(item.func, "name", "") in (
                    "Depends",
                    "Security",
                ):
                    before, self.unit = self.unit, unit
                    try:
                        return self.value(item, self.module(unit))
                    finally:
                        self.unit = before
                if isinstance(item, Call) and getattr(item.func, "name", "") in (
                    "Header",
                    "Cookie",
                ):
                    return Value(marks=frozenset((CRED,)))
        return None

    # Records

    def outside_store(self, target, name, everyone, node):
        """A file that is written, or a program that is started, with what was sent."""
        known = frozenset().union(*map(everything, everyone)) if everyone else NOBODY
        path = [part.lower() for part in target.path]
        if REQ not in known:
            return
        if name in RUNS and not any(
            "process" in p or p in ("os", "execa") for p in path
        ):
            return
        if name in ("remove", "rename", "rm", "unlink", "save", "move") and not any(
            re.search("fs|os|shutil|file|path", p) for p in path[:-1]
        ):
            return
        kind = FILE if name in FILES else PROGRAM
        query = Query(kind, self.place(node), kind, known, by_request=True)
        self.note(query)

    def database(self, target, base, name, args, named, node):
        """A call that reads or writes stored records, or None."""
        everyone = [*args, *named.values()]
        if base is not None:
            query = base.query
            if query is not None and (name in CHAIN or name in FILTERS):
                if (
                    base.kind == "object"
                    and base.query.kind == CREATE
                    and name != "save"
                ):
                    return None
                return self.step(base, name, args, named, node)
            if query is not None and name in ("data", "json", "map", "forEach"):
                self.callbacks(base, everyone, node, looks=False)
                return base
        first = args[0] if args else EMPTY
        if name in QUERIES and first.text and (found := SQL.match(first.text)):
            result = self.sql(found, first, everyone, target, node)
            if base is not None and self.unit.python:
                # cursor.execute(...) and then cursor.fetchone()
                self.cursors[id(base)] = self.cursors[base.path] = base, result
            return result
        if name in ("fetchone", "fetchall", "fetchmany") and base is not None:
            known = self.cursors.get(id(base)) or self.cursors.get(base.path)
            if known is not None:
                return known[1]
        jobs = [p for p in (base.path if base is not None else ()) if p != "()"]
        if (
            name in ("add", "addBulk", "enqueue", "enqueue_job")
            and jobs
            and re.fullmatch(r"(?i).*(?:queue|jobs?|worker|scheduler)", jobs[-1])
            or name in ("delay", "apply_async")
            and self.unit.python
            and base is not None
        ):
            query = Query("job", self.place(node), JOB, everything(first))
            self.note(query)
            return Value(path=("job",))
        if (
            name in ("add", "delete", "refresh", "merge", "remove", "save")
            and first.query
            and base is not None
        ):
            if first.query.kind == CREATE and name in ("add", "merge", "save"):
                self.note(first.query)
            elif name in ("delete", "remove") and first.query.kind:
                self.note(replace(first.query, kind=DELETE, place=self.place(node)))
            elif name == "save" and first.query.kind == READ:
                self.note(replace(first.query, kind=UPDATE, place=self.place(node)))
            return first
        if name in ("execute", "scalar", "scalars", "exec") and first.query:
            return first
        path = [p for p in (base.path if base is not None else ()) if p]
        if (
            name
            in (
                "from",
                "from_",
                "table",
                "collection",
                "into",
                "getRepository",
                "query",
            )
            and (first.text or first.path or first.made)
            and first.query is None
        ):
            named_by = first.text or getattr(first.made, "name", None) or first.path[-1]
            if (
                named_by
                and re.fullmatch(r"[\w.\-\s/]{1,100}", named_by)
                and (first.text is None or not SQL.match(named_by))
            ):
                if name == "query" and not (first.made or names_class(first)):
                    return None
                if (
                    name in ("from", "table")
                    and path
                    and path[-1] in ("Array", "Buffer", "Object")
                ):
                    return None
                governed = base is not None and base.kind == "user-client"
                query = Query(model(named_by), self.place(node), governed=governed)
                if "select" in path:
                    query.kind = READ
                    self.note(query)
                return Value(query=query, path=(named_by,))
        if name in SEARCHES and (base is None or name not in ("exists",)):
            found = self.search(first, base, name, args, named, node, path)
            if found is not None:
                return found
        if name in ("get", "get_one") and len(args) > 1 and names_class(first):
            query = Query(model(self.called(first)), self.place(node), READ)
            if isinstance(first.made, Class):
                query.of = first
            self.filter(query, args[1:], {}, "id")
            self.note(query)
            return Value(query=query)
        if name == "knex" or "knex" in target.path and base is None:
            if first.text and re.fullmatch(r"[\w. ]+", first.text):
                return Value(
                    query=Query(model(first.text.split()[0]), self.place(node))
                )
        if name in KINDS and base is not None:
            return self.on_model(base, path, name, args, named, node)
        return None

    @staticmethod
    def called(value):
        return getattr(value.made, "name", None) or (
            value.path[-1] if value.path else ""
        )

    def search(self, first, base, name, args, named, node, path):
        """select(Model), db.insert(table), get_object_or_404(Model, pk=1)"""
        if (
            name in ("insert", "update", "delete", "select")
            and base is not None
            and not any(map(ROOTS.fullmatch, path))
        ):
            return None
        kind = {"insert": CREATE, "update": UPDATE, "delete": DELETE}.get(name, READ)
        if first.query is not None and name.endswith("404"):
            self.filter(first.query, args[1:], named)
            first.query.kind = first.query.kind or READ
            self.note(first.query)
            return first
        if name == "select" and not (first.made or names_class(first)):
            return None
        if not (
            isinstance(first.made, Class) or first.kind == "model" or names_class(first)
        ):
            return None
        query = Query(model(self.called(first)), self.place(node), kind)
        if isinstance(first.made, Class):
            query.of = first
        self.filter(query, args[1:], named)
        self.note(query)
        return Value(query=query)

    def sql(self, found, first, everyone, target, node):
        kind = SQL_KINDS[found[1].lower()]
        query = Query(model(found[2]), self.place(node), kind)
        self.looks_for(query, first.text, everyone)
        if COUNTED.match(first.text):
            return self.counted(query)
        self.note(query)
        if kind == READ:
            self.lists(query, FROM.split(first.text[:MAX_LIST], maxsplit=1)[0])
        return Value(query=query, path=(found[2],), kind="sql", text=first.text)

    def lists(self, query, text):
        """The fields that a query names: "name, phone". A star stands for all."""
        names = [n for n in FIELD.findall(text) if n.lower() != "select"]
        if names and "*" not in text and len(self.seen.held) < MAX_HELD:
            self.seen.held |= {(query.place, n) for n in names if held((n,))}
            self.seen.held.add((query.place, ""))

    @staticmethod
    def looks_for(query, text, everyone):
        """The values that an SQL command looks for."""
        known = frozenset().union(*map(everything, everyone))
        tail = WHERE.search(text)
        if tail and (looked := after_where(text, tail.start(), everyone)):
            # Which value stands where: UPDATE users SET name = ? WHERE id = ?
            query.asked |= NOBODY.union(*map(asked, looked))
            known = NOBODY.union(*map(everything, looked))
        if tail:
            columns = COLUMN.findall(tail[1][:1000])
            query.by_request = REQ in known and any(IDS.fullmatch(c) for c in columns)
            tied = [c for c in columns if OWNERS.fullmatch(c)]
            query.marks = known
            if REQ in known and USER in known and not tied and len(columns) == 1:
                query.marks = known - {
                    USER,
                    CRED,
                }  # the user is only written, not looked for

    def on_model(self, base, path, name, args, named, node):
        """prisma.note.findMany(...), Note.findById(...), noteRepository.save(...)"""
        spelled = next((p for p in reversed(path) if not ONLY_ROOT.fullmatch(p)), "")
        if len(path) > 1 and path[-1] in ("session", "event", "app", "store", "state"):
            if CLIENT.fullmatch(path[-2]):
                spelled = path[-1]  # prisma.session
        made = isinstance(base.made, Class)
        looks = (
            made
            and base.kind != "object"
            or base.kind == "model"
            or any(ROOTS.fullmatch(p) for p in path)
            or (
                path
                and path[-1][:1].isupper()
                and (name not in LOOSE or private(model(path[-1]), self.owned))
            )
        )
        if name in LOOSE and not looks or not (spelled or made):
            return None
        if name in COUNTS:
            values = [*args, *named.values()]
            looked = frozenset().union(*map(everything, values))
            return self.counted(
                Query(
                    model(spelled),
                    self.place(node),
                    marks=looked,
                    keys=NOBODY.union(*map(fields_of, values)),
                    asked=NOBODY.union(*map(asked, values)),
                )
            )
        if any(
            p
            in (
                "stripe",
                "Map",
                "Set",
                "createHash",
                "createHmac",
                "crypto",
                "cookies",
                "axios",
                "searchParams",
                "URLSearchParams",
            )
            for p in path
        ):
            return None
        if name not in LOOSE and not looks and not re.fullmatch(r"\w+", spelled):
            return None
        query = Query(
            model(getattr(base.made, "name", None) or spelled),
            self.place(node),
            KINDS[name],
        )
        tables = [
            v for v in args if v.table and ("where" in v.table or "data" in v.table)
        ]
        if tables:
            for value in tables:
                if "where" in value.table:
                    self.filter(query, [value.table["where"]], {})
                for part in ("data", "create", "values"):
                    self.columns(query.model, value.table.get(part, EMPTY))
                self.columns(query.model, value.table.get("where", EMPTY))
                for part in ("include", "select"):
                    # { include: { users: { where: { userId } } } } looks for the member.
                    more = value.table.get(part, EMPTY)
                    if USER in conditions(more):
                        query.marks |= {USER}
                        for key, one, _ in inside(more, 6):
                            query.asked |= asked(one) if key == "where" else NOBODY
        elif KINDS[name] == CREATE:
            for value in args[:1]:
                self.columns(query.model, value)
                if name == "save" and (value.query or USER in marks(value)):
                    query.marks = marks(value) & {USER}
        else:
            first = args[0] if args else EMPTY
            if first.table is not None or first.made or marks(first):
                self.filter(
                    query, args[:1], {}, None if first.table is not None else "id"
                )
            self.columns(query.model, first)
        chosen = [v.table["select"] for v in args if v.table and "select" in v.table]
        if query.kind == READ and chosen and chosen[0].table:
            self.lists(query, " ".join(filter(None, chosen[0].table)))
        if query.kind == CREATE:
            query.own = any(USER in everything(value) for value in args[:1])
        self.callbacks(Value(query=query), args, node)
        self.note(query)
        return Value(query=query, path=(spelled,))

    def filter(self, query, args, named, key=None, without=False):
        for value in args:
            if isinstance(value.made, Function):
                continue
            query.keys |= fields_of(value)
            query.asked |= asked(value)
            query.marks |= everything(value) | of_session(value)
            query.by_request |= by_request(value, key)
        query.keys |= frozenset(named)
        if not without:
            query.shown |= any(map(shown, args))
            query.shown |= any(shown(value, name) for name, value in named.items())
        for name, value in named.items():
            query.asked |= asked(value)
            query.marks |= everything(value) | of_session(value)
            query.by_request |= by_request(value, name)

    def counted(self, query):
        """How many records there are with this id that belong to this user."""
        if {USER, REQ} <= query.marks:
            self.seen.scopes.append(query)
        if USER in query.marks:
            # Seat.objects.filter(person=user, role__in=roles).exists()
            self.seen.role |= any(
                ROLES.fullmatch(key.split("__")[0]) for key in query.keys
            )
        return Value(marks=query.marks & {USER, REQ})

    def note(self, query):
        if query.model.rpartition("_")[2] in ("form", "serializer", "validator"):
            return
        if all(query is not known for known in self.seen.queries):
            self.seen.queries.append(query)

    def step(self, base, name, args, named, node):
        """The next call on a query that is being put together."""
        query = base.query
        if (
            name in COUNTS
            and isinstance(node, Call)
            and not isinstance(node.func, Name)
        ):
            # Only how many there are. That can still be a check of the owner.
            spelled = query.model
            if query.kind is not None and isinstance(node.func.base, Call):
                query.model = ""
            if query.kind is None or not query.model:
                values = [*args, *named.values()]
                looked = frozenset().union(*map(everything, values))
                return self.counted(
                    replace(
                        query,
                        model=spelled,
                        marks=query.marks | marks(base) | looked,
                        keys=query.keys.union(named, *map(fields_of, values)),
                        asked=query.asked.union(*map(asked, values)),
                    )
                )
        if base.kind == "sql":
            if args and name in QUERIES:
                # prepare("... WHERE id = ? AND owner_id = ?").get(id, user)
                self.looks_for(query, base.text, [*args, *named.values()])
            return base
        if query.kind is None:
            # The same start can be used by many queries.
            query = replace(query, place=self.place(node))
            query.governed = query.governed or base.kind == "user-client"
        kind = CHAIN.get(name)
        if kind is None and name in ("where", "filter_by", "filter"):
            kind = READ  # until a later call says something else
        if name == "save" and query.kind == READ:
            kind = UPDATE  # a record that was loaded before
        if kind and (
            query.kind is None
            or query.kind == READ
            and kind != READ
            and name not in ("add", "set", "pop")
        ):
            if query.kind is not None and base.query in self.seen.queries:
                query = replace(query, place=self.place(node))
            query.kind = kind
        value = replace(base, query=query, table=None, column=None)
        if name in FILTERS or name in KINDS and name not in CREATES:
            rows = args
            if name == "eq" and len(args) == 2 and args[0].text:
                rows = [Value(table={args[0].text: args[1]}, marks=marks(args[1]))]
            elif name in ("where", "andWhere") and len(args) > 1 and args[0].text:
                column = COLUMN.search(args[0].text)
                spelled = column[1] if column else args[0].text.split(".")[-1]
                last = args[-1]
                if last.table and len(last.table) == 1:
                    last = next(iter(last.table.values()))
                rows = [Value(table={spelled: last}, marks=marks(last))]
            elif (
                name in UPDATES
                and not name.startswith("findById")
                and args
                and args[0].table is None
            ):
                rows = []
            elif name in ("updateOne", "updateMany", "findOneAndUpdate", *BY_ID):
                rows = args[:1]
            elif name in ("update", "set"):
                rows = args[:1] if args and args[0].table is None else []
            wheres = [v.table["where"] for v in rows if v.table and "where" in v.table]
            self.filter(
                query,
                wheres or rows,
                named if name not in ("update", "create") else {},
                "id" if name in BY_ID or name in ("pop", "delete", "has") else None,
                name == "exclude",
            )
            for row in (*(wheres or rows), Value(table=named)):
                self.columns(query.model, row)
        elif kind == CREATE:
            for row in (*args[:1], Value(table=named)):
                self.columns(query.model, row)
                if USER in everything(row) and REQ not in query.marks:
                    query.marks |= {USER}
        self.callbacks(value, [*args, *named.values()], node)
        if query.kind:
            self.note(query)
        if name == "select" and args and args[0].text:
            self.lists(query, args[0].text[:MAX_LIST])
        return value

    def callbacks(self, value, args, node, looks=True):
        """notes.filter((note) => note.id === id): what is compared is looked for."""
        for given in args:
            if isinstance(given.made, Function):
                self.hands_on(value)
                row = Value(marks=frozenset((REC,)), kind="row")
                found = self.enter(given, [row], {}, node, "")
                if found.table is not None and looks:
                    self.filter(value.query, [found], {})


def records(node):
    """Whether a list or map can hold records: it is empty, or objects are in it."""
    if isinstance(node, Table):
        items = [item for _, item in node.pairs]
    else:
        items = node.items if isinstance(node, Group) else []
    return all(isinstance(item, (Table, Group, Call)) for item in items)


def leaves(paths):
    """Whether one of these ways ends the function, refuses, or lets the request on."""
    waiting = [node for path in paths for node in path]
    while waiting:
        node = waiting.pop()
        if isinstance(node, (Return, Exit)):
            return True
        if isinstance(node, Call):
            func = node.func
            if ENDS.fullmatch(getattr(func, "name", "") or ""):
                return True
            waiting += [func, *node.args]
        elif isinstance(node, Attr):
            waiting.append(node.base)
        elif isinstance(node, Block):
            waiting += node.body
        elif isinstance(node, Branch):
            waiting += [item for path in node.paths for item in path]
        elif isinstance(node, Other):
            waiting += node.items
        elif isinstance(node, Try):
            waiting += node.body
    return False


def only_sets(paths):
    """Whether these ways do nothing but give names a value, without any call."""
    waiting = [node for path in paths for node in path if node is not None]
    if not waiting:
        return False
    while waiting:
        node = waiting.pop()
        if isinstance(node, Block):
            waiting += node.body
        elif not isinstance(node, Assign) or not isinstance(node.target, Name):
            return False
        elif isinstance(node.value, Call):
            return False
    return True


def after_where(text, start, everyone):
    """The values for the signs behind WHERE, if every sign has one value."""
    values = [value for value in everyone if value.text != text]
    if len(values) == 1 and values[0].table and "0" in values[0].table:
        values = [*values[0].table.values()]
    signs = [*SIGNS.finditer(text)]
    numbers = [int(sign[1]) for sign in signs if sign[1]]
    if not signs or numbers and len(numbers) != len(signs):
        return []
    if len(values) != (max(numbers) if numbers else len(signs)):
        return []
    behind = [i for i, sign in enumerate(signs) if sign.start() > start]
    if numbers:
        return [values[numbers[i] - 1] for i in behind if numbers[i]]
    return [values[i] for i in behind]


def only_fields(nodes):
    """Whether this is a choice between fields or numbers, and not between conditions."""
    return len(nodes) > 1 and all(
        isinstance(node, Attr)
        or isinstance(node, Const)
        and type(node.value) in (int, float)
        for node in nodes
    )


def only_tells(paths):
    """Whether these ways are only calls that are not given the answer to write."""
    waiting = [node for path in paths for node in path if node is not None]
    if not waiting:
        return False
    while waiting:
        node = waiting.pop()
        if isinstance(node, Block):
            waiting += node.body
        elif type(node) is Other and len(node.items) == 1:
            waiting += node.items
        elif not isinstance(node, Call) or ENDS.fullmatch(
            getattr(node.func, "name", "") or ""
        ):
            return False
        elif any(
            getattr(item, "name", "") in ("res", "response", "reply", "ctx", "context")
            for item in node.args
        ):
            return False
    return True


def refusal(nodes):
    """Whether a way ends with an answer or an error, and not with nothing."""
    return any(
        isinstance(node, Exit)
        and not node.loop
        or isinstance(node, Return)
        and isinstance(node.value, (Call, Group))
        for node in nodes
    )


def only_on(nodes):
    """Whether this way does nothing but let the request on: return next()."""
    while len(nodes) == 1 and isinstance(nodes[0], Block):
        nodes = nodes[0].body
    if not 0 < len(nodes) < 3:
        return False
    node = nodes[0].value if isinstance(nodes[0], Return) else nodes[0]
    return (
        isinstance(node, Call)
        and getattr(node.func, "name", "") == "next"
        and not node.args
    )


def plain(made):
    """Whether a class only holds fields, such as the content of a token."""
    return not any(isinstance(node, Function) for node in made.body)


def names_read(function):
    """The names that a function reads, also in the functions inside it."""
    found, waiting = set(), [*function.body]
    while waiting:
        node = waiting.pop()
        if isinstance(node, Name):
            found.add(node.name)
        elif isinstance(node, Assign) and isinstance(node.target, Name):
            waiting.append(node.value)
        else:
            waiting += parts_of(node)
    return found


def parts_of(node):
    """The nodes directly below a node."""
    for name in getattr(node, "__dataclass_fields__", ()):
        value = getattr(node, name)
        items = value.values() if isinstance(value, dict) else value
        if isinstance(value, Node):
            yield value
        elif isinstance(value, (dict, list, tuple)):
            for item in items:
                if isinstance(item, Node):
                    yield item
                elif isinstance(item, (list, tuple)):
                    yield from (v for v in item if isinstance(v, Node))


def makes(function):
    """Whether a function sets fields of this, as constructors did before classes."""
    return any(
        isinstance(node, Assign)
        and isinstance(node.target, Attr)
        and isinstance(node.target.base, Name)
        and node.target.base.name == "this"
        for node in function.body
    )


def names_class(value):
    """Whether this can be a class of records that the code does not show."""
    if isinstance(value.made, Class):
        return value.kind != "object"
    last = value.path[-1] if value.path else ""
    return (
        value.kind == "model"
        or last[:1].isupper()
        and not last.isupper()
        and len(last) > 1
        and not marks(value)
    )


def _false(flow, node, names):
    if node.value is False:
        return Value(kind="false")
    if node.value is None:
        return NULL
    return flow._const(node, names)


def _eq(function):
    """eq(table.id, id) and and(a, b) put a condition together."""

    def call(flow, node, names):
        func = node.func
        name = getattr(func, "name", "")
        if name in COMPARES and len(node.args) == 2:
            left, right = flow.many(node.args, names)
            if left.column or left.path:
                spelled = left.column or left.path[-1]
                return Value(marks=everything(right), table={spelled: right})
        if name in JOINS and (node.args or node.named):
            values = flow.many(node.args, names)
            table = {f"{i}": value for i, value in enumerate(values)}
            table |= {key: flow.value(item, names) for key, item in node.named.items()}
            known = frozenset().union(*map(everything, table.values()))
            return Value(marks=known, table=table)
        return function(flow, node, names)

    return call


HANDLERS = {
    Const: _false,
    Name: Flow._name,
    Attr: Flow._attr,
    Index: Flow._index,
    Call: _eq(Flow._call),
    Group: Flow._group,
    Table: Flow._table,
    Join: Flow._join,
    Either: Flow._either,
    Compare: Flow._compare,
    Not: Flow._not,
    Branch: Flow._branch,
    Block: Flow._block,
    Try: Flow._try,
    Function: Flow._function,
    Class: Flow._class,
    Import: Flow._import,
    From: Flow._from,
    Typed: Flow._typed,
    Adjust: Flow._adjust,
    Assign: Flow._assign,
    Return: Flow._return,
    Exit: Flow._exit,
}
