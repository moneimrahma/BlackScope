"""What stands in front of the routes of a Java project: who may go where.

Spring Security, Shiro, interceptors and servlet filters say it in one place for many
addresses. read finds these places in a file, and Gates answers for one address.
"""

import re
from dataclasses import dataclass, field

from .crypto_flow import Assign, Attr, Call, Const, Join, Name
from .weakness_code import children, dotted, walk
from .weakness_java_code import Handed, Kind, Made, Method

OPEN, SIGNED, ROLE, UNSURE = "open", "signed", "role", "unsure"
ORDER = ROLE, SIGNED, UNSURE, OPEN
MATCHERS = frozenset(
    "antMatchers requestMatchers mvcMatchers regexMatchers pathMatchers "
    "anyRequest anyExchange".split()
)
ALL = frozenset(("anyRequest", "anyExchange"))
SCOPES = frozenset("securityMatcher securityMatchers antMatcher mvcMatcher".split())
DECIDES = {
    **dict.fromkeys(("permitAll", "anonymous"), OPEN),
    **dict.fromkeys(("authenticated", "fullyAuthenticated", "rememberMe"), SIGNED),
    **dict.fromkeys(("hasRole", "hasAnyRole", "hasAuthority", "denyAll"), ROLE),
    "hasAnyAuthority": ROLE,
    "access": SIGNED,
}
CHAINS = frozenset(("HttpSecurity", "ServerHttpSecurity", "WebSecurity"))
GUARDS = frozenset(
    "Filter OncePerRequestFilter GenericFilterBean HttpFilter HandlerInterceptor "
    "HandlerInterceptorAdapter AsyncHandlerInterceptor ContainerRequestFilter "
    "WebFilter GlobalFilter AccessControlFilter AuthenticatingFilter "
    "FormAuthenticationFilter BasicHttpAuthenticationFilter AuthorizationFilter "
    "MethodInterceptor AbstractInterceptor Interceptor WebRequestInterceptor".split()
)
ABOUT_USERS = re.compile(
    r"(?i)auth|login|logon|signin|sign_in|token|jwt|session|permission|privilege|"
    r"security|credential|principal|admin|\bacl\b|sso|user(?!agent)"
)
NOT_USERS = re.compile(r"(?i)csrf|xss|cors|captcha|encoding|locale|charset|setup|cache")
REFUSES = frozenset(
    "sendError sendRedirect abortWith setStatus setStatusCode setComplete reject "
    "forward onAccessDenied write print println".split()
)
ASKS = re.compile(
    r"(?i)get(?:Attribute|Header|Session|Cookies?|UserPrincipal|RemoteUser|Subject|"
    r"Authentication|Principal|LoginUser|CurrentUser|LoginId\w*|Token)|verify\w*|"
    r"check(?:Login|Token|Permission)|validate\w*|parse(?:Token|Claims?\w*|Signed\w*)|"
    r"is(?:Authenticated|Login|Permitted|Valid)|if(?:Login|Auth\w*)"
)
SHIRO = re.compile(r"(?i)filterChain|chainDefinition|filterMap|filterRule")
XML = re.compile(
    rb"<security-constraint|<filter-class>|<intercept-url|<mvc:interceptor|"
    rb"shiroFilter|filterChainDefinitions|<interceptor-ref|<http\b[^>]*security"
)
SCHEME = re.compile(rb"spring-boot-starter-security|spring-security-config")
SETTINGS = (".xml", ".ini", ".gradle", ".kts")


ASKED = re.compile(r"\bhas(?:Any)?(?:Role|Authority)\s*\(([^()]*)\)")
QUOTED = re.compile(r"['\"]([^'\"]+)['\"]")
JOINS = re.compile(r"(?i)\b(?:and|or)\b|&&|\|\|")
IN_BRACKETS = re.compile(r"(?:perms|roles)\[([^\]]*)\]")


@dataclass(slots=True)
class Facts:
    """chains: one list of rules for each security chain. A rule is (method, addresses
    or None if they are not known, decision). scopes: the addresses a chain is for.

    installs: (class of an interceptor or filter, addresses, addresses left out).
    guards: {class: (it asks who the user is and refuses, its name is about users)}.
    elsewhere: a settings file decides this too. starter: Spring Security is there, and
    without a chain of its own it asks for a sign-in everywhere. aspects: code that runs
    around other methods is about users. asks: {(method, addresses): what a rule names
    as the roles that it lets in}.
    """

    chains: list = field(default_factory=list)
    installs: list = field(default_factory=list)
    guards: dict = field(default_factory=dict)
    resolvers: bool = False
    aspects: bool = False
    elsewhere: bool = False
    starter: bool = False
    asks: dict = field(default_factory=dict)


def settings(file):
    """A file that is not code but can say who may go where."""
    found = Facts()
    found.elsewhere = bool(XML.search(file.content))
    found.starter = bool(SCHEME.search(file.content))
    return found if found.elsewhere or found.starter else None


def read(body):
    found = Facts()
    for node in walk(body):
        if isinstance(node, Kind):
            _guard(node, found)
            values = _constants(node)
            for method in node.body:
                if isinstance(method, Method):
                    _method(method, values, found, node.name or "")
    some = found.chains or found.installs or found.guards or found.resolvers
    some = some or found.aspects
    return found if some else None


def _constants(kind):
    found = {}
    for item in kind.body:
        if isinstance(item, Assign) and isinstance(item.target, Name):
            texts = _texts(item.value, {})
            if texts and None not in texts:
                found[item.target.name] = texts
    return found


def _texts(node, values):
    """The addresses in an argument. None stands for one that is not known."""
    while type(node).__name__ == "Typed":
        node = node.value
    if isinstance(node, Const):
        return [node.value] if isinstance(node.value, str) else []
    if isinstance(node, (Name, Attr)):
        full = dotted(node) or ""
        if full.startswith("HttpMethod."):
            return []
        return values.get(full.rpartition(".")[2], [None])
    if isinstance(node, Join):
        parts = [_texts(item, values) for item in node.items]
        if any(len(p) != 1 for p in parts):
            return [None]
        # An unknown front, such as a version, can be anything.
        return ["".join("**" if p[0] is None else p[0] for p in parts)]
    if type(node).__name__ in ("Group", "Other"):
        return [text for item in node.items for text in _texts(item, values)]
    if isinstance(node, Call) and node.args:
        return [text for item in node.args for text in _texts(item, values)]
    return [None]


def _events(node):
    """Calls in the order in which they run, as (name, call)."""
    if node is None:
        return
    if isinstance(node, list):
        for item in node:
            yield from _events(item)
        return
    if isinstance(node, Call):
        name = getattr(node.func, "name", "") or ""
        if isinstance(node.func, Attr):
            yield from _events(node.func.base)
        if name == "access":  # what it is given can have an authenticated() of its own
            yield name, node
        for item in node.args:
            yield from _events(item)
        if name != "access":
            yield name, node
        return
    if isinstance(node, Handed):
        yield node.name, node
        return
    for item in children(node):
        yield from _events(item)


def _method(method, values, found, owner):
    kinds = {
        t.type.name.rpartition(".")[2]
        for _, t in method.parameters
        if t is not None and t.type is not None
    }
    values = dict(values)
    for node in walk(method.body):
        if isinstance(node, Assign) and isinstance(node.target, Name):
            texts = _texts(node.value, values)
            if texts and None not in texts:
                values[node.target.name] = texts
    if kinds & CHAINS:
        _chain(method, values, found, "WebSecurity" in kinds)
    if "InterceptorRegistry" in kinds:
        _interceptors(method, values, found, owner)
    _registered(method, values, found)
    _shiro(method, values, found)


def _http(call):
    for item in call.args[:1]:
        full = dotted(item) or ""
        if full.startswith("HttpMethod.") or ".HttpMethod." in full:
            return full.rpartition(".")[2]
    return None


def _simple(pattern):
    """A regular expression as an address with **, if it is that simple."""
    if pattern is None or not re.fullmatch(r"\^?(?:[\w/-]|\\[./-]|\.\*)*\$?", pattern):
        return None
    pattern = pattern.strip("^$").replace(".*", "**").replace("\\", "")
    # An address that ends with /** also means the folder itself.
    return pattern + "*" if pattern.endswith("/**") else pattern


def let_in(text):
    """The roles that a text or an expression lets in. None stands for anybody else."""
    if text is None:
        return [None]
    if "(" not in text:
        return [part.strip() for part in text.split(",")]
    names = [n for some in ASKED.findall(text) for n in QUOTED.findall(some) or [None]]
    rest = JOINS.sub("", ASKED.sub("", text)).strip("() ")
    other = rest and re.search(r"(?i)\bor\b|\|\||!(?!=)|\bnot\b", ASKED.sub("", text))
    return [*names, None] if other or not names else names


def _chain(method, values, found, ignoring):
    rules, scopes, waiting = [], [], None
    for name, call in _events(method.body):
        args = call.args if isinstance(call, Call) else []
        texts = [text for item in args for text in _texts(item, values)]
        if name in SCOPES:
            scopes += texts
        elif name in MATCHERS:
            if name in ALL:
                waiting = None, ["/**"]
            elif name == "regexMatchers":
                waiting = None, [_simple(text) for text in texts] or [None]
            elif not texts and isinstance(call, Call) and _http(call):
                waiting = _http(call), ["/**"]
            else:
                waiting = _http(call) if isinstance(call, Call) else None, texts
            if ignoring:
                rules.append((*waiting, OPEN))
                waiting = None
        elif name in DECIDES and waiting is not None:
            kind = DECIDES[name]
            if name == "access":
                said = " ".join(str(t) for t in texts)
                # Anything else is a manager of its own, which can ask for a role.
                kind = SIGNED if "uthenticated" in said else ROLE
                kind = OPEN if "permitAll" in said else kind
            rules.append((*waiting, kind))
            if kind == ROLE:
                names = [n for text in texts or [None] for n in let_in(text)]
                found.asks.setdefault((waiting[0], *waiting[1]), []).extend(names)
            waiting = None
    if rules or scopes:
        found.chains.append((rules, scopes))


def _interceptors(method, values, found, owner):
    one = None
    for name, call in _events(method.body):
        if not isinstance(call, Call):
            continue
        texts = [text for item in call.args for text in _texts(item, values)]
        if name == "addInterceptor" and call.args:
            name = _object(call.args[0], method)
            one = owner if name == "this" else name, [], []
            found.installs.append(one)
        elif one and name in ("addPathPatterns", "excludePathPatterns", "order"):
            if name != "order":
                one[1 if name == "addPathPatterns" else 2].extend(texts)


def _object(node, method):
    """The name of a class, or of the variable or method that gives an object of it."""
    if isinstance(node, Made):
        return node.func.name.rpartition(".")[2]
    if isinstance(node, Call):
        return getattr(node.func, "name", "") or ""
    name = getattr(node, "name", "") or ""
    for part in walk(method.body):
        if isinstance(part, Assign) and getattr(part.target, "name", None) == name:
            value = part.value
            while type(value).__name__ == "Typed":
                value = value.value
            if isinstance(value, Made):
                return value.func.name.rpartition(".")[2]
    return name


def _registered(method, values, found):
    """new FilterRegistrationBean(filter) with addUrlPatterns."""
    one = None
    for name, call in _events(method.body):
        if not isinstance(call, Call):
            continue
        if isinstance(call, Made) and call.func.name.endswith("FilterRegistrationBean"):
            one = ["", [], []]
            if call.args:
                one[0] = _object(call.args[0], method)
            found.installs.append(one)
        elif one and name == "setFilter" and call.args:
            one[0] = _object(call.args[0], method)
        elif one and name in ("addUrlPatterns", "setUrlPatterns"):
            one[1] += [t for item in call.args for t in _texts(item, values)]


def _shiro(method, values, found):
    rules = []
    for _, call in _events(method.body):
        if not isinstance(call, Call) or len(call.args) != 2:
            continue
        name = getattr(call.func, "name", "")
        base = getattr(getattr(call.func, "base", None), "name", "") or ""
        if name == "addPathDefinition" or name == "put" and SHIRO.search(base):
            address, said = (_texts(item, values)[:1] for item in call.args)
            if not said or not address:
                continue
            word = said[0] or ""
            kind = OPEN if word.startswith("anon") or word in ("logout",) else SIGNED
            kind = ROLE if "perms[" in word or "roles[" in word else kind
            rules.append((None, address, kind))
            if kind == ROLE:
                names = [n for some in IN_BRACKETS.findall(word) for n in let_in(some)]
                found.asks.setdefault((None, *address), []).extend(names)
    if rules:
        found.chains.append((rules, []))


def _about_users(kind):
    return bool(ABOUT_USERS.search(kind.name or "")) or any(
        isinstance(node, Const)
        and isinstance(node.value, str)
        and len(node.value) < 40
        and ABOUT_USERS.search(node.value)
        for node in walk(kind.body)
    )


def _guard(kind, found):
    above = {base.name.rpartition(".")[2] for base in kind.supers}
    if any("ArgumentResolver" in name for name in above):
        found.resolvers = True
    if any(mark.name.rpartition(".")[2] == "Aspect" for mark in kind.marks):
        found.aspects |= _about_users(kind) or any(
            isinstance(node, Call)
            and ABOUT_USERS.search(getattr(node.func, "name", "") or "")
            for node in walk(kind.body)
        )
    if not above & GUARDS and not any(
        name.endswith(("Filter", "Interceptor", "InterceptorAdapter")) for name in above
    ):
        return
    names, throws, refuses = set(), False, False
    for node in walk(kind.body):
        if isinstance(node, Call):
            names.add(getattr(node.func, "name", "") or "")
        elif type(node).__name__ == "Exit" and not (node.loop or node.label):
            throws = True
        elif type(node).__name__ == "Return" and isinstance(node.value, Const):
            refuses = refuses or node.value.value is False
    asks = any(ASKS.fullmatch(name) for name in names)
    users = _about_users(kind)
    if NOT_USERS.search(kind.name or ""):
        return
    sure = asks and users and bool(names & REFUSES or throws or refuses)
    where = None
    for mark in kind.marks:
        if mark.name.rpartition(".")[2] == "WebFilter":
            where = [
                text
                for key in ("value", "urlPatterns")
                if key in mark.named
                for text in _texts(mark.named[key], {})
            ]
    bound = above & {"ContainerRequestFilter", "GlobalFilter"}
    bean = any(
        m.name.rpartition(".")[2] in ("Component", "Provider", "Service", "Order")
        for m in kind.marks
    )
    interceptor = any("Interceptor" in name for name in above)
    found.guards[kind.name or ""] = (
        SIGNED if sure else UNSURE if users else None,
        where if where is not None else ["/**"] if bound or bean else [],
        interceptor,
    )


def matches(address, pattern):
    """Whether an address, which can have {names}, fits a pattern with * and **."""
    if pattern is None:
        return False
    tail = r"/\*\*|" if pattern.endswith("/**") else ""
    parts = [p for p in re.split(rf"({tail}\*\*|\*|\?|\{{[^{{}}]*\}})", pattern) if p]
    if pattern.endswith("/*") and pattern.count("*") == 1:
        parts[-1] = "**"  # servlet filters mean everything below
    size, places = len(address), {0}  # where the parts so far can end
    for part in parts:
        if part == "**":
            places = {*range(min(places), size + 1)}
        elif part == "/**":
            deeper = [p for p in places if address.startswith("/", p)]
            places |= {*range(min(deeper) + 1, size + 1)} if deeper else set()
        elif part == "*" or part.startswith("{"):
            ends = set()
            for place in sorted(places):
                while place not in ends:
                    ends.add(place)
                    if place == size or address[place] == "/":
                        break
                    place += 1
            places = ends
        elif part == "?":
            places = {p + 1 for p in places if p < size}
        else:
            places = {p + len(part) for p in places if address.startswith(part, p)}
        if not places:
            return False
    return size in places


class Gates:
    """What the whole project says about an address."""

    def __init__(self, facts):
        self.chains, self.installs, self.guards = [], [], {}
        self.asks = {}
        self.elsewhere = starter = self.resolvers = aspects = False
        for one in facts:
            self.chains += one.chains
            for rule, names in one.asks.items():
                self.asks.setdefault(rule, []).extend(names)
            self.installs += one.installs
            self.guards.update(one.guards)
            self.elsewhere |= one.elsewhere
            self.resolvers |= one.resolvers
            aspects |= one.aspects
            starter |= one.starter
        self.default = starter and not self.chains
        # Classes that something in the project turns on for some addresses.
        self.known = {self.guard(name) for name, _, _ in self.installs} - {None}
        # Something here is about users, and the code does not show what it does.
        self.veiled = self.resolvers or self.elsewhere or aspects
        self.veiled |= any(kind == UNSURE for kind, *_ in self.guards.values())
        self.veiled |= any(
            self.guard(name) is None and ABOUT_USERS.search(name) is not None
            for name, _, _ in self.installs
        )

    def guard(self, name):
        """A class by its name, or by the name of a variable or method for it."""
        if name in self.guards:
            return name
        low = name.lower().removeprefix("get")
        return next((g for g in self.guards if g.lower() == low), None)

    def roles(self, method, address):
        """Every role that the chains let in here. Nothing if they do not say it."""
        address = "/" + address.strip("/")
        for rules, scopes in self.chains:
            known = [s for s in scopes if s is not None]
            if known and not any(matches(address, s) for s in known):
                continue
            for verb, patterns, decision in rules:
                if verb and method not in (verb, "ANY"):
                    continue
                if None in patterns:
                    return []
                if any(matches(address, pattern) for pattern in patterns):
                    if decision == ROLE:
                        return self.asks.get((verb, *patterns), [])
                    break
        return []

    def ask(self, method, address):
        """(OPEN, SIGNED, ROLE, UNSURE or None, whether that names this address)."""
        address = "/" + address.strip("/")
        found, unclear = [], False
        for rules, scopes in self.chains:
            known = [s for s in scopes if s is not None]
            if known and not any(matches(address, s) for s in known):
                continue
            for verb, patterns, decision in rules:
                if verb and method not in (verb, "ANY"):
                    continue
                if any(matches(address, pattern) for pattern in patterns):
                    exact = not {*patterns} & {"/**", "/*"}
                    found.append((decision, exact))
                    break
                if None in patterns and decision != OPEN:
                    found.append((UNSURE, False))  # it may be meant for this one
                    unclear = True
                    break
        for name, wanted, left in self.installs:
            guard = self.guard(name)
            kind = self.guards[guard][0] if guard else UNSURE
            if guard is None and not ABOUT_USERS.search(name):
                continue
            if kind is None:
                continue
            if wanted and not any(p is None or matches(address, p) for p in wanted):
                continue
            about = " ".join([name, *(p for p in wanted if p)])
            if kind == SIGNED and "admin" in about.lower():
                kind = ROLE
            if any(p is not None and matches(address, p) for p in left):
                found.append((OPEN, True))
                continue
            found.append((UNSURE if None in left else kind, False))
        for name, (kind, where, interceptor) in self.guards.items():
            if kind and name not in self.known and not interceptor and not self.chains:
                if any(p is None or matches(address, p) for p in where):
                    found.append((kind, False))
        for wanted in (ROLE, UNSURE, SIGNED, OPEN) if unclear else ORDER:
            for decision, exact in found:
                if decision == wanted:
                    return decision, exact
        if self.default:
            return SIGNED, False
        return (UNSURE, False) if self.elsewhere else (None, False)
