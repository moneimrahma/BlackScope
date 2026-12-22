"""Find the routes of a Go web application, and what stands in front of each.

The functions that set routes up are followed in the order of their statements: which
router a name holds, with which prefix and middleware, and which function answers. Only
values that are routers or handlers are followed, everything else is ignored.
"""

import re
from dataclasses import dataclass, field

from . import go_syntax as go
from .go_types import Func, Global, strip

GIN, ECHO = "github.com/gin-gonic/gin", "github.com/labstack/echo"
CHI, MUX = "github.com/go-chi/chi", "github.com/gorilla/mux"
FIBER, PARAMS = "github.com/gofiber/fiber", "github.com/julienschmidt/httprouter"
ALICE = "github.com/justinas/alice"
FRAMEWORKS = {
    GIN: "gin",
    ECHO: "echo",
    CHI: "chi",
    MUX: "gorilla/mux",
    FIBER: "fiber",
    PARAMS: "httprouter",
    "net/http": "net/http",
}
VERBS = "GET POST PUT PATCH DELETE HEAD OPTIONS".split()
MAX_DEPTH = 10
MAX_ROUTES = 20_000
MAX_RUNS = 30_000
MAX_NODES = 200
# Functions of libraries that hand the handler on: {name: position of the handler}.
PASSES = {
    "net/http.StripPrefix": 1,
    "net/http.TimeoutHandler": 0,
    "net/http.MaxBytesHandler": 0,
    "net/http.HandlerFunc": 0,
    f"{GIN}.WrapF": 0,
    f"{GIN}.WrapH": 0,
    f"{GIN}.HandlerFunc": 0,
    f"{ECHO}.WrapHandler": 0,
    f"{ECHO}.HandlerFunc": 0,
}
HANDLERS = frozenset(
    (
        *("net/http.Handler", "net/http.HandlerFunc", f"{GIN}.HandlerFunc"),
        *(f"{ECHO}.HandlerFunc", f"{ECHO}.MiddlewareFunc", f"{FIBER}.Handler"),
        *(f"{PARAMS}.Handle", f"{MUX}.MiddlewareFunc", f"{GIN}.HandlersChain"),
        f"{ALICE}.Constructor",
    )
)
NEW = {
    f"{GIN}.New": GIN,
    f"{GIN}.Default": GIN,
    f"{ECHO}.New": ECHO,
    f"{CHI}.NewRouter": CHI,
    f"{CHI}.NewMux": CHI,
    f"{MUX}.NewRouter": MUX,
    f"{FIBER}.New": FIBER,
    f"{PARAMS}.New": PARAMS,
    "net/http.NewServeMux": "net/http",
}
KINDS = {
    f"{GIN}.RouterGroup": GIN,
    f"{GIN}.Engine": GIN,
    f"{GIN}.IRouter": GIN,
    f"{GIN}.IRoutes": GIN,
    f"{ECHO}.Echo": ECHO,
    f"{ECHO}.Group": ECHO,
    f"{CHI}.Mux": CHI,
    f"{CHI}.Router": CHI,
    f"{MUX}.Router": MUX,
    f"{MUX}.Route": MUX,
    f"{FIBER}.App": FIBER,
    f"{FIBER}.Router": FIBER,
    f"{PARAMS}.Router": PARAMS,
    "net/http.ServeMux": "net/http",
}


@dataclass(slots=True, eq=False)
class Router:
    """known: whether the place that made it was seen. mark: when it was made."""

    kind: str
    prefix: str = ""
    parent: object = None
    known: bool = True
    before: list = field(default_factory=list)  # (Layers, function, number)
    mark: tuple = (None, 0)
    same: object = None
    beside: bool = False  # made for one route of the parent, as chi does it

    def real(self):
        found = self
        while found.same is not None:
            found = found.same
        return found


class Outside(str):
    """The name of a library function, with the arguments that it is called with."""

    def __new__(cls, name, args):
        found = super().__new__(cls, name)
        found.args = args
        return found


class Called(tuple):
    """Funcs that make a handler, with the arguments that they are called with."""

    def __new__(cls, functions, args):
        found = super().__new__(cls, functions)
        found.args = args
        return found


@dataclass(slots=True, eq=False)
class Layers:
    """Functions that a request goes through. The last one answers.

    An item is a tuple of Funcs, a pair (Closure, Func around it), or text with the full
    name of something in a library, or "?name" if nothing is known about it.
    """

    items: list


@dataclass(slots=True, eq=False)
class Found:
    """One route."""

    kind: str
    method: str
    pattern: str
    layers: list
    router: Router | None
    path: str
    line: int
    mark: tuple = (None, 0)

    @property
    def framework(self):
        return FRAMEWORKS[self.kind]


def text(node):
    if isinstance(node, go.Text):
        return node.value or ""
    if isinstance(node, go.Binary):
        return "".join(text(item) or "" for item in node.items)
    if isinstance(node, (go.Ident, go.Select)) and isinstance(node.aim, Global):
        entry = node.aim
        values = entry.node.values
        if len(values) == len(entry.node.names):
            value = values[entry.index]
            return value.value or "" if isinstance(value, go.Text) else ""
    return ""


def verb(node):
    if isinstance(node, go.Select) and node.name.startswith("Method"):
        return node.name[6:].upper()
    return text(node).upper() or "ANY"


def children(node):
    for name in SLOTS[type(node)]:
        yield from flat(getattr(node, name))


def flat(value):
    if isinstance(value, go.Node):
        yield value
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from flat(item)


SLOTS = {
    kind: tuple(n for n in kind.__slots__ if n not in ("line", "aim", "type"))
    for kind in vars(go).values()
    if isinstance(kind, type) and issubclass(kind, go.Node)
}


BACKWARDS = {kind: names[::-1] for kind, names in SLOTS.items()}


def walk(nodes):
    """Every node, each before what is in it. This runs very often."""
    waiting = [nodes]
    while waiting:
        node = waiting.pop()
        kind = type(node)
        if kind is list or kind is tuple:
            waiting += node[::-1]
        elif (names := BACKWARDS.get(kind)) is not None:
            yield node
            for name in names:
                value = getattr(node, name)
                if value is not None and type(value) is not str:
                    waiting.append(value)


class Frame:
    """One run of a function."""

    __slots__ = ("function", "names", "result", "seen", "depth")

    def __init__(self, function, depth):
        self.function, self.depth = function, depth
        self.names, self.seen, self.result = {}, {}, None


class Finder:
    def __init__(self, world):
        self.world, self.routes = world, []
        self.fields, self.shared = {}, {}
        self.number = self.runs = 0
        self.done, self.active = {}, set()
        self.working = self.setup()

    def find(self):
        """All routes. Functions that make a router come first."""
        makers, others = [], []
        for function in self.world.functions:
            if function not in self.working:
                continue
            makes = self.working[function]
            takes = any(self.routed(kind) for kind in function.signature[1])
            (makers if makes and not takes else others).append(function)
        for function in makers:
            self.run(function, (), None, 0)
        for function in others:
            if function not in self.done:
                self.run(function, (), None, 0)
        return self.routes

    def routed(self, kind):
        kind = strip(kind)
        return bool(kind) and kind[0] == "named" and kind[1] in KINDS

    def setup(self):
        """{function: whether it makes a router} for all that set routes up, or call
        a function that does."""
        found, callers = {}, {}
        for function in self.world.functions:
            for node in walk(function.node.body or ()):
                if not isinstance(node, go.Call) or not isinstance(node.aim, tuple):
                    continue
                for aim in node.aim:
                    if isinstance(aim, Func):
                        callers.setdefault(aim, set()).add(function)
                    elif aim in NEW:
                        found[function] = True
                    elif aim.rpartition(".")[0] in KINDS or aim in DEFAULT:
                        found.setdefault(function, False)
        waiting = [*found]
        while waiting:
            for caller in callers.get(waiting.pop(), ()):
                if caller not in found:
                    found[caller] = False
                    waiting.append(caller)
        return found

    # Running

    def run(self, function, args, receiver, depth):
        """Follow one function with what it is given. Returns what it gives back."""
        self.runs += 1
        key = function, tuple(id(a) if a is not None else 0 for a in args), id(receiver)
        if key in self.done:
            return self.done[key]
        if function in self.active:
            return None
        if depth > MAX_DEPTH or self.runs > MAX_RUNS:
            self.world.cut.add(function.path)
            return None
        self.done[key] = self.done[function] = None
        self.active.add(function)
        frame, number = Frame(function, depth), 1
        node = function.node
        if node.receiver and node.receiver[0] not in (None, "_"):
            frame.names[number] = receiver
            number += 1
        for index, (name, _) in enumerate(node.shape.parameters):
            if name in (None, "_"):
                continue
            value = args[index] if index < len(args) else None
            if value is None and index < len(function.signature[1]):
                kind = strip(function.signature[1][index])
                if self.routed(kind):
                    value = Router(KINDS[kind[1]], known=False)
            frame.names[number] = value
            number += 1
        try:
            for entry in node.body or ():
                self.visit(entry, frame)
        except RecursionError:
            self.world.cut.add(function.path)
        self.active.discard(function)
        self.done[key] = frame.result
        return frame.result

    def visit(self, node, frame):
        if isinstance(node, go.Assign):
            values = [self.value(value, frame) for value in node.values]
            for target in node.targets:
                if isinstance(target, go.Index):
                    self.visit(target, frame)
            if len(values) == len(node.targets) or values:
                for target, value in zip(node.targets, values, strict=False):
                    self.bind(target, value, frame)
            return
        if isinstance(node, go.Declare):
            values = [self.value(value, frame) for value in node.values]
            for number, value in zip(node.aim or (), values, strict=False):
                if value is not None:
                    frame.names[number] = value
            return
        if isinstance(node, go.Return):
            values = [self.value(value, frame) for value in node.values]
            frame.result = frame.result or next((v for v in values if v), None)
            return
        if isinstance(node, go.Range) and self.table(node, frame):
            return
        if isinstance(node, go.Closure):
            return  # only what is called runs
        if isinstance(node, go.Call):
            self.value(node, frame)
            return
        for child in children(node):
            self.visit(child, frame)

    def table(self, node, frame):
        """A loop over a list of routes that is written in the code."""
        rows = self.rows(node.base)
        if not rows or len(node.targets) != 2:
            return False
        if len(rows) > MAX_NODES:
            self.world.cut.add(frame.function.path)
            return False
        target = node.targets[1]
        for row in rows:
            for key in [n for n in walk(node.body) if id(n) in frame.seen]:
                del frame.seen[id(key)]
            frame.names[target.aim] = row
            for entry in node.body:
                self.visit(entry, frame)
        return True

    def rows(self, node):
        if isinstance(node, (go.Ident, go.Select)) and isinstance(node.aim, Global):
            values = node.aim.node.values
            node = values[node.aim.index] if node.aim.index < len(values) else None
        if isinstance(node, go.Composite):
            rows = [value for _, value in node.rows]
            if all(isinstance(row, go.Composite) for row in rows):
                return rows
        return None

    def bind(self, target, value, frame):
        if value is None:
            return
        if isinstance(target, go.Ident):
            if isinstance(target.aim, Global):
                self.keep(self.shared, target.aim.full, value)
            elif isinstance(target.aim, int):
                frame.names[target.aim] = value
        elif isinstance(target, go.Select):
            aim = target.aim
            if isinstance(aim, Global):
                self.keep(self.shared, aim.full, value)
            elif isinstance(aim, tuple) and aim[0] == "field":
                self.keep(self.fields, aim[1:], value)

    @staticmethod
    def keep(table, key, value):
        known = table.get(key)
        if isinstance(known, Router) and isinstance(value, Router):
            known, value = known.real(), value.real()
            if known is not value and not known.known:
                known.same = value
                value.before += known.before
        table[key] = value

    # Values

    def value(self, node, frame):
        """A Router, Layers, a row of a table, or None."""
        if isinstance(node, go.Call):
            if id(node) in frame.seen:
                return frame.seen[id(node)]
            frame.seen[id(node)] = None
            found = frame.seen[id(node)] = self.call(node, frame)
            return found
        if isinstance(node, go.Ident):
            if isinstance(node.aim, int):
                return frame.names.get(node.aim)
            if isinstance(node.aim, Global):
                return self.of_package(node.aim)
            if isinstance(node.aim, tuple) and isinstance(node.aim[0], Func):
                return Layers([node.aim])
            return None
        if isinstance(node, go.Select):
            return self.selected(node, frame)
        if isinstance(node, go.Closure):
            return Layers([(node, frame.function)])
        if isinstance(node, go.Unary):
            return self.value(node.value, frame)
        if isinstance(node, go.Composite):
            return self.made(node, frame)
        if isinstance(node, (go.Assert, go.Slice)):
            return self.value(node.base, frame)
        for child in children(node) if node is not None else ():
            self.visit(child, frame)
        return None

    def of_package(self, entry):
        if entry.full not in self.shared:
            self.shared[entry.full] = None
            values = entry.node.values
            if entry.index < len(values) and len(values) == len(entry.node.names):
                frame = Frame(None, 0)
                self.shared[entry.full] = self.value(values[entry.index], frame)
        return self.shared[entry.full]

    def selected(self, node, frame):
        aim = node.aim
        if isinstance(aim, Global):
            return self.of_package(aim)
        if not isinstance(aim, tuple):
            return None
        if isinstance(aim[0], Func):
            return Layers([aim])
        base = self.value(node.base, frame)
        if isinstance(base, go.Composite):
            for value in self.field_of(base, node.name):
                return self.value(value, frame) or value
        if aim[0] == "field":
            return self.fields.get(aim[1:])
        if isinstance(base, Router):
            return base  # gin.Engine.RouterGroup
        return None

    @staticmethod
    def field_of(row, name):
        for index, (key, value) in enumerate(row.rows):
            if isinstance(key, go.Ident) and key.name == name:
                yield value
            elif key is None and row.type:
                yield from Finder.positional(row, index, value, name)

    @staticmethod
    def positional(row, index, value, name):
        shape = row.shape_names if hasattr(row, "shape_names") else None
        if shape and index < len(shape) and shape[index] == name:
            yield value

    def made(self, node, frame):
        kind = strip(node.type)
        for key, value in node.rows:
            found = self.value(value, frame)
            if found is not None and kind and kind[0] == "named":
                if isinstance(key, go.Ident) and kind[1] in self.world.types:
                    self.keep(self.fields, (kind[1], key.name), found)
        serves = self.serves(kind)
        if serves:
            return Layers([serves])
        if kind and kind[0] == "named" and kind[1] == "net/http.Server":
            return None
        return None

    def serves(self, kind):
        """The method that answers, of a type that is a handler."""
        kind = strip(kind)
        if kind and kind[0] == "named" and kind[1] in self.world.types:
            found = self.world.lookup(kind, "ServeHTTP")
            if found and found[0] == "method" and found[1]:
                return found[1]
        return None

    def layers(self, node, frame):
        """What a request goes through at this argument."""
        value = self.value(node, frame)
        if isinstance(value, go.Node) and value is not node:
            value = self.value(value, frame)
        if isinstance(value, (Layers, Router)):
            return value
        serves = self.serves(node.type)
        if serves:
            return Layers([serves])
        name = getattr(node, "name", "") or getattr(
            getattr(node, "func", None), "name", ""
        )
        aim = node.aim if isinstance(node.aim, tuple) else ()
        if aim and isinstance(aim[0], str) and aim[0] != "field":
            name = aim[0]
        if "/" in name and isinstance(node, go.Call):
            return Layers([Outside(name, node.args)])
        return Layers([name if "/" in name else f"?{name}"])

    def router(self, node, frame, kind):
        """The router that an expression holds. One is made if it was not seen."""
        value = self.value(node, frame)
        if isinstance(value, Router):
            return value.real()
        found = Router(kind, known=False)
        if isinstance(node, go.Unary):
            node = node.value
        if isinstance(node, go.Ident) and isinstance(node.aim, int):
            frame.names[node.aim] = found
        elif isinstance(node, (go.Ident, go.Select)) and isinstance(node.aim, Global):
            self.shared[node.aim.full] = found
        elif isinstance(node, go.Select) and isinstance(node.aim, tuple):
            if node.aim[0] == "field":
                self.fields[node.aim[1:]] = found
        return found

    # Calls

    def mark(self, frame):
        self.number += 1
        return frame.function, self.number

    def call(self, node, frame):
        aim = node.aim
        if aim == "convert":
            return self.value(node.args[0], frame) if node.args else None
        if not isinstance(aim, tuple) or not aim:
            if isinstance(node.func, go.Closure):
                for entry in node.func.body:
                    self.visit(entry, frame)
                return None
            base = self.value(node.func, frame)
            given = [self.value(arg, frame) for arg in node.args]
            return self.wrapped(base, given)
        if isinstance(aim[0], Func):
            return self.own(node, aim, frame)
        name = aim[0]
        if name in NEW:
            return Router(NEW[name], mark=self.mark(frame))
        if name in DEFAULT:
            return self.default(node, name, frame)
        kind, _, method = name.rpartition(".")
        if kind in KINDS and isinstance(node.func, go.Select):
            return self.routing(node, KINDS[kind], kind, method, frame)
        if name in PASSES and len(node.args) > PASSES[name]:
            return self.value(node.args[PASSES[name]], frame)
        if name.startswith(ALICE):
            return self.chain(node, method, frame)
        given = [self.value(arg, frame) for arg in node.args]
        if isinstance(node.func, go.Select):
            self.value(node.func.base, frame)
        if name == "builtin.append":
            items = [i for g in given if isinstance(g, Layers) for i in g.items]
            return Layers(items) if items else None
        kind = strip(node.type)
        returns = bool(kind) and (kind[0] == "library" or kind[:2] in GIVES)
        if any(given) and (returns or kind is None):
            return self.wrapped(Layers([Outside(name, node.args)]), given)
        return Layers([Outside(name, node.args)]) if returns else None

    @staticmethod
    def wrapped(front, given):
        """A handler with something in front of it."""
        inner = next((g for g in given if isinstance(g, Router)), None)
        if inner is not None:
            if isinstance(front, Layers):
                inner.real().before.append((front, None, 0))
            return inner
        items = [i for g in given if isinstance(g, Layers) for i in g.items]
        if isinstance(front, Layers):
            return Layers([*front.items, *items])
        return Layers(["?", *items]) if items else None

    def own(self, node, aim, frame):
        given = [self.value(arg, frame) for arg in node.args]
        receiver = None
        if isinstance(node.func, go.Select):
            receiver = self.value(node.func.base, frame)
        function = aim[0]
        results = function.signature[2]
        handles = bool(results) and self.handles(results[0])
        if function in self.working:
            found = self.run(function, tuple(given), receiver, frame.depth + 1)
            if isinstance(found, Router):
                return found
        if handles or any(isinstance(g, Router) for g in given) and results:
            return self.wrapped(Layers([Called(aim, node.args)]), given)
        return None

    def handles(self, kind):
        """Whether a type is a handler, or a function that makes one."""
        kind = strip(kind)
        for _ in range(3):
            if not kind:
                return False
            if kind[0] == "named":
                if kind[1] in HANDLERS:
                    return True
                under = self.world.under(kind)
                if under == kind:
                    return False
                kind = strip(under)
            elif kind[0] == "func":
                names = [strip(given) for given in kind[1]]
                if any(n and n[0] == "named" and n[1] in REQUESTS for n in names):
                    return True
                kind = strip(kind[2][0]) if kind[2] else None
            elif kind[0] == "list":
                kind = strip(kind[1])
            else:
                return False
        return False

    def default(self, node, name, frame):
        router = self.shared.get("net/http")
        if router is None:
            router = self.shared["net/http"] = Router("net/http")
        if len(node.args) > 1:
            self.add(node, router, "", node.args[0], node.args[1], (), frame)
        return None

    def chain(self, node, method, frame):
        base = None
        if isinstance(node.func, go.Select):
            base = self.value(node.func.base, frame)
        given = [self.layers(arg, frame) for arg in node.args]
        return self.wrapped(base, given) or base

    def routing(self, node, kind, owner, method, frame):
        base, args = node.func.base, node.args
        upper = method.upper()
        if owner == f"{MUX}.Route":
            return self.on_route(node, method, frame)
        router = self.router(base, frame, kind)
        if method in ("Use", "Pre"):
            for arg in args:
                if kind == FIBER and arg.type == ("basic", "string"):
                    continue
                layers = self.layers(arg, frame)
                if isinstance(layers, Layers):
                    router.before.append((layers, *self.mark(frame)))
            return router
        if kind == CHI and method == "With":
            found = self.child(router, "", args, frame)
            found.beside = True
            return found
        if kind == CHI and method in ("Group", "Route"):
            prefix = text(args[0]) if method == "Route" and args else ""
            inner = self.child(router, prefix, (), frame)
            self.enter(args[-1] if args else None, inner, frame)
            return inner
        if method == "Group":
            return self.child(router, text(args[0]) if args else "", args[1:], frame)
        if kind == CHI and method == "Mount" and len(args) == 2:
            return self.mount(node, router, text(args[0]), args[1], frame)
        if kind == MUX and method in (
            "PathPrefix",
            "Path",
            "Methods",
            "NewRoute",
            "Host",
        ):
            return self.on_route(node, method, frame)
        if upper in VERBS or method in (
            "Any",
            "All",
            "Handle",
            "HandleFunc",
            "Handler",
        ):
            return self.verbs(node, router, kind, method, frame)
        if method in ("Add", "Method", "MethodFunc", "Match", "HandlerFunc"):
            return self.verbs(node, router, kind, method, frame)
        return None

    def verbs(self, node, router, kind, method, frame):
        args, upper = [*node.args], method.upper()
        name = upper if upper in VERBS else "ANY"
        named = method in (
            "Add",
            "Method",
            "MethodFunc",
            "Match",
            "HandlerFunc",
            "Handler",
        )
        if named or method == "Handle" and kind in (GIN, PARAMS):
            if len(args) < 3:
                return None
            name = verb(args.pop(0))
        if len(args) < 2:
            return None
        pattern, *handlers = args
        if kind == ECHO:
            handler, before = handlers[0], handlers[1:]
        else:
            handler, before = handlers[-1], handlers[:-1]
        found = self.add(node, router, name, pattern, handler, before, frame)
        return found if kind == MUX else router

    def child(self, router, prefix, before, frame):
        found = Router(router.kind, prefix, router, router.known, mark=self.mark(frame))
        for arg in before:
            layers = self.layers(arg, frame)
            if isinstance(layers, Layers):
                found.before.append((layers, None, 0))
        return found

    def enter(self, node, router, frame):
        """func(r chi.Router) { ... } gets the new router."""
        if isinstance(node, go.Closure):
            number = node.aim[0] if node.aim else 0
            named = [n for n, _ in node.shape.parameters if n not in (None, "_")]
            if named:
                frame.names[number] = router
            for entry in node.body:
                self.visit(entry, frame)
        elif node is not None:
            value = self.value(node, frame)
            if isinstance(value, Layers) and isinstance(value.items[0], tuple):
                function = value.items[0][0]
                if isinstance(function, Func):
                    self.run(function, (router,), None, frame.depth + 1)

    def mount(self, node, router, prefix, inner, frame):
        value = self.layers(inner, frame)
        if isinstance(value, Router):
            value = value.real()
            if value is not router and value.parent is None:
                value.parent, value.prefix = router, prefix + value.prefix
                value.known = value.known and router.known
                value.mark = self.mark(frame)
        else:
            self.record(node, router, "ANY", prefix, value, [], frame)

    def on_route(self, node, method, frame):
        """The chain of gorilla/mux: r.Path("/x").Methods("GET").HandlerFunc(f)."""
        args = node.args
        if node.aim[0].startswith(f"{MUX}.Route."):
            found = self.value(node.func.base, frame)
        else:
            router = self.router(node.func.base, frame, MUX)
            found = Found(MUX, "ANY", "", [], router, frame.function.path, node.line)
        if not isinstance(found, Found):
            return None
        if method in ("Path", "PathPrefix"):
            found.pattern += text(args[0]) if args else ""
        elif method == "Methods":
            found.method = verb(args[0]) if args else "ANY"
        elif method == "Subrouter":
            return Router(
                MUX,
                found.pattern,
                found.router,
                found.router.known,
                mark=self.mark(frame),
            )
        elif method in ("Handler", "HandlerFunc") and args:
            value = self.layers(args[0], frame)
            if isinstance(value, Router):
                value = value.real()
                if value.parent is None and value is not found.router:
                    value.parent = found.router
                    value.prefix = found.pattern + value.prefix
                return found
            found.layers = value.items
            if len(self.routes) < MAX_ROUTES:
                self.routes.append(found)
        return found

    def add(self, node, router, method, pattern, handler, before, frame):
        value = pattern
        if not isinstance(pattern, (go.Text, go.Binary)):
            value = self.value(pattern, frame)
            value = value if isinstance(value, go.Node) else pattern
        address = text(value)
        if router.kind == "net/http":
            first, _, rest = address.partition(" ")
            if rest and first in VERBS:
                method, address = first, rest.strip()
        front = []
        for arg in before:
            layers = self.layers(arg, frame)
            if isinstance(layers, Layers):
                front += layers.items
        found = self.layers(handler, frame)
        if isinstance(found, Router):
            found = found.real()
            if found.parent is None and found is not router:
                found.parent = router
            return None
        return self.record(node, router, method, address, found, front, frame)

    def record(self, node, router, method, address, layers, front, frame):
        path = frame.function.path if frame.function else ""
        found = Found(
            router.kind,
            method or "ANY",
            address,
            [*front, *layers.items],
            router,
            path,
            node.line,
            self.mark(frame),
        )
        if len(self.routes) < MAX_ROUTES:
            self.routes.append(found)
        else:
            self.world.cut.add(path)
        return found


REQUESTS = frozenset(
    (
        *("net/http.Request", f"{GIN}.Context", f"{ECHO}.Context", f"{FIBER}.Ctx"),
        *HANDLERS,
    )
)
GIVES = frozenset(("named", name) for name in HANDLERS)
DEFAULT = frozenset(("net/http.HandleFunc", "net/http.Handle"))


def chain(route):
    """(what a request passes first, the whole address, whether all of it is known)."""
    found, prefix, known = [], "", True
    router, mark = route.router, route.mark
    for _ in range(30):
        if router is None:
            break
        router = router.real()
        known = known and router.known
        here = []
        for layers, function, number in router.before:
            # gin and chi use what was added before the route, if one function shows both.
            late = function is not None and function is mark[0] and number > mark[1]
            if not (late and router.kind in (GIN, CHI)):
                here += layers.items
        found = [*here, *found]
        prefix, mark = f"{router.prefix}/{prefix}", router.mark
        router = router.parent
    return found, re.sub("/{2,}", "/", f"/{prefix}/{route.pattern}"), known


def routes(world):
    return Finder(world).find()
