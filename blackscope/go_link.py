"""Turn a Go project into the common tree of the weakness scan.

go_types says what each call reaches. Here every function becomes nodes of the common
tree with that answer in it, so that the engine follows values without looking up a name.
What Go code does to a value through a pointer is written as an assignment: after
json.Unmarshal(data, &x) the tree says x = json.Unmarshal(data).
"""

import posixpath
import re

from . import go_patterns, go_routes, go_signs, go_types
from . import go_syntax as go
from .crypto_analysis import BROKEN
from .crypto_flow import (
    Assign,
    Attr,
    Block,
    Branch,
    Call,
    Class,
    Const,
    Exit,
    Function,
    Group,
    Index,
    Join,
    Name,
    Other,
    Return,
    Table,
    Typed,
)
from .go_rules import SOURCES, vague
from .go_signs import fixed
from .go_types import BASIC, Func, Global, strip
from .weakness_code import Aimed, Code, Compare, Logic, Not, Results
from .weakness_names import Target

LANGUAGE = "go"
NUMBERS = BASIC - {"any", "comparable", "error", "string", "byte", "rune", "uint8"}
# Types of libraries whose values cannot hold text that somebody chose.
PLAIN = frozenset(
    (
        *("time.Time", "time.Duration", "net.IP", "net/netip.Addr", "os.FileMode"),
        *("github.com/google/uuid.UUID", "github.com/gofrs/uuid.UUID"),
        *("github.com/satori/go.uuid.UUID", "io/fs.FileMode", "time.Month"),
        *("go.mongodb.org/mongo-driver/bson/primitive.ObjectID", "math/big.Int"),
    )
)
# library call: position of the argument that it fills. -1 is the object before the dot,
# and then the arguments go in.
FILLS = {
    "encoding/json.Unmarshal": 1,
    "encoding/json.Decoder.Decode": 0,
    "encoding/xml.Unmarshal": 1,
    "encoding/xml.Decoder.Decode": 0,
    "encoding/gob.Decoder.Decode": 0,
    "encoding/binary.Read": 2,
    "gopkg.in/yaml.Unmarshal": 1,
    "gopkg.in/yaml.Decoder.Decode": 0,
    "github.com/goccy/go-json.Unmarshal": 1,
    "github.com/json-iterator/go.Unmarshal": 1,
    "github.com/mitchellh/mapstructure.Decode": 1,
    "github.com/gorilla/schema.Decoder.Decode": 0,
    "github.com/go-chi/render.DecodeJSON": 1,
    "github.com/go-chi/render.Decode": 1,
    "github.com/go-chi/render.Bind": 1,
    "github.com/go-playground/form.Decoder.Decode": 0,
    "github.com/gorilla/websocket.Conn.ReadJSON": 0,
    **{
        f"github.com/gin-gonic/gin.Context.{start}Bind{end}": 0
        for start in ("", "Should", "Must")
        for end in ("", "JSON", "Query", "Uri", "XML", "YAML", "Header", "With")
    },
    "github.com/gin-gonic/gin.Context.BindUri": 0,
    "github.com/gin-gonic/gin.Context.ShouldBindBodyWith": 0,
    "github.com/labstack/echo.Context.Bind": 0,
    "github.com/labstack/echo.DefaultBinder.Bind": 0,
    "github.com/gofiber/fiber.Ctx.BodyParser": 0,
    "github.com/gofiber/fiber.Ctx.QueryParser": 0,
    "github.com/gofiber/fiber.Ctx.ParamsParser": 0,
    "io.Copy": 0,
    "io.CopyN": 0,
    "io.CopyBuffer": 0,
    "io.ReadFull": 1,
    "io.WriteString": 0,
    "fmt.Fprintf": 0,
    "fmt.Fprint": 0,
    "fmt.Fprintln": 0,
    "fmt.Sscanf": 2,
    "fmt.Sscan": 1,
    **{
        f"{kind}.{name}": -1
        for kind in ("strings.Builder", "bytes.Buffer")
        for name in ("Write", "WriteString", "WriteRune", "WriteByte", "ReadFrom")
    },
    "net/url.Values.Set": -1,
    "net/url.Values.Add": -1,
    "net/http.Header.Set": -1,
    "net/http.Header.Add": -1,
}
# Only these kinds of objects are changed by writing into them.
WRITTEN = ("io.", "fmt.F")
BUFFERS = ("strings.Builder", "bytes.Buffer", "bufio.Writer", "text/tabwriter.Writer")
WRITERS = ("net/http.ResponseWriter", "github.com/gin-gonic/gin.ResponseWriter")
WRITER_NAMES = {**dict.fromkeys(WRITERS, "net/http.ResponseWriter")}
# Parts of library objects that are tested in one place and used in another.
PARTS = ("archive/zip.File", "archive/tar.Header.", "net/http.Request.URL.")
PATHS = ("net/url.URL.EscapedPath",), ("github.com/gofiber/fiber.Ctx.Path",)
CLEANED = (
    *("path.Clean", "path/filepath.Clean", "path.Join", "path/filepath.Join"),
    *("path.Dir", "path/filepath.Dir"),
)
MAKES_ERRORS = frozenset(
    "New Errorf Error Wrap Wrapf WithMessage WithStack NewHTTPError NewError".split()
)
ENDINGS = frozenset(
    ("os.Exit", "runtime.Goexit", "builtin.panic")
    + tuple(
        f"log.{kind}{form}" for kind in ("Fatal", "Panic") for form in ("", "f", "ln")
    )
)
REPLACES = ("strings.ReplaceAll", "strings.Replace")
FORMATS = {"fmt.Sprintf": 0, "fmt.Fprintf": 1, "fmt.Appendf": 1}
VERB = re.compile(
    r"%(?:%|[-+# 0]*(?:[0-9]+|\*)?(?:\.[0-9*]*)?(?:\[[0-9]+\])?([a-zA-Z]))"
)
# Calls that take text as SQL but objects as conditions: {name: which argument}.
EITHER = {
    f"{kind}.{name}": position
    for kind in ("gorm.io/gorm.DB", "github.com/jinzhu/gorm.DB")
    for position, names in (
        (0, "Where Or Not Having Order Select Group"),
        (1, "First Last Take Find Delete FirstOrInit"),
    )
    for name in names.split()
}
BUILDERS = (
    *("github.com/Masterminds/squirrel.", "xorm.io/", "github.com/go-xorm/xorm."),
    "github.com/doug-martin/goqu.",
)
# Sources that give one part of the address, which the router ends at a slash.
SEGMENTS = {
    "github.com/gin-gonic/gin.Context.Param": 0,
    "github.com/gofiber/fiber.Ctx.Params": 0,
    "github.com/julienschmidt/httprouter.Params.ByName": 0,
    "github.com/go-chi/chi.URLParam": 1,
    "github.com/gorilla/mux.Vars": None,
}
SPLITS = (("strings.Split",),)
VARIABLES = "github.com/gorilla/mux.Vars"
# In these routes a parameter can hold a slash: /files/*path and /{path:.*}
WIDE = re.compile(r"/[*](\w+)|[{](\w+):[^{}]*(?:[./]|\[\^|\\[SDW])")
ESCAPED = re.compile(r"\\[^SDW/]")
# Maps whose keys a visitor writes as well.
SENT_MAPS = ("net/url.Values", "net/http.Header", "mime/multipart.Form")
# With these a slash can come in as %2F.
DECODES = frozenset(
    ("UseRawPath", "UseEncodedPath", "UnescapePath", "PathUnescape", "QueryUnescape")
)
# Functions of libraries that say that they write JSON.
MAKES_JSON = re.compile(
    r"\.(?:To|Marshal|Encode|Write|As)(?:Pretty)?(?i:json)\w{0,12}$"
)
# Methods of libraries whose names say that they give back a text, changed a little.
CHANGES_TEXT = re.compile(
    r"(?:Remove|Strip|Trim|Normali[sz]e|Unescape|Decode|Substr|Pad|Collapse)(?![a-z])|"
    r"(?:To|As)(?:String|Text|Camel|Snake|Title)\w{0,8}$"
)
SAFE = frozenset(("html/template.HTML", "html/template.HTMLAttr"))
# Methods that give the same value for the same request each time.
STEADY = frozenset(
    "FormValue PostFormValue PathValue Param Query PostForm GetHeader QueryParam Params "
    "URLParam ByName".split()
)
MARKUP = re.compile(r"<(?:!doctype|/?[a-z][a-z0-9]*[\s>/])", re.I)
TEMPLATES = {
    "text/template.Template.Execute": 1,
    "text/template.Template.ExecuteTemplate": 2,
}
# Their second argument says what kind of content they send.
SENDS = (
    "github.com/gin-gonic/gin.Context.Data",
    "github.com/labstack/echo.Context.Blob",
)
COMMANDS = frozenset(
    "Query QueryRow Queryx QueryRowx Exec Raw Prepare NewRaw Select Get MustExec "
    "QueryContext QueryRowContext ExecContext SelectContext GetContext".split()
)
SQL = re.compile(
    r"\s*(?:select|insert\s+into|replace\s+into|update|delete\s+from|with|drop|alter|"
    r"create|pragma)\s",
    re.I,
)
# A test of the result counts for the value: their last argument in another form.
SLASHES = tuple(f"path/filepath.{name}" for name in ("FromSlash", "ToSlash", "Rel"))
# An address is the same in parts, so that a test of its host counts for the text.
PARSED = ("net/url.Parse", "net/url.ParseRequestURI")
RESOLVED = (("path/filepath.Rel",), ("path/filepath.Clean",), ("path.Clean",))
SWAPPED = {"<=": "<", ">": "<", ">=": "<"}


def read(file):
    """The Code of one file, with a small tree of Go in it until link is called."""
    parsed = go.parse(file.content)
    return Code(LANGUAGE, parsed, BROKEN if parsed.broken else None)


class Linked:
    """The whole project. files: {path: go_syntax.File}, modules: {path of a go.mod: what
    go_types.settings read in it}.

    names: {full name: Target} for its functions, types and variables.
    """

    def __init__(self, files, modules):
        modules = {posixpath.dirname(path): facts for path, facts in modules.items()}
        self.world = go_types.World(files, modules)
        for function in self.world.functions:
            try:
                go_types.resolve(self.world, function)
            except RecursionError:
                self.world.cut.add(function.path)
        self.names, self.doubts = {}, None
        for package in self.world.packages.values():
            for name, entry in package.names.items():
                path = entry.path if isinstance(entry, Func) else entry.source.path
                line = entry.node.line
                self.names[f"{package.path}.{name}"] = Target(path, name, line)
        for function in self.world.functions:
            full_name = f"{function.package}.{function.name}"
            place = Target(function.path, function.name, function.node.line)
            self.names.setdefault(full_name, place)

    def trees(self):
        """Yield (path, Code) for every file."""
        return trees(self.world)


def wide(known):
    """Names of parameters that can hold a slash, or None if all of them can."""
    found = set()
    for function in known.functions:
        for node in go_routes.walk(function.node.body or ()):
            if isinstance(node, (go.Select, go.Ident)) and node.name in DECODES:
                return None
            if isinstance(node, go.Text) and "/" in (node.value or ""):
                text = ESCAPED.sub("x", node.value)
                found |= {a or b for a, b in WIDE.findall(text)}
    return found


def trees(known):
    by_path = {}
    for function in known.functions:
        by_path.setdefault(function.path, []).append(function)
    for package in known.packages.values():
        for source in package.sources:
            if source.path in known.tests:
                yield source.path, Code(LANGUAGE, [], None)
                continue
            body = [Class(node.line, 1, node.name) for node in source.file.types]
            broken = BROKEN if source.file.broken else None
            try:
                body += _values(known, source)
            except RecursionError:
                known.cut.add(source.path)
            for function in by_path.get(source.path, ()):
                try:
                    body.append(Lower(known, function).function())
                except RecursionError:
                    known.cut.add(source.path)
            yield source.path, Code(LANGUAGE, body, broken)


def _values(known, source):
    """The variables of a package that one file declares."""
    found = []
    names = go_types.Names(known, source)
    lower = Lower(known, None)
    for node in source.file.values:
        for value in node.values:
            names.expression(value)
        lower.pending = []
        values = [lower.expression(value) for value in node.values]
        targets = [Name(node.line, 1, n) for n in node.names]
        if len(values) == len(targets):
            pairs = zip(targets, values, strict=True)
            found += lower.pending
            found += [Assign(node.line, 1, t, v, declares=True) for t, v in pairs]
        elif values:
            target = Group(node.line, 1, targets)
            found += lower.pending
            found.append(Assign(node.line, 1, target, values[0], declares=True))
    return found


def full(kind):
    """The full name of a type, without pointers."""
    kind = strip(kind)
    return kind[1] if kind and kind[0] == "named" else None


def same(base, name, args):
    """A name for a field or a getter of base, which gives the same each time."""
    if not all(isinstance(arg, Const) for arg in args):
        return None
    path = [f"{name}({', '.join(repr(arg.value) for arg in args)})"]
    while isinstance(base, Attr):
        path.append(base.name)
        base = base.base
    if isinstance(base, Aimed) and base.again:
        path.append(base.again)
    elif isinstance(base, Name):
        path.append(base.name)
    else:
        return None
    return ".".join(reversed(path))


class Lower:
    """One function."""

    def __init__(self, known, function):
        self.world, self.current = known, function
        self.pending, self.results, self.fails = [], [], []
        self.later = set()  # local variables that are a position, but never the first
        self.given = set()  # numbers of parameters
        self.renews = {}  # {(list, place): the list that a loop makes of it}
        self.once = {}  # {number of a local variable: what it was made from}
        self.page = page(function.node.body or ()) if function else None
        self.held, self.open = (
            self.parts(function.node.body or ()) if function else {},
            False,
        )

    # Names

    @staticmethod
    def local(name, number):
        return f"{name}#{number}" if number else name

    def parameter(self, line, name, number, kind):
        place = line, 1
        named = full(kind)
        value = Typed(*place, Name(*place, named)) if named else None
        return self.local(name or f"_{number}", number), value

    def parameters(self, shape, signature, start, receiver=None):
        """Numbers follow the order in which go_types declares the names."""
        found, number = [], start
        given = [*shape.parameters]
        kinds = [*(signature[1] if signature else ())]
        if receiver:
            given.insert(0, receiver)
            kinds.insert(0, self.current.receiver)
        for index, (name, _) in enumerate(given):
            kind = kinds[index] if index < len(kinds) else None
            if name in (None, "_"):
                found.append((f"_{index}#", self.parameter(shape.line, "", 0, kind)[1]))
                continue
            found.append(self.parameter(shape.line, name, number, kind))
            self.given.add(number)
            number += 1
        return found, number

    def function(self):
        function, node = self.current, self.current.node
        given, number = self.parameters(
            node.shape, function.signature, 1, node.receiver
        )
        self.results = [self.results_of(node.shape, number)]
        self.fails = [self.can_fail(function.signature)]
        body = [*self.shared(range(1, number)), *self.block(node.body or ())]
        return Function(node.line, 1, function.name, given, body)

    def results_of(self, shape, number):
        found = []
        for name, _ in shape.results:
            if name not in (None, "_"):
                found.append(self.local(name, number))
                number += 1
            elif name == "_":
                found.append("_")
        return found

    # Statements

    def block(self, body):
        found = []
        for node in body:
            found += self.statement(node)
        return found

    def statement(self, node):
        outer, self.pending = self.pending, []
        method = getattr(self, "_" + type(node).__name__, None)
        if method:
            nodes = method(node)
        else:
            nodes = [self.expression(node)]
            if isinstance(node, go.Call) and self.ends(node):
                nodes.append(Exit(node.line, 1))
        nodes = [*self.pending, *nodes]
        self.pending = outer
        return nodes

    @staticmethod
    def ends(node):
        return isinstance(node.aim, tuple) and node.aim[0] in ENDINGS

    def scoped(self, line, body):
        return [Block(line, 1, body, scoped=True, always=True)]

    def _Body(self, node):
        return self.scoped(node.line, self.block(node.body))

    def _Type(self, node):
        return []

    def _Assign(self, node):
        place = node.line, 1
        declares = node.operator == ":="
        targets = [self.target(target) for target in node.targets]
        if not node.values:
            return []
        values = [self.expression(value) for value in node.values]
        if node.operator not in ("=", ":="):
            mark = node.operator[:-1]
            value = Join(*place, mark, [targets[0], values[0]])
            if self.plain(node.targets[0].type):
                return [value]
            return [Assign(*place, targets[0], value)]
        numbers = [t.aim for t in node.targets if isinstance(t, go.Ident)]
        if declares and len(node.targets) == len(node.values):
            self.once.update(zip(numbers, node.values, strict=False))
        elif declares and isinstance(node.targets[0], go.Ident):
            self.once[node.targets[0].aim] = node.values[0]
        found = self.assigned(place, targets, values, declares)
        return [*found, *self.shared(numbers)]

    def assigned(self, place, targets, values, declares):
        if len(targets) == 1 and len(values) == 1:
            return [Assign(*place, targets[0], values[0], declares=declares)]
        value = values[0] if len(values) == 1 else Group(*place, values)
        if len(values) == 1 and not isinstance(value, Call):
            # value, ok := table[key], the other results are only a yes or no.
            known = Const(*place, None)
            if isinstance(value, Index) and value.key is not None:
                known = self.has(place, value.key, value.base)
            value = Group(*place, [value, *(known for _ in targets[1:])])
        return [Assign(*place, Group(*place, targets), value, declares=declares)]

    @staticmethod
    def has(place, key, table):
        """Whether a key is in a map."""
        name, target = Name(*place, "has"), (Target(None, "builtin.has"),)
        return Aimed(*place, name, [key, table], {}, target)

    def target(self, node):
        if isinstance(node, go.Ident) and node.name == "_":
            return Name(node.line, 1, "_")
        found = self.expression(node, plain=False)
        if isinstance(node, go.Index) and isinstance(found, Index):
            if new := self.renews.get((node.base.aim, getattr(node.keys[0], "aim", 0))):
                return Index(node.line, 1, Name(node.line, 1, new))
            if getattr(node.keys[0], "aim", None) in self.later:
                found.key = Const(node.line, 1, "+1")
        return found

    def _Declare(self, node):
        place = node.line, 1
        numbers = node.aim if isinstance(node.aim, list) else [0] * len(node.names)
        targets = [
            Name(*place, self.local(name, number) if number else "_")
            for name, number in zip(node.names, numbers, strict=True)
        ]
        if node.values:
            values = [self.expression(value) for value in node.values]
            return self.assigned(place, targets, values, True)
        kinds = node.type if isinstance(node.type, list) else [None] * len(targets)
        found = []
        for target, kind in zip(targets, kinds, strict=True):
            named = full(kind)
            value = Typed(*place, Name(*place, named)) if named else Const(*place, "")
            found.append(Assign(*place, target, value, declares=True))
        return found

    def _If(self, node):
        first = [entry for part in node.first for entry in self.statement(part)]
        test, before = self.apart(node.test)
        paths = [self.block(node.body)]
        if node.orelse:
            paths.append(self.block(node.orelse))
        branch = Branch(node.line, 1, [test], paths, complete=bool(node.orelse))
        return self.scoped(node.line, [*first, *before, branch])

    def apart(self, node):
        """An expression, and what has to run before it."""
        outer, self.pending = self.pending, []
        found = self.expression(node, plain=False) if node is not None else None
        before, self.pending = self.pending, outer
        return found, before

    def _For(self, node):
        first = [entry for part in node.first for entry in self.statement(part)]
        test, before = self.apart(node.test)
        body = self.block(node.body)
        last = [entry for part in node.last for entry in self.statement(part)]
        if test is not None:
            leave = Exit(node.line, 1, loop=True)
            test = Not(node.line, 1, test)
            body = [*before, Branch(node.line, 1, [test], [[leave]]), *body]
        loop = Block(node.line, 1, [*body, *last], loop=True, endless=node.test is None)
        return self.scoped(node.line, [*first, loop])

    def _Range(self, node):
        place = node.line, 1
        base = self.expression(node.base)
        targets = [self.target(target) for target in node.targets]
        kind = self.world.under(strip(node.base.type))
        first = []
        entry = Index(*place, base)
        if kind and kind[0] == "chan" and targets:
            first.append(Assign(*place, targets[0], entry, declares=node.declares))
        elif targets:
            key = Const(*place, 0)
            if kind and kind[0] == "map":
                key = Other(*place, [base])
                if full(node.base.type) not in SENT_MAPS:
                    key = self.doubted(place, key)  # keys and values are not told apart
            if not (kind and kind[0] in ("map", "list", "basic")):
                key = Index(*place, base)
            first.append(Assign(*place, targets[0], key, declares=node.declares))
            if len(targets) > 1:
                first.append(Assign(*place, targets[1], entry, declares=node.declares))
        first += self.shared(t.aim for t in node.targets if isinstance(t, go.Ident))
        if node.targets and self.leaves_first(node.targets[0], node.body):
            self.later.add(node.targets[0].aim)
        old = node.base.aim if isinstance(node.base, go.Ident) else None
        new = None
        if isinstance(base, Name) and node.targets and old not in self.given:
            aims = old, node.targets[0].aim
            if all(isinstance(aim, int) for aim in aims):
                if self.written(node.body, aims):
                    new = self.renews[aims] = f"{base.name} anew"
        body = [*first, *self.block(node.body)]
        if new is None:
            return self.scoped(node.line, [Block(*place, body, loop=True)])
        # After the loop there is nothing left of what was in the list before.
        name = Name(*place, new)
        first = Assign(*place, name, Group(*place), declares=True)
        last = Assign(*place, base, name)
        loop = Block(*place, body, loop=True)
        return [first, *self.scoped(node.line, [loop]), last]

    def written(self, nodes, aims):
        """for i, v := range list { list[i] = clean(v) }: whether every way through these
        statements puts something new into the list."""
        for node in nodes or ():
            if isinstance(node, go.Assign) and node.operator == "=":
                for target in node.targets:
                    if isinstance(target, go.Index) and len(target.keys) == 1:
                        if (target.base.aim, target.keys[0].aim) == aims:
                            return True
            elif isinstance(node, go.Body):
                if self.written(node.body, aims):
                    return True
            elif isinstance(node, go.If) and node.orelse:
                if all(self.written(some, aims) for some in (node.body, node.orelse)):
                    return True
            elif isinstance(node, go.TypeSwitch):
                kinds = node.kinds or [()] * len(node.cases)
                if any(shapes is None for shapes, _ in node.cases) and all(
                    self.written(body, aims)
                    or some
                    and all(
                        getattr(shape, "name", "") == "nil"
                        or self.plain(kind)
                        or full(kind) in SAFE
                        for shape, kind in zip(shapes, some, strict=True)
                    )
                    for (shapes, body), some in zip(node.cases, kinds, strict=True)
                ):
                    return True
            if any(isinstance(item, go.Jump) for item in go_routes.walk([node])):
                return False
        return False

    @staticmethod
    def leaves_first(target, body):
        """for i := range x { if i == 0 { continue } ... }"""
        test = body[0].test if body and isinstance(body[0], go.If) else None
        return (
            isinstance(target, go.Ident)
            and isinstance(target.aim, int)
            and isinstance(test, go.Binary)
            and test.operator == "=="
            and getattr(test.items[0], "aim", None) == target.aim
            and getattr(test.items[1], "value", None) == 0
            and isinstance(body[0].body[-1] if body[0].body else None, go.Jump)
        )

    def _Switch(self, node):
        first = [entry for part in node.first for entry in self.statement(part)]
        subject, before = self.apart(node.subject)
        paths = []
        for values, body in node.cases:
            if values is None:
                paths.append((None, self.block(body)))
                continue
            found = [self.expression(value, plain=False) for value in values]
            if subject is not None:
                found = [
                    Compare(value.line, 1, ["=="], [subject, item])
                    for value, item in zip(values, found, strict=True)
                ]
            line = values[0].line
            test = found[0] if len(found) == 1 else Logic(line, 1, "or", found)
            paths.append((test, self.block(body)))
        # A switch is a row of ifs. The default is the last else, wherever it stands.
        rest = next((body for test, body in paths if test is None), [])
        paths = [p for p in paths if p[0] is not None]
        if paths:
            tests, bodies = [test for test, _ in paths], [body for _, body in paths]
            rest = [Branch(tests[0].line, 1, tests, [*bodies, rest], complete=True)]
        whole = Block(node.line, 1, rest, scoped=True, always=True, leaves=True)
        return self.scoped(node.line, [*first, *before, whole])

    def _TypeSwitch(self, node):
        first = [entry for part in node.first for entry in self.statement(part)]
        subject, before = self.apart(node.subject)
        paths, default = [], False
        numbers = node.aim or [None] * len(node.cases)
        value, every = subject, node.kinds or [()] * len(node.cases)
        text = any(go_types.STRING in kinds for kinds in every)
        for (shapes, body), number, kinds in zip(
            node.cases, numbers, every, strict=True
        ):
            default = default or shapes is None
            found = []
            # find(user or id): what is text goes into another case than this one.
            subject = value
            if text and self.objects(kinds):
                subject = self.harmless(node, value)
            if node.name and number:
                name = Name(node.line, 1, self.local(node.name, number))
                found.append(Assign(node.line, 1, name, subject, declares=True))
            paths.append([*found, *self.block(body)])
        branch = Branch(node.line, 1, [], paths, complete=default)
        whole = Block(node.line, 1, [branch], scoped=True, always=True, leaves=True)
        return self.scoped(node.line, [*first, *before, whole])

    def objects(self, kinds):
        """Whether all types of a case are declared in the project."""
        found = [strip(kind) for kind in kinds]
        found = [strip(k[1]) if k and k[0] == "pointer" else k for k in found]
        return bool(found) and all(
            k and k[0] == "named" and k[1] in self.world.types for k in found
        )

    def _Choose(self, node):
        paths = []
        for entry, body in node.cases:
            found = self.statement(entry) if entry is not None else []
            paths.append([*found, *self.block(body)])
        branch = Branch(node.line, 1, [], paths, complete=True)
        return [Block(node.line, 1, [branch], scoped=True, always=True, leaves=True)]

    def _Return(self, node):
        place = node.line, 1
        if node.values:
            # What is true or false stays a test, for those who ask this function.
            values = [
                self.expression(value, plain=value.type != ("basic", "bool"))
                for value in node.values
            ]
        else:
            values = [Name(*place, name) for name in self.results[-1]]
        if values and self.fails[-1] and node.values:
            # nil means that all went well, which the engine knows as False.
            last = node.values[-1]
            if isinstance(last, go.Ident) and last.name == "nil":
                values[-1] = Const(*place, False)
            elif self.failure(last):
                values[-1] = Const(*place, True)
        value = values[0] if len(values) == 1 else Results(*place, values)
        return [Return(*place, value if values else None)]

    @staticmethod
    def failure(node):
        """An error that is made here, and so is never nil."""
        if isinstance(node, go.Unary) and node.operator == "&":
            return True
        if isinstance(node, go.Call):
            aim = node.aim[0] if isinstance(node.aim, tuple) else ""
            return isinstance(aim, str) and aim.rpartition(".")[2] in MAKES_ERRORS
        name = getattr(node, "name", "")
        return isinstance(node.aim, Global | tuple) and name[:3] in ("Err", "err")

    @staticmethod
    def can_fail(signature):
        return bool(signature and signature[2] and signature[2][-1] == go_types.ERROR)

    def _Later(self, node):
        return [self.expression(node.call)]

    def _Jump(self, node):
        if node.kind == "break":
            return [Exit(node.line, 1, loop=True)]
        if node.kind == "continue":
            return [Exit(node.line, 1, loop=True, again=True)]
        return []

    def _Send(self, node):
        channel = self.expression(node.channel, plain=False)
        return [Assign(node.line, 1, channel, self.expression(node.value))]

    # Expressions

    def plain(self, kind):
        """Whether a value of this type can hold no text, such as a number."""
        kind = strip(kind)
        for _ in range(4):
            if not kind:
                return False
            if kind[0] == "basic":
                return kind[1] in NUMBERS
            if kind[0] != "named":
                return False
            if kind[1] in PLAIN:
                return True
            under = strip(self.world.under(kind))
            if under == kind:
                return False
            kind = under
        return False

    def harmless(self, node, found):
        """A value that can hold no input."""
        place, target = (node.line, 1), (Target(None, "builtin.number"),)
        return Aimed(*place, Name(*place, "number"), [found], {}, target)

    def expression(self, node, plain=True):
        if node is None:
            return None
        found = getattr(self, "x_" + type(node).__name__)(node)
        if plain and self.plain(node.type) and not isinstance(found, Const):
            found = self.harmless(node, found)
        return found

    def x_Text(self, node):
        return Const(node.line, 1, node.value if node.value is not None else "")

    def x_Number(self, node):
        return Const(node.line, 1, node.value)

    def x_Ident(self, node):
        place = node.line, 1
        aim = node.aim
        if isinstance(aim, int):
            return Name(*place, self.local(node.name, aim))
        if isinstance(aim, Global):
            return Name(*place, aim.full)
        if isinstance(aim, tuple) and isinstance(aim[0], Func):
            return self.referred(node.line, aim, None)
        if node.name in go_types.CONSTANT:
            value = {"true": True, "false": False}.get(node.name)
            return Const(*place, value)
        if isinstance(aim, tuple) and isinstance(aim[0], str):
            return Name(*place, aim[0])
        return Name(*place, node.name)

    def referred(self, line, functions, base):
        """A function that is used as a value, such as a handler of a route."""
        targets = tuple(self.aimed(functions))
        first = functions[0]
        name = Name(line, 1, f"{first.package}.{first.name}")
        return Reference(line, 1, name.name, targets, base)

    def aimed(self, aim):
        for entry in aim:
            if isinstance(entry, Func):
                yield Target(entry.path, entry.name, entry.node.line)
            else:
                yield Target(None, entry)

    def parts(self, node):
        """{number: {name: node}} of parts of library objects that a function tests and
        uses, such as the name of an archive entry. Each gets a variable."""
        found, seen = {}, {}
        for item in go_routes.walk(node):
            if isinstance(item, go.Select) and (key := self.part(item)):
                number, name = key
                seen[key] = seen.get(key, 0) + 1
                found.setdefault(number, {}).setdefault(name, item)
        return {
            number: {n: i for n, i in names.items() if seen[number, n] > 1}
            for number, names in found.items()
        }

    def part(self, node):
        """(number of the local variable, its name with the fields) or None."""
        aim, names = node.aim, []
        if not isinstance(aim, tuple) or not isinstance(aim[0], str):
            return None
        if not aim[0].startswith(PARTS):
            return None
        while isinstance(node, go.Select):
            names.insert(0, node.name)
            node = node.base
        if not isinstance(node, go.Ident) or not isinstance(node.aim, int):
            return None
        return node.aim, ".".join((self.local(node.name, node.aim), *names))

    def shared(self, numbers):
        """Fill the variables for the parts of these local variables."""
        found, self.open = [], True
        for number in numbers:
            for name, node in self.held.get(number, {}).items():
                place = node.line, 1
                value = self.expression(node)
                found.append(Assign(*place, Name(*place, name), value, declares=True))
        self.open = False
        return found

    def x_Select(self, node):
        place = node.line, 1
        aim = node.aim
        if self.held and not self.open and (key := self.part(node)):
            if key[1] in self.held.get(key[0], ()):
                return Name(*place, key[1])
        if isinstance(aim, Global):
            return Name(*place, aim.full)
        if node.base.type and node.base.type[0] == "package":
            if isinstance(aim, tuple) and isinstance(aim[0], Func):
                return self.referred(node.line, aim, None)
            return Name(*place, aim[0] if aim else node.name)
        base = self.expression(node.base, plain=False)
        if isinstance(aim, tuple) and isinstance(aim[0], Func):
            return self.referred(node.line, aim, base)
        attr = Attr(*place, base, node.name)
        if isinstance(aim, tuple) and aim[0] != "field" and aim[0][:2] != "?.":
            # What a library object holds has a name of its own, such as the address of
            # a request, and the rules know it by that name.
            name = self.deep(node)
            called = attr if name == aim[0] else Name(*place, name)
            again = same(base, node.name, ())
            return Aimed(*place, called, [], {}, (Target(None, name),), again)
        return attr

    @staticmethod
    def deep(node):
        """The name of a part of the address of a request says which part it is."""
        below = node.base.aim if isinstance(node.base, go.Select) else None
        if isinstance(below, tuple) and below[0] == "net/http.Request.URL":
            return f"{below[0]}.{node.name}"
        return node.aim[0]

    def x_Call(self, node):
        place = node.line, 1
        func, aim = node.func, node.aim
        if aim == "convert":
            return self.converted(node, place)
        if not isinstance(aim, tuple) or not aim:
            args = [self.expression(arg) for arg in node.args]
            called = self.expression(func, plain=False)
            name = f"?.{func.name}" if isinstance(func, go.Select) else "?"
            if (known := self.special(node, name, args)) != name:
                return Aimed(*place, called, args, {}, (Target(None, known),))
            return Call(*place, called, args)
        if aim[0] in ("builtin.make", "builtin.new"):
            return self.made(node, place)
        if aim[0] == "builtin.append":
            args = [self.expression(arg) for arg in node.args]
            if strip(node.type) in go_signs.TEXT:
                return Join(*place, "text", args)  # a text that grows
            return Group(*place, args)
        if aim[0] == "builtin.copy" and len(node.args) == 2:
            target, value = (self.expression(arg) for arg in node.args)
            self.pending.append(Assign(*place, target, value))
            return Const(*place, 0)
        base = None
        if isinstance(func, go.Select) and not (
            func.base.type and func.base.type[0] in ("package", "type")
        ):
            base = self.expression(func.base, plain=False)
        # What an error says is made of input at most by accident.
        args = [
            self.harmless(arg, found) if arg.type == go_types.ERROR else found
            for arg, found in zip(
                node.args, map(self.expression, node.args), strict=True
            )
        ]
        targets = tuple(self.aimed(aim))
        if isinstance(aim[0], Func):
            if aim[0].owner is not None and base is not None:
                args.insert(0, base)
            args = self.gathered(aim[0], args, base is not None, node.spread, place)
            name = Name(*place, aim[0].name)
            return Aimed(*place, name, args, {}, targets)
        full_name = self.deep(func) if isinstance(func, go.Select) else aim[0]
        if base is not None and func.base.type == go_types.ERROR:
            return self.harmless(node, base)
        if full_name in SLASHES and args:
            return args[-1]
        if full_name == "strings.HasPrefix" and args:
            first = node.args[0]
            if isinstance(first, go.Call) and first.aim in RESOLVED[1:]:
                args[0] = args[0].args[0]  # the file is the same one
        if full_name in PARSED and args:
            return args[0]
        if full_name in FORMATS and len(args) > FORMATS[full_name]:
            position = FORMATS[full_name]
            text = self.formatted(node, position, args, place)
            if text is not None:
                if full_name == "fmt.Sprintf":
                    return text
                if full_name == "fmt.Appendf":
                    return Join(*place, "text", [args[0], text])
                args = [*args[:position], text]
            elif isinstance(args[position], (Name, Attr)):
                # The words around the values come from somewhere else.
                text = Join(*place, "text", args[position:])
                if full_name == "fmt.Sprintf":
                    return text
                args = [*args[:position], text]
        name = func.name if isinstance(func, (go.Select, go.Ident)) else ""
        called = Name(*place, full_name)
        if full_name in REPLACES and len(args) > 2 and not isinstance(args[2], Const):
            # What is put in stands somewhere behind the beginning.
            target = (Target(None, full_name),)
            rest = [*args[:2], Const(*place, ""), *args[3:]]
            return Join(
                *place, "text", [Aimed(*place, called, rest, {}, target), args[2]]
            )
        if base is not None and full_name == aim[0]:
            called = Attr(*place, base, name)
        return self.library(node, place, full_name, called, args, base)

    @staticmethod
    def formatted(node, position, args, place):
        """fmt.Sprintf("a %s", x) as the texts and values that it puts together."""
        form, values = args[position], iter(args[position + 1 :])
        if (
            not isinstance(form, Const)
            or not isinstance(form.value, str)
            or node.spread
        ):
            return None
        parts, end = [], 0
        for match in VERB.finditer(form.value):
            parts.append(Const(*place, form.value[end : match.start()]))
            end = match.end()
            if match[0] == "%%":
                parts.append(Const(*place, "%"))
                continue
            value = next(values, None)
            if value is not None and match[1] in "svq":
                parts.append(value)
            elif value is not None:
                target = (Target(None, "builtin.number"),)
                name = Name(*place, "number")
                parts.append(Aimed(*place, name, [value], {}, target))
        parts.append(Const(*place, form.value[end:]))
        return Join(*place, "text", [p for p in parts if getattr(p, "value", 1) != ""])

    @staticmethod
    def gathered(function, args, method, spread, place):
        """The arguments of a last parameter that repeats, as one list."""
        shape = function.node.shape
        if not shape.variadic or spread:
            return args
        fixed = len(shape.parameters) - 1 + (method and function.owner is not None)
        return [*args[:fixed], Group(*place, args[fixed:])]

    def made(self, node, place):
        named = full(node.type)
        if named:
            return Typed(*place, Name(*place, named))
        return (
            Table(*place, []) if node.type and node.type[0] == "map" else Group(*place)
        )

    def converted(self, node, place):
        value = self.expression(node.args[0]) if node.args else Const(*place, None)
        named = full(node.type)
        if named and named not in self.world.types and "." in named:
            name = Name(*place, named)
            return Aimed(*place, name, [value], {}, (Target(None, named),))
        return value

    def library(self, node, place, name, called, args, base):
        if vague(name) and MAKES_JSON.search(name):
            name = "encoding/json.Marshal"
        elif vague(name) and CHANGES_TEXT.match(name.rpartition(".")[2]):
            name = "?.Trim"
        name = self.special(node, name, args)
        if (data := TEMPLATES.get(name.partition(">")[0])) and len(args) > data:
            # A template can show every part of what it gets.
            args[data] = Join(*place, "text", [args[data]])
        again = None
        if f"{name}()" in SOURCES and name.rpartition(".")[2] in STEADY:
            again = same(args[0], name, args[1:]) if base is None and args else None
            again = again or same(base, name, args)
        call = Aimed(*place, called, args, {}, (Target(None, name),), again)
        position = FILLS.get(name.partition(">")[0])
        if position is None or position >= len(args):
            return call
        kind = node.func.base.type if position < 0 else node.args[position].type
        if name.startswith(WRITTEN) and full(kind) not in BUFFERS:
            return call
        target = base if position < 0 else args[position]
        if not isinstance(target, (Name, Attr, Index)):
            return call
        if position < 0 or name.startswith(WRITTEN):
            added = [a for a in args if a is not target]
            value = Join(*place, "text", [target, *added])
            self.pending.append(Assign(*place, target, value))
            return Const(*place, None)
        rest = [Const(*place, None) if a is target else a for a in args]
        call = Aimed(*place, called, rest, {}, (Target(None, name),))
        self.pending.append(Assign(*place, target, call))
        return Const(*place, None)

    def said(self, node, depth=0):
        """The text with which a value begins, as far as this function shows it."""
        if depth > 6 or node is None:
            return ""
        if isinstance(node, go.Text):
            return node.value or ""
        if isinstance(node, go.Binary):
            return self.said(node.items[0], depth + 1)
        if isinstance(node, go.Call) and node.aim == ("fmt.Sprintf",) and node.args:
            return self.said(node.args[0], depth + 1)
        if isinstance(node, go.Ident) and node.aim in self.once:
            return self.said(self.once[node.aim], depth + 1)
        if isinstance(node, (go.Ident, go.Select)) and isinstance(node.aim, Global):
            if node.aim.index < len(node.aim.node.values):
                return self.said(node.aim.node.values[node.aim.index], depth + 1)
        return ""

    def address(self, node):
        """Whether it is the path of a request, which begins with a slash."""
        node = self.once.get(getattr(node, "aim", None), node)
        if isinstance(node, go.Select):
            return node.name == "Path" and full(node.base.type) == "net/url.URL"
        return isinstance(node, go.Call) and node.aim in PATHS

    def special(self, node, name, args):
        """A more exact name where the rules need to know more than the function."""
        last = name.rpartition(".")[2]
        if (last in COMMANDS or last == "Order") and vague(name):
            # The type is not known, but the text says that this is a database.
            for number, arg in enumerate(node.args[:2]):
                if last in COMMANDS and SQL.match(self.said(arg)):
                    return f"?.sql>{number}"
            if last == "Order" and len(args) == 1:
                if node.args[0].type in (None, go_types.STRING):
                    return "?.Order>text"
            return name
        if name in CLEANED and args:
            first = args[0]
            spread = node.args[0]
            if not name.endswith("Join") and self.address(spread):
                return f"{name}>rooted"
            if isinstance(spread, go.Call) and spread.aim == ("builtin.append",):
                if isinstance(first, Group) and first.items:
                    first = first.items[0]
            if isinstance(first, Group) and first.items:
                first = first.items[0]
            if isinstance(first, Join) and first.items:
                first = first.items[0]
            if isinstance(first, Const) and str(first.value or "").startswith("/"):
                rooted = not name.endswith("Join") or first.value == "/"
                return f"{name}>rooted" if rooted else name
        said = self.page
        if said is None and any(
            isinstance(item, go.Text) and MARKUP.search(item.value or "")
            for item in go_routes.walk(node.args)
        ):
            said = "html"  # Go finds out by itself what it sends
        writes = name.startswith(("fmt.Fprint", "io.WriteString", "io.Copy"))
        if writes and node.args and full(node.args[0].type) in WRITERS:
            return f"{name}>{said or 'net/http.ResponseWriter'}"
        if name == "net/http.ResponseWriter.Write" and said:
            return f"{name}>{said}"
        if name.endswith(".SendFile") and any(
            isinstance(arg, go.Composite)
            and any(getattr(key, "name", "") == "FS" for key, _ in arg.rows)
            for arg in node.args[1:]
        ):
            return f"{name}>inside"  # a file system of its own, which has an end
        if name in SENDS and "html" in self.said(node.args[1]):
            return f"{name}>html"
        if name in TEMPLATES and node.args:
            if full(node.args[0].type) in WRITERS:
                return f"{name}>{self.page or 'net/http.ResponseWriter'}"
        if name.startswith("regexp.Regexp.ReplaceAll"):
            text = self.pattern(node.func.base)
            return f"{name}>{go_patterns.code(go_patterns.removed(text))}"
        if name in ("regexp.Regexp.MatchString", "regexp.MatchString"):
            given = node.args[0] if name == "regexp.MatchString" else node.func.base
            known = go_patterns.proven(self.pattern(given))
            if known is None:
                return f"{name}>unknown"
            return f"{name}>{'' if known[1] else 'not '}{go_patterns.code(known[0])}"
        if name in SEGMENTS:
            if self.world.wide is False:
                self.world.wide = wide(self.world)
            found, position = self.world.wide, SEGMENTS[name]
            if found is None or position is None:
                return name if found is None or found else f"{name}>segment"
            asked = node.args[position] if position < len(node.args) else None
            said = asked.value if isinstance(asked, go.Text) else None
            return (
                f"{name}>segment"
                if said and {said, "*"}.isdisjoint(found) and (said[0] not in "*+")
                else name
            )
        if name == "strings.HasPrefix" and self.said(node.args[-1])[:2] == "..":
            first = self.once.get(getattr(node.args[0], "aim", None), node.args[0])
            whole = isinstance(first, go.Call) and first.aim[:1] in RESOLVED
            return f"{name}>.." if whole else f"{name}>..?"
        if name == "strings.HasPrefix" and len(node.args) == 2:
            if kind := self.folder(node.args[1]):
                first = self.once.get(getattr(node.args[0], "aim", None), node.args[0])
                if kind == "folder" and not (
                    isinstance(first, go.Call)
                    and first.aim in (*RESOLVED, *((c,) for c in CLEANED))
                ):
                    kind = "start"  # "/srv/files/../x" begins like the folder too
                return f"{name}>{kind}"
        if name in ("strings.HasPrefix", "strings.Contains", "strings.TrimLeft"):
            text = node.args[1].value if isinstance(node.args[-1], go.Text) else None
            return f"{name}>{about(text)}" if text else name
        if name in EITHER or name.startswith(BUILDERS):
            position = EITHER.get(name, 0)
            kind = node.args[position].type if position < len(node.args) else None
            # GORM takes a type of its own, such as UserID, as a value.
            if strip(kind) != go_types.STRING:
                return f"{name}>object"
        if name in ("net/http.Header.Set", "net/http.Header.Add") and node.args:
            first = node.args[0]
            if isinstance(first, go.Text) and (first.value or "").lower() == "location":
                return f"{name}>location"
        return name

    def folder(self, node):
        """What a value is compared with at its start: "folder" if that ends with a
        separator, "open" if a name beside the folder can begin like this, "bare" if that
        is not known, else None."""
        for _ in range(3):
            if isinstance(node, go.Ident) and node.aim in self.once:
                node = self.once[node.aim]
        last = node.items[-1] if isinstance(node, go.Binary) else node
        while isinstance(last, go.Call) and last.aim == "convert" and last.args:
            last = last.args[0]
        if isinstance(last, go.Select) and "Separator" in last.name:
            return "folder"
        last = fixed(last)
        if isinstance(last, go.Text):
            text = last.value or ""
            if text == "//":
                return None
            if last is node and not text.startswith(("/", "./")) or len(text) < 2:
                if re.fullmatch(r"\w[\w.-]*/(?:\w[\w.-]*/)*", text):
                    return "folder"  # "web/build/", which only a clean path stays in
                return "folder" if last is not node and text == "/" else None
            return "folder" if text.endswith("/") else "open"
        return "bare"

    def pattern(self, node):
        """The text of a regular expression that is compiled once."""
        for _ in range(4):
            aim = getattr(node, "aim", None)
            if isinstance(aim, Global) and aim.index < len(aim.node.values):
                node = aim.node.values[aim.index]
            elif isinstance(node, go.Ident) and aim in self.once:
                node = self.once[aim]
            elif isinstance(node, go.Call) and node.args:
                node = node.args[0]
        return node.value or "" if isinstance(node, go.Text) else ""

    def x_Index(self, node):
        if isinstance(node.aim, tuple) and isinstance(node.aim[0], Func):
            return self.expression(node.base)
        base = self.variables(node) or self.expression(node.base, plain=False)
        key = self.expression(node.keys[0]) if len(node.keys) == 1 else None
        kind = self.world.under(strip(node.base.type))
        if kind and kind[0] == "map" and kind[2] == go_types.BOOLEAN and key:
            return self.has((node.line, 1), key, base)
        made = self.once.get(getattr(node.base, "aim", None), node.base)
        if isinstance(made, go.Call) and made.aim in SPLITS and len(made.args) > 1:
            if self.said(made.args[1]) == "/":
                place = node.line, 1
                target = (Target(None, "builtin.piece"),)
                return Aimed(*place, Name(*place, "piece"), [base], {}, target)
        return Index(node.line, 1, base, key)

    def variables(self, node):
        """mux.Vars(r)["id"], if the routes say that no slash can be in it."""
        made = self.once.get(getattr(node.base, "aim", None), node.base)
        if not isinstance(made, go.Call) or made.aim != (VARIABLES,):
            return None
        if self.world.wide is False:
            self.world.wide = wide(self.world)
        key = getattr(fixed(node.keys[0]), "value", None) if node.keys else None
        if not isinstance(key, str) or self.world.wide is None:
            return None
        if key in self.world.wide:
            return None
        place = made.line, 1
        target = (Target(None, f"{VARIABLES}>segment"),)
        args = [self.expression(arg) for arg in made.args]
        return Aimed(*place, Name(*place, VARIABLES), args, {}, target)

    def x_Slice(self, node):
        base = self.expression(node.base, plain=False)
        target = (Target(None, "builtin.slice"),)
        args = [base, *(self.expression(p) for p in node.parts)]
        return Aimed(node.line, 1, Name(node.line, 1, "slice"), args, {}, target)

    def x_Assert(self, node):
        found = self.expression(node.base, plain=False)
        if node.base.type == go_types.ERROR:
            return self.harmless(node, found)
        kind = self.world.under(strip(node.type))
        if kind and kind[0] == "struct":
            # It comes from a place where values of all kinds are kept.
            return self.doubted((node.line, 1), found)
        return found

    @staticmethod
    def doubted(place, value):
        target = (Target(None, "builtin.vague"),)
        return Aimed(*place, Name(*place, "vague"), [value], {}, target)

    def x_Unary(self, node):
        value = self.expression(node.value, plain=False)
        if node.operator == "!":
            return Not(node.line, 1, value)
        if node.operator == "<-":
            return Index(node.line, 1, value)
        return value

    def x_Binary(self, node):
        place, operator = (node.line, 1), node.operator
        if operator in ("&&", "||"):
            items = [self.expression(item, plain=False) for item in node.items]
            return Logic(*place, "and" if operator == "&&" else "or", items)
        if operator in ("==", "!=") and self.is_error(node.items):
            found = self.expression(node.items[0], plain=False)
            return found if operator == "!=" else Not(*place, found)
        if operator in ("==", "!="):
            for item in node.items:
                # A test of the host decides about the whole address.
                if isinstance(item, go.Select | go.Call) and self.is_host(item):
                    whole = item.func.base if isinstance(item, go.Call) else item.base
                    base = self.expression(whole, plain=False)
                    target = (Target(None, "net/url.URL.Host>is"),)
                    found = Aimed(*place, Name(*place, "is"), [base], {}, target)
                    return found if operator == "==" else Not(*place, found)
        items = [self.expression(item, plain=False) for item in node.items]
        if operator in ("==", "!=", "<", "<=", ">", ">="):
            return Compare(*place, [SWAPPED.get(operator, operator)], items)
        return Join(*place, operator, items)

    @staticmethod
    def is_error(items):
        """err != nil"""
        first, last = items[0], items[-1]
        empty = isinstance(last, go.Ident) and last.name == "nil" and not last.aim
        return empty and first.type == go_types.ERROR and isinstance(first, go.Ident)

    @staticmethod
    def is_host(node):
        aim = node.aim if isinstance(node.aim, tuple) else ()
        return aim[:1] in (("net/url.URL.Host",), ("net/url.URL.Hostname",))

    def x_Composite(self, node):
        place = node.line, 1
        named = full(node.type)
        under = self.world.under(go_types.Names.library_entry(strip(node.type)))
        listed = under and under[0] == "list"
        rows = []
        fields = (
            [f[0] for f in under[2].fields] if under and under[0] == "struct" else ()
        )
        for index, (key, value) in enumerate(node.rows):
            value = self.expression(value)
            if listed:
                rows.append(value)
                continue
            if key is None and index < len(fields):
                rows.append((Const(*place, fields[index]), value))
            elif isinstance(key, go.Ident) and not (under and under[0] == "map"):
                rows.append((Const(*place, key.name), value))
            else:
                found = (
                    self.expression(key) if key is not None else Const(*place, index)
                )
                rows.append((found, value))
        if listed:
            return Group(*place, rows)
        if named == "net/url.URL":
            # The rest of an address comes behind the host, which is not in it then.
            rows = [r for r in rows if r[0].value in ("Scheme", "Host", "Opaque")]
        table = Table(*place, rows)
        if named and named not in self.world.types:
            name = Name(*place, named)
            return Aimed(*place, name, [table], {}, (Target(None, named + "{}"),))
        return Typed(*place, Name(*place, named), table) if named else table

    def x_Closure(self, node):
        start = node.aim[0] if node.aim else 1
        given, number = self.parameters(node.shape, node.type, start)
        self.results.append(self.results_of(node.shape, number))
        self.fails.append(self.can_fail(node.type))
        outer, self.pending = self.pending, []
        body = [*self.shared(range(start, number)), *self.block(node.body)]
        self.pending = outer
        self.results.pop()
        self.fails.pop()
        return Function(node.line, 1, None, given, body)

    def x_shape(self, node):
        return Other(node.line, 1)

    x_ListOf = x_MapOf = x_ChanOf = x_FuncOf = x_StructOf = x_InterfaceOf = x_shape


class Reference(Name):
    """A function of the project used as a value. base: the object of a method."""

    __slots__ = ("base", "targets")

    def __init__(self, line, column, name, targets, base):
        super().__init__(line, column, name)
        self.targets, self.base = targets, base


HOSTED = re.compile(r"(?i)https?://[^/?#\\]+/")


def about(text):
    """What a fixed text says in a test of an address or a path."""
    if text in ("/", "//", ".."):
        return text
    if text in ("../", "/..", "..\\"):
        return ".."
    return "host" if HOSTED.match(text) else "text"


def page(body):
    """What a function says about the content that it writes: "plain", "html" or None."""
    said = set()
    waiting = [*body]
    while waiting:
        node = waiting.pop()
        if isinstance(node, (list, tuple)):
            waiting += node
        elif isinstance(node, go.Node):
            if isinstance(node, go.Call) and len(node.args) == 2:
                first, second = map(fixed, node.args)
                named = isinstance(first, go.Text) and isinstance(node.func, go.Select)
                if named and node.func.name in ("Set", "Add", "Header"):
                    if (first.value or "").lower() == "content-type":
                        text = second.value if isinstance(second, go.Text) else ""
                        said.add("html" if "html" in (text or "") else "plain")
            waiting += [
                getattr(node, name) for name in SLOTS.get(type(node), ()) if name
            ]
    return "html" if "html" in said else "plain" if said else None


SLOTS = {
    kind: tuple(n for n in kind.__slots__ if n not in ("line", "aim", "type"))
    for kind in vars(go).values()
    if isinstance(kind, type) and issubclass(kind, go.Node) and kind is not go.Node
}
