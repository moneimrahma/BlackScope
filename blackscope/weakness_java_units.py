"""Turn the tree of one Java file into the units of the flow engine.

The engine was made for languages without written types. Here a value also says which
type is written for it, methods are found by class and not by a variable, and a name
without a dot can be a field. Texts that are put together piece by piece stay one text.
"""

import re
from dataclasses import dataclass, field

from . import weakness_units
from .crypto_flow import (
    Assign,
    Attr,
    Block,
    Call,
    Class,
    Const,
    Function,
    Import,
    Index,
    Join,
    Name,
    Other,
    Return,
    Typed,
)
from .weakness_code import Choice, Compare, Logic, Not, children
from .weakness_java_code import (
    LANGUAGE,
    Chosen,
    Handed,
    Kind,
    Literal,
    Made,
    Mark,
    Method,
    Type,
)
from .weakness_units import (
    EVERY,
    NOTHING,
    UNKNOWN,
    Site,
    constants,
    entry,
    flat,
    read,
    union,
)

# Values of these types cannot carry text that a visitor chose.
PLAIN = frozenset(
    "boolean byte double float int long short void Boolean Byte Double Float Integer Long "
    "Short Void Number BigDecimal BigInteger AtomicInteger AtomicLong AtomicBoolean UUID "
    "Date LocalDate LocalDateTime LocalTime Instant ZonedDateTime OffsetDateTime Duration "
    "Period YearMonth Year Month DayOfWeek Timestamp Time Calendar Locale TimeZone ZoneId "
    "ObjectId Class OptionalInt OptionalLong IntStream LongStream HttpStatus HttpMethod "
    "MediaType Currency BitSet Thread".split()
)
# The value itself says all there is to know.
TEXTS = frozenset(
    "String Object CharSequence StringBuilder StringBuffer char Character var T E K V R "
    "Serializable Comparable".split()
)
BUILDERS = frozenset(("StringBuilder", "StringBuffer", "StringWriter", "StringJoiner"))
MAPS = frozenset(
    "Map HashMap LinkedHashMap TreeMap ConcurrentHashMap ConcurrentMap Hashtable "
    "MultiValueMap LinkedMultiValueMap Properties JSONObject ModelMap Model".split()
)
LISTS = frozenset("List ArrayList LinkedList Vector".split())
PUTS = frozenset(
    "put putIfAbsent setAttribute addAttribute addObject setProperty replace".split()
)
ADDS = frozenset("add addAll push offer addFirst addLast addElement".split())
SAME = frozenset(("toString", "intern", "self"))
EQUAL = frozenset(("equals", "equalsIgnoreCase", "contentEquals", "equalsAny"))
NO_TEXT = frozenset(("isEmpty", "isBlank", "isNull", "isNullOrEmpty"))
SOME_TEXT = frozenset(
    ("isNotEmpty", "isNotBlank", "nonNull", "isNotNull", "hasText", "hasLength")
)
HOLDS = frozenset(("contains", "containsKey", "containsIgnoreCase", "anyMatch"))
NUMBERS = frozenset(
    "parseInt parseLong parseDouble parseFloat parseShort parseBoolean fromString "
    "isNumeric isDigits isCreatable isNumber isAlphanumeric isParsable isInteger".split()
)
# Calls whose result is still the same thing, so that a test of it is a test of both.
SAME_THING = frozenset(
    "trim strip toLowerCase toUpperCase toString normalize getCanonicalPath get resolve "
    "getCanonicalFile getAbsolutePath getAbsoluteFile toPath toFile toAbsolutePath "
    "toRealPath toURI toURL matcher decode replace replaceAll valueOf of ofNullable "
    "create concat intern cleanPath toCharArray getPath toASCIIString".split()
)
HOSTS = frozenset(("getHost", "getAuthority"))
WEB = frozenset(("ssrf", "open-redirect"))
FILES = frozenset(("path-traversal",))
ALL = frozenset(("*",))
DOTS = frozenset(("..", "/", "../", "..\\", "\\"))
# Where a name with dots can begin that is a package and not a variable.
PACKAGES = frozenset("java javax jakarta org com net io cn edu de dev me sun".split())
MAX_MARK = 400
# Calls that give each part of a list to a lambda, and those that keep its type.
EACH = frozenset(
    "forEach map filter flatMap peek anyMatch allMatch noneMatch removeIf".split()
)
STAYS = frozenset(
    "stream parallelStream filter sorted distinct limit skip peek reversed".split()
)
# Before the name of a getter, among the variables of a method.
GETTER = "\0"


def written(kind):
    """The name of a type. A list of numbers is a number here: no text is in it."""
    if kind.args and not kind.array and all(plain(a.name) for a in kind.args):
        return "long"
    return kind.name + "[]" * kind.array


def inside(kind):
    """Annotations of the types between < and >, as Pattern<0/2 for the first of two."""
    return [
        (f"{name}<{number}/{len(kind.args)}", values)
        for number, one in enumerate(kind.args)
        for name, values in marked(one.marks)
    ]


def plain(kind):
    return kind.rpartition(".")[2] in PLAIN


def textual(kind):
    return kind.rpartition(".")[2] in TEXTS


@dataclass(slots=True)
class Task(weakness_units.Unit):
    """A method or a lambda. home: the class around it. result: the name of the type.

    within: {number of a parameter: the types between < and >}. handed: {(number of a
    call, number of an argument): its type}, where the method itself says it.
    notes: annotations. given: {name of a parameter: notes}. A note is (name, {name: [texts]}).
    """

    home: str = ""
    result: str = ""
    inner: tuple = ()
    notes: list = field(default_factory=list)
    given: dict = field(default_factory=dict)
    within: dict = field(default_factory=dict)
    handed: dict = field(default_factory=dict)
    flags: frozenset = frozenset()
    many: bool = False
    open: bool = False


@dataclass(slots=True)
class Place(Site):
    """A call. before: the value of what stands before the dot."""

    before: frozenset = NOTHING


@dataclass(slots=True)
class Shape:
    """A class. methods: {name: [numbers of units]}. fields: {name: (type, marks,
    flags)}. bases: names of types as they are written, with their arguments."""

    name: str
    line: int
    kind: str = "class"
    methods: dict = field(default_factory=dict)
    bases: list = field(default_factory=list)
    inner: list = field(default_factory=list)
    fields: dict = field(default_factory=dict)
    marks: list = field(default_factory=list)
    flags: frozenset = frozenset()


@dataclass(slots=True)
class Facts:
    """One file: what the engine needs, and what its names stand for."""

    language: str
    units: list
    classes: dict
    names: dict
    cut: bool = False
    package: str = ""
    imports: dict = field(default_factory=dict)
    statics: dict = field(default_factory=dict)
    stars: list = field(default_factory=list)
    problem: str | None = None


def marked(marks):
    """Annotations as plain data."""
    return [
        (m.name, {name: texts(value) for name, value in m.named.items()}) for m in marks
    ]


def texts(node):
    """The texts and names that a value in an annotation is made of."""
    if isinstance(node, Const):
        return [node.value] if isinstance(node.value, (str, int, bool)) else []
    if isinstance(node, Join):
        parts = [texts(item)[:1] for item in node.items]
        return [
            "".join(str(p[0]) if p else UNKNOWN for p in parts)[:MAX_MARK]
            if any(isinstance(i, Const) for i in node.items)
            else UNKNOWN
        ]
    if isinstance(node, (Name, Attr)):
        parts = []
        while isinstance(node, Attr):
            parts.append(node.name)
            node = node.base
        parts.append(node.name if isinstance(node, Name) else "?")
        return ["." + ".".join(reversed(parts))]
    if isinstance(node, Literal):
        return ["." + node.type.name]
    if isinstance(node, Mark):
        return [marked([node])[0]]
    if isinstance(node, Other):
        return [text for item in node.items for text in texts(item)]
    return [UNKNOWN]


class Builder(weakness_units.Builder):
    def __init__(self, path, code):
        super().__init__(path, LANGUAGE)
        self.code = code
        self.statics = {}

    def unit(self, name, line):
        unit = Task((self.path, len(self.units)), name, line or 1)
        self.units.append(unit)
        return unit

    def run(self, unit, body, env, scopes):
        unit.vars.update(env)
        Body(self, unit, env, scopes).run(body)

    def facts(self):
        code, imports, stars = self.code, {}, []
        body = []
        for node in code.body:
            if not isinstance(node, Import):
                body.append(node)
            elif node.name is None:
                stars.append((node.target, node.full == "static"))
            elif node.full == "static":
                self.statics[node.name] = node.target
            else:
                imports[node.name] = node.target
        found = self.build(body)
        return Facts(
            *(LANGUAGE, found.units, found.classes, found.names, found.cut),
            *(code.package, imports, self.statics, stars, code.problem),
        )


class Body(weakness_units.Body):
    def __init__(self, builder, unit, env, scopes):
        super().__init__(builder, unit, env, scopes)
        self.home = unit.home
        self.declared = {
            name: unit.types[number][0]
            for number, name in enumerate(unit.params)
            if number in unit.types
        }

        self.within = {  # {name of a list: the type of what it holds}
            name: unit.within[number][0]
            for number, name in enumerate(unit.params)
            if len(unit.within.get(number, ())) == 1
        }
        self.listed = {}  # {name in a loop: what the loop goes through}
        self.kept = None  # tests in a loop that every entry has to pass
        self.last_part = self.returning = False

    def hoist(self, body):
        pass

    def run(self, body):
        super().run(body)
        if self.last_part:
            # The end of a name, or the name as it is because it has no such end.
            unit = self.unit
            unit.returns = weakness_units.cleaned(unit.returns, FILES)

    def _block(self, node):
        if not node.loop:
            super()._block(node)
            return
        before, self.kept = self.kept, []
        super()._block(node)
        found, self.kept = self.kept, before
        for name in found:
            self.label(name, FILES)

    def no_folder(self, node):
        """This is no "..", also if it is one part of a path."""
        self.label(node, FILES)
        waiting, turns = [node], 0
        while waiting and turns < 6:
            node, turns = waiting.pop(), turns + 1
            while isinstance(node, Call) and isinstance(node.func, Attr):
                node = node.func.base
            key = self.key(node)
            if key is None:
                continue
            if self.kept is not None and self.env is not None:
                self.kept.append(node)
            if key[0] in self.listed:
                node = self.listed.pop(key[0])
                parts = [node]
                if isinstance(node, Call):
                    parts = [*node.args[:2]]
                    if isinstance(node.func, Attr):
                        parts.append(node.func.base)
                for part in parts:
                    self.label(part, FILES)
                waiting += parts
            else:
                waiting += [
                    o for o in self.derived.get(key[0], ())[:1] if o is not node
                ]

    # Classes and methods

    def _class(self, node):
        self.kind(node, node.name)

    def kind(self, node, name):
        path, builder = self.builder.path, self.builder
        name = name or f"{node.line}:{node.column}"
        full = f"{self.home}.{name}" if self.home else name
        shape = builder.classes.get(full)
        if shape is None:
            shape = builder.classes[full] = Shape(full, node.line or 1, node.kind)
        shape.bases = [base.name for base in node.supers]
        shape.inner = [tuple(a.name for a in base.args) for base in node.supers]
        shape.marks, shape.flags = marked(node.marks), node.flags
        shape.fields = {
            n: (written(t), [*marked(m), *inside(t)], f)
            for n, (t, m, f) in node.fields.items()
        }
        outer, self.home = self.home, full
        entries = frozenset((entry(("class", path, full)),))
        for item in node.body:
            if isinstance(item, Method):
                unit = self.closure(item, owner=(path, full))
                shape.methods.setdefault(item.name, []).append(unit.id[1])
                unit.name = f"{full}.{item.name}"
                builder.names.setdefault(unit.name, unit.id[1])
        for item in node.body:
            if isinstance(item, Method):
                continue
            if isinstance(item, Assign) and isinstance(item.target, Name):
                value = self.value(item.value)
                if value:
                    self.unit.effects.append((entries, (item.target.name,), value))
            else:
                self.statement(item)
        self.home = outer
        return entries

    def closure(self, node, owner=None):
        known = self.sites.get(id(node))
        if isinstance(known, Task):
            return known
        unit = self.builder.unit(node.name or "", node.line)
        self.sites[id(node)] = unit
        names = [name for name, _ in node.parameters]
        unit.home = self.home
        if isinstance(node, Method):
            unit.flags, unit.many, unit.open = node.flags, node.many, node.open
            unit.notes = marked(node.marks)
            unit.given = {name: marked(marks) for name, marks in node.given.items()}
            if node.returns is not None:
                unit.result = written(node.returns)
                unit.inner = tuple(a.name for a in node.returns.args)
            if "static" not in node.flags:
                unit.owner = owner
                names.insert(0, "this")
        unit.params = names
        for name, typed in node.parameters:
            if isinstance(typed, Typed):
                kind = written(typed.type)
                unit.types[names.index(name)] = [kind]
                unit.within[names.index(name)] = [a.name for a in typed.type.args]
        scopes = ((self.unit, self.local, None), *self.scopes)
        if isinstance(node, Method) and owner and self.unit.id[1] == 0:
            scopes = ()
        self.builder.waiting.append((unit, node, scopes))
        return unit

    # Names

    def own(self, home=None):
        """The object that methods and fields without a dot belong to."""
        for name in ("this",):
            if name in self.env:
                return self.env[name]
            for unit, names, _ in self.scopes:
                if name in names and unit.id[1] and unit.home == self.home:
                    return frozenset((entry(("var", unit.id, name)),))
        home = home or self.home
        return frozenset((entry(("class", self.builder.path, home)),))

    def around(self, name, table):
        """The innermost class around that has this field or method, or None."""
        home = self.home
        while home:
            shape = self.builder.classes.get(home)
            if shape is not None and name in getattr(shape, table):
                return home
            home = home.rpartition(".")[0]
        return None

    def member(self, name, table):
        """A field or method that is written without a dot."""
        home = self.around(name, table)
        if home and table == "fields":
            flags = self.builder.classes[home].fields[name][2]
            if "static" in flags:
                base = entry(("class", self.builder.path, home))
                return read(frozenset((base,)), name)
        if home is None or home == self.home:
            return read(self.own(), name)
        base = entry(("new", self.builder.path, home))
        return read(frozenset((base,)), name)

    def look(self, name):
        if self.env is not None and name in self.env:
            return self.env[name]
        for unit, names, _ in self.scopes:
            if name in names and unit.id[1]:
                return frozenset((entry(("var", unit.id, name)),))
        if name == "this":
            return self.own()
        if name == "super":
            base = "super", self.builder.path, self.home
            return frozenset((entry(base),))
        if self.around(name, "fields"):
            return self.member(name, "fields")
        if name in self.builder.statics:
            return frozenset((entry(("name", self.builder.statics[name])),))
        if name[:1].isupper() or name in PACKAGES or not self.home:
            return frozenset((entry(("name", name)),))
        return self.member(name, "fields")

    def is_local(self, name):
        return name in self.env or any(
            name in names and unit.id[1] for unit, names, _ in self.scopes
        )

    def _attr(self, node):
        base = node.base
        if node.name == "this" and isinstance(base, Name):
            name = self.around_class(base.name)
            return frozenset((entry(("new", self.builder.path, name)),))
        if node.name == "length" and not isinstance(base, Name):
            self.value(base)
            return NOTHING
        full = self.package(node)
        if full:
            return frozenset((entry(("name", full)),))
        return read(self.value(base), node.name)

    def package(self, node):
        """java.util.List as one name, if it is one and not a chain of fields."""
        parts = []
        while isinstance(node, Attr):
            parts.append(node.name)
            node = node.base
        if not isinstance(node, Name) or node.name not in PACKAGES or len(parts) < 2:
            return None
        if self.is_local(node.name) or self.around(node.name, "fields"):
            return None
        return ".".join([node.name, *reversed(parts)])

    def around_class(self, name):
        home = self.home
        while home and home.rpartition(".")[2] != name:
            home = home.rpartition(".")[0]
        return home or name

    # Statements

    def _assign(self, node):
        target, value = node.target, node.value
        if isinstance(value, Typed) and isinstance(target, Name):
            if node.declares or not self.is_local(target.name):
                self.declared[target.name] = written(value.type)
                if len(value.type.args) == 1:
                    self.within[target.name] = value.type.args[0].name
                self.set_name(target.name, self.value(value))
                self.derived[target.name] = self.origins(value.value, target.name)
                if isinstance(value.value, Index) and value.value.key is None:
                    self.listed[target.name] = value.value.base
                return
        self.store(target, self.value(value), value)

    def store(self, target, value, node=None):
        if self.env is None:
            return  # working out the value left the method
        if isinstance(target, Name):
            if not self.is_local(target.name) and target.name[:1] != "$":
                if self.home and not self.unit.id[1] == 0:
                    base = Name(name="this")
                    self.fill(base, (target.name,), value, self.own())
                return
            kind = self.declared.get(target.name)
            if kind and not isinstance(node, Made):
                value = self.shaped(value, kind)
            super().store(target, value, node)
            return
        super().store(target, value, node)

    def set_field(self, target, value):
        if isinstance(target, Index):
            key = self.index_key(target.key)
            self.value(target.key) if target.key is not None else None
        else:
            key = target.name
        self.fill(target.base, (key,), value, self.value(target.base))

    def set_name(self, name, value, node=None):
        self.forget(name)
        super().set_name(name, value, node)

    def _return(self, node):
        env, self.returning = self.env, True
        super()._return(node)
        self.returning = False
        if node.value is not None and self.unit.notes and env is not None:
            self.env = env
            value = self.value(node.value)
            self.env = None
            if any(e[1][0] != "const" for e in value):
                site = Place(node.line or 1, node.column or 1, NOTHING, [], {})
                site.args.append((value, False))
                site.kind = "return"
                self.unit.sites.append(site)

    # Getters. What order.getName() was tested for holds when it is called again.

    def getter(self, node):
        """A name for a chain of calls without arguments, such as order.getName()."""
        text, called = [], False
        while True:
            if isinstance(node, Call) and not node.args and isinstance(node.func, Attr):
                text.append(node.func.name + "()")
                node, called = node.func.base, True
            elif isinstance(node, Attr):
                text.append(node.name)
                node = node.base
            else:
                break
        if not called or not isinstance(node, Name) or len(text) > 6:
            return None
        return ".".join((GETTER + node.name, *reversed(text)))

    def forget(self, name):
        """The object is another one now, or something was put into it."""
        front = f"{GETTER}{name}."
        for known in [k for k in self.env or () if k.startswith(front)]:
            del self.env[known]

    @staticmethod
    def met(*paths):
        paths = [path for path in paths if path is not None]
        found = weakness_units.Body.met(*paths)
        for name in [n for n in found or () if n[:1] == GETTER]:
            if not all(name in path for path in paths):
                del found[name]
        return found

    def checked(self, node):
        super().checked(node)
        number = self.sites.get(id(node))
        if not isinstance(number, int):
            return
        for index, item in enumerate(node.args):
            if self.getter(item):
                self.label(item, frozenset((("done", self.unit.id, number, index),)))

    # Tests

    def label(self, node, labels, depth=0):
        """A test of something made from a variable is a test of the variable."""
        if self.key(node) is not None:
            super().label(node, labels, depth)
            return
        if depth > 4:
            return
        known = self.getter(node)
        if known and self.env is not None:
            value = self.value(node)
            self.env[known] = weakness_units.cleaned(value, labels)
        if isinstance(node, Call):
            if isinstance(node.func, Attr) and node.func.name in HOSTS:
                labels = WEB if labels == ALL else labels
            for item in self.behind(node):
                self.label(item, labels, depth + 1)
        elif isinstance(node, Typed):
            self.label(node.value, labels, depth + 1)
        elif isinstance(node, Join):
            for item in node.items:
                self.label(item, labels, depth + 1)

    @staticmethod
    def behind(node):
        """What the result of a call is made from, if it still is the same thing."""
        func = node.func
        if isinstance(node, Made):
            return node.args[:3]
        if not isinstance(func, Attr):
            return node.args[:3]
        if isinstance(func.base, Name) and func.base.name[:1].isupper():
            return node.args[:3]
        if func.name in SAME_THING or func.name in HOSTS:
            return [func.base, *node.args[:2]]
        return []

    def origins(self, node, name):
        found, waiting = [], [node]
        while waiting and len(found) < 6:
            node = waiting.pop()
            if node is None or isinstance(node, (Function, Class)):
                continue
            if self.key(node):
                if self.key(node)[0] != name:
                    found.append(node)
            elif isinstance(node, Call):
                found.append(node)
                waiting += self.behind(node)
            elif isinstance(node, (Typed, Join, Choice)):
                waiting += children(node)
        return found

    def assume(self, node, holds):
        node = self.test(node)
        if self.env is None or node is None:
            return
        if isinstance(node, Call) and isinstance(node.func, Attr):
            name, base, args = node.func.name, node.func.base, node.args
            if name in EQUAL and args:
                pair = [base, args[0]] if len(args) == 1 else args[:2]
                if len(args) < 3:
                    self.compared(Compare(operators=["=="], items=pair), holds)
                    return
            if holds == (name in NO_TEXT) and (holds or name in SOME_TEXT):
                self.label(args[0] if args else base, ALL)  # nothing can be in it
                return
            if name in HOLDS and args and self.contained(base, args, holds):
                return
            if name in NUMBERS and args and holds:
                self.label(args[0], ALL)
                return
        super().assume(node, holds)

    def compared(self, node, holds):
        operator, (left, right) = node.operators[0], node.items
        same = holds == (operator == "==")
        for one, other in ((left, right), (right, left)):
            one = self.test(one)
            if isinstance(one, Call) and isinstance(other, Const):
                if other.value is None and self.looked_up(one, same):
                    return
            if isinstance(other, Const) and other.value == ".." and not same:
                self.no_folder(one)
            if isinstance(one, Name) and holds == (operator == "=="):
                for base in self.searched(one) if self.is_number(other) else ():
                    self.no_folder(base)
            if isinstance(one, Call) and isinstance(one.func, Attr):
                name = one.func.name
                if same and name in ("getParent", "getParentFile"):
                    self.label(one.func.base, FILES)
                if name == "indexOf" and one.args and isinstance(one.args[0], Const):
                    nowhere = operator == "==" or isinstance(other, Const)
                    if (
                        str(one.args[0].value) in DOTS
                        and nowhere
                        and holds == (operator == "==")
                    ):
                        self.no_folder(one.func.base)
        super().compared(node, holds)

    def looked_up(self, node, missing):
        """look(x) == null: that nothing was found does not make x harmless."""
        if isinstance(node.func, Attr) and node.func.name == "get" and node.args:
            if self.type_named(node.func.base) in MAPS:
                self.contained(node.func.base, node.args, not missing)
                return True
        if missing:
            self.assume(node, False)
        return missing

    @staticmethod
    def is_number(node):
        node = node.items[0] if isinstance(node, Other) and node.items else node
        return isinstance(node, Const) and type(node.value) is int

    def searched(self, node, depth=0):
        """The texts in which a place was looked for, as in x.lastIndexOf("/")."""
        if isinstance(node, Name) and depth < 4:
            for origin in self.derived.get(node.name, ()):
                yield from self.searched(origin, depth + 1)
        elif isinstance(node, Call) and isinstance(node.func, Attr) and node.args:
            if node.func.name in ("indexOf", "lastIndexOf") and self.after_last(
                node, name=node.func.name
            ):
                yield node.func.base

    def contained(self, base, args, holds):
        """text.contains("..") and list.contains(value)."""
        value, given = self.quiet(base), self.quiet(args[-1])
        fixed = {c for c in constants(given) if isinstance(c, str)}
        if fixed and len(given) == 1:
            if not holds and fixed & DOTS:
                self.no_folder(base)
            return True
        if not holds and given and self.is_text(base) and self.apart(value, given):
            self.no_folder(base)  # one of several forbidden texts
        if holds and value and self.apart(given, value):
            for item in args:
                self.label(item, ALL)
        return not value or holds

    def fixed(self, value):
        """Fields of the object itself count as well: a visitor does not set them."""
        return all(
            e[1][0] in ("const", "name", "class", "unit", "var", "new")
            or e[1][0] == "param"
            and e[1][2] == 0
            and self.unit.owner
            and e[2]
            for e in value
        )

    # Values

    def shaped(self, value, kind):
        """A value with the type that is written for it."""
        array = kind.endswith("[]")
        name = kind.removesuffix("[]")
        if plain(name) and not (array and name == "byte"):
            return frozenset(e for e in value if e[1][0] == "const")
        if array or textual(name) or name == "byte":
            return value
        return union(value, frozenset((entry(("name", name + "()")),)))

    def _typed(self, node):
        value = self.value(node.value) if node.value is not None else NOTHING
        if node.type is None:
            return value
        kind = written(node.type)
        if isinstance(node.value, Made) and not plain(node.type.name):
            return value
        return self.shaped(value, kind)

    def _type(self, node):
        return frozenset((entry(("name", node.name)),))

    def _literal(self, node):
        return frozenset((entry(("type", self.builder.path, node.type.name)),))

    def _handed(self, node):
        value = self.value(node.base)
        return NOTHING if node.name == "new" else read(value, node.name)

    def _chosen(self, node):
        self.statement(node.block)
        return self.look(node.name) if self.env is not None else NOTHING

    def _not(self, node):
        self.value(node.item)
        return NOTHING

    def _made(self, node):
        name = node.func.name
        last = name.rpartition(".")[2]
        if node.inner is not None:
            for item in node.args:
                self.value(item)
            kind = self.kind(node.inner, None)
            return frozenset(entry(("new", *e[1][1:])) for e in kind)
        if last in BUILDERS:
            values = [self.value(item) for item in node.args]
            text = frozenset(e for v in values[:1] for e in v if e[1][1:] != (None,))
            text = frozenset(
                e for e in text if e[1][0] != "const" or isinstance(e[1][1], str)
            )
            return text or frozenset((entry(("const", "")),))
        if last == "String" and node.args:
            return self.value(node.args[0])
        args = [(self.value(item), False) for item in node.args]
        if plain(name) and last != "Date":
            return NOTHING
        func = frozenset((entry(("name", name)),))
        return self.site(node, func, args, {})

    def _call(self, node):
        if isinstance(node, Made):
            return self._made(node)
        func = node.func
        if isinstance(func, Name):
            return self.unqualified(node, func)
        if not isinstance(func, Attr):
            return super()._call(node)
        name, count = func.name, len(node.args)
        if not count and (known := self.getter(node)) in self.env:
            return self.env[known]
        if name.startswith("set") and isinstance(func.base, Name):
            self.forget(func.base.name)
        if name in SAME and not count:
            return self.value(func.base)
        if name in ("append", "concat", "insert") and count and self.is_text(func.base):
            return self.appended(node, func)
        if name == "format" or name == "formatted":
            found = self.formatted(node, func)
            if found is not None:
                return found
        if name == "valueOf" and count == 1 and self.written(func.base) == "String":
            return self.value(node.args[0])
        if name in NUMBERS and count and isinstance(func.base, Name):
            if func.base.name[:1].isupper():
                self.value(node.args[0])
                self.label(node.args[0], ALL)
                return NOTHING
        if name == "substring" and count and self.after_last(node.args[0]):
            value = self.asked(node, func)
            self.last_part = self.last_part or self.returning
            return weakness_units.cleaned(value, FILES)
        key = self.key(func.base)
        kind = self.declared.get(key[0]) if key and not key[1] else None
        kind = (kind or "").rpartition(".")[2]
        if not key:
            pass
        elif name in PUTS and count == 2 and (name != "replace" or kind in MAPS):
            self.put(node, func)
        elif name in ADDS and count and (kind in LISTS or not kind):
            value = self.value(node.args[-1])
            if name == "addAll":
                value = read(value, EVERY)
            if value:
                self.fill(func.base, (EVERY,), value, self.value(func.base))
        if name in ("get", "getOrDefault", "getProperty") and kind in MAPS:
            if isinstance(node.args[0] if count else None, Const):
                for item in node.args[1:]:
                    self.value(item)
                return self.taken(self.value(func.base), str(node.args[0].value))
        result = self.asked(node, func)
        if count == 1 and re.match("set[A-Z]", name) and key and not key[1]:
            if self.env is not None and self.is_local(key[0]):
                # What the object had in this field before is gone.
                field = name[3].lower() + name[4:]
                value = self.value(node.args[0])
                self.fill(func.base, (field,), value, self.value(func.base))
                self.env[f"{GETTER}{key[0]}.get{name[3:]}()"] = value
        return result

    def after_last(self, node, depth=0, name="lastIndexOf"):
        """x.lastIndexOf("."), also with + 1: what follows holds no folder."""
        if isinstance(node, Name) and depth < 4:
            origins = self.derived.get(node.name, ())
            return any(self.after_last(o, depth + 1) for o in origins)
        if isinstance(node, Join):
            return any(self.after_last(item, depth) for item in node.items)
        if isinstance(node, Call) and isinstance(node.func, Attr) and node.args:
            wanted = self.quiet(node.args[0])
            marks = {str(c) for c in constants(wanted)}
            separator = any(
                e[1] == ("name", "File")
                and e[2] in (("separator",), ("separatorChar",))
                for e in wanted
            )
            return node.func.name == name and (
                separator or bool(marks & {".", "/", "\\"})
            )
        return False

    @staticmethod
    def taken(value, key):
        """An entry of a map. What the map itself came from counts as well."""
        found = read(value, key)
        return frozenset(e for e in found if e[1][0] != "name")

    def asked(self, node, func):
        full = self.package(func)
        before = NOTHING if full else self.value(func.base)
        value = frozenset((entry(("name", full)),)) if full else read(before, func.name)
        if not full and self.is_text(func.base):
            # Also if nothing else is known of the text, what goes into it stays in it.
            value |= {entry(("name", "java.lang.String()"), (func.name,))}
        args = [(self.value(item), False) for item in node.args]
        if func.name in EACH and len(node.args) == 1:
            self.each(func.base, self.sites.get(id(node.args[0])))
        return self.site(node, value, args, {}, before)

    def each(self, node, unit):
        """The parameter of a lambda has the type of what the list holds."""
        while isinstance(node, Call) and isinstance(node.func, Attr):
            if node.func.name not in STAYS:
                return
            node = node.func.base
        kind = self.within.get(node.name) if isinstance(node, Name) else None
        if kind and isinstance(unit, Task) and len(unit.params) == 1:
            unit.types.setdefault(0, [kind])

    def unqualified(self, node, func):
        """name(...), this(...) and super(...)."""
        name = func.name
        args = [(self.value(item), False) for item in node.args]
        if name in ("this", "super"):
            value = read(self.look(name), "<init>")
        elif self.around(name, "methods"):
            value = self.member(name, "methods")
        elif name in self.builder.statics:
            value = frozenset((entry(("name", self.builder.statics[name])),))
        else:
            value = self.member(name, "methods")
        before = frozenset((*e[:2], e[2][:-1], *e[3:]) for e in value if e[2])
        return self.site(node, value, args, {}, before)

    def site(self, node, func, args, named, before=NOTHING, kind="call", name=None):
        """Note a call and return its result. The same call is noted once."""
        if kind != "call":  # the answer of a view, which _return() notes for Java
            return NOTHING
        unit, number = self.unit, self.sites.get(id(node))
        if number is None:
            if len(unit.sites) >= weakness_units.MAX_CALLS:
                self.builder.cut = True
                return NOTHING
            number = self.sites[id(node)] = len(unit.sites)
            place = node.line if node.line and node.line > 0 else unit.line
            one = Place(place, node.column or 1, func, args, named)
            one.before = before
            unit.sites.append(one)
            for index, item in enumerate(node.args):
                if kind := self.kind_of(item):
                    unit.handed[number, index] = kind
        else:
            known, unit.again = unit.sites[number], True
            known.func = union(known.func, func)
            known.before = union(known.before, before)
            for index, (value, _) in enumerate(args[: len(known.args)]):
                known.args[index] = union(known.args[index][0], value), False
        return frozenset((entry(("call", unit.id, number)),))

    def kind_of(self, node):
        """The type of a variable or a new object, as far as this method says it."""
        if isinstance(node, Made):
            return None if node.inner else node.func.name
        if isinstance(node, Name):
            return self.declared.get(node.name)
        text = isinstance(node, Const) and isinstance(node.value, str)
        return "String" if text else None

    def written(self, node):
        return node.name.rpartition(".")[2] if isinstance(node, Name) else None

    def type_named(self, node):
        """The short name of the type of a variable or a field of the class."""
        name = getattr(node, "name", "")
        if isinstance(node, Attr) and getattr(node.base, "name", None) != "this":
            return ""
        kind = self.declared.get(name) if isinstance(node, Name) else None
        if kind is None and (home := self.around(name, "fields")):
            kind = self.builder.classes[home].fields[name][0]
        return (kind or "").rpartition(".")[2]

    def is_text(self, node):
        """Whether this is a text that is put together, as far as this file shows."""
        while isinstance(node, Call) and isinstance(node.func, Attr):
            if node.func.name not in ("append", "insert", "concat", "trim"):
                return node.func.name in ("toString", "substring")
            node = node.func.base
        if isinstance(node, Made):
            return node.func.name.rpartition(".")[2] in BUILDERS
        if isinstance(node, Name):
            return self.type_named(node) in BUILDERS | {"String"}
        return isinstance(node, (Const, Join))

    def appended(self, node, func):
        """builder.append(x): the text gets longer, and the variable with it."""
        base = self.value(func.base)
        value = self.value(node.args[-1 if func.name == "insert" else 0])
        joined = [value, base] if func.name == "insert" else [base, value]
        found = weakness_units.join(joined)
        if func.name == "concat":
            return found
        root = func.base
        while isinstance(root, Call) and isinstance(root.func, Attr):
            root = root.func.base
        if isinstance(root, Name):
            before = self.value(root)
            if self.is_local(root.name):
                self.derived.setdefault(root.name, [])
                self.set_name(root.name, found)
                for unit_param in before:
                    if unit_param[1][0] == "param" and value:
                        self.unit.effects.append((before, (EVERY,), flat(value)))
                        break
            elif self.home:
                self.fill(Name(name="this"), (root.name,), found, self.own())
        return found

    def formatted(self, node, func):
        """String.format("a %s", x) and "a %s".formatted(x)."""
        args = [self.value(item) for item in node.args]
        if func.name == "formatted":
            text = self.value(func.base)
        elif self.written(func.base) in ("String", "MessageFormat") and args:
            text, *args = args
            if not constants(text) and args and constants(args[0]):
                text, *args = args  # the first one was a Locale
        else:
            return None
        fixed = [t for t in constants(text) if isinstance(t, str)]
        mark = "{" if self.written(func.base) == "MessageFormat" else "%"
        lead = fixed[0].partition(mark)[0] if len(fixed) == 1 else UNKNOWN
        lead = lead[: weakness_units.MAX_LEAD]
        found = set(flat(text))
        for number, value in enumerate(args):
            front = lead if not number else lead + UNKNOWN
            found |= {
                ((), e[1], e[2], False, front, e[5])
                for e in value
                if e[1][0] not in ("const", "unit", "class")
            }
        return union(found)

    def put(self, node, func):
        key, value = node.args[0], self.value(node.args[1])
        name = str(key.value) if isinstance(key, Const) else EVERY
        if value:
            self.fill(func.base, (name,), value, self.value(func.base))

    def _block_value(self, node):
        self.statement(node)
        return NOTHING


VALUES = {
    Type: Body._type,
    Literal: Body._literal,
    Handed: Body._handed,
    Chosen: Body._chosen,
    Made: Body._made,
    Kind: lambda self, node: self.kind(node, node.name),
    Block: Body._block_value,
    Method: Body._lambda,
}
STATEMENTS = {
    Kind: Body._class,
    Method: lambda self, node: None,
    Return: Body._return,
    Block: Body._block,
}


def _value(self, node):
    if node is None or self.env is None:
        return NOTHING
    method = VALUES.get(type(node)) or JAVA.get(type(node))
    if method is not None:
        return method(self, node)
    return weakness_units.Body.value(self, node)


def _statement(self, node):
    method = STATEMENTS.get(type(node))
    if method is not None:
        method(self, node)
    elif isinstance(node, Assign):
        self._assign(node)
    elif isinstance(node, Call):
        self.value(node)
        if self.env is not None:
            self.checked(node)  # also when a loop runs again
    else:
        weakness_units.Body.statement(self, node)


# The tables of the engine name its own functions, so those that changed stand here.
JAVA = {
    Name: Body._name,
    Attr: Body._attr,
    Typed: Body._typed,
    Call: Body._call,
}
Body.value, Body.statement = _value, _statement


def build(path, code):
    weakness_units.LEFT_OUT.clear()
    found = Builder(path, code).facts()
    found.cut = found.cut or bool(weakness_units.LEFT_OUT)
    return found


__all__ = ["Class", "Facts", "Function", "Logic", "Not", "Shape", "Task", "build"]
__all__ += ["children"]
