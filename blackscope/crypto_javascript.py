"""Read JavaScript and TypeScript, with JSX, and find their use of cryptography."""

from dataclasses import replace
from itertools import islice

from .crypto_analysis import COMPLEX, NESTED, Analysis
from .crypto_catalog import WEAK_HASHES
from .crypto_flow import (
    MAX_GIVEN,
    MAX_OPTIONS,
    MAX_SCOPES,
    Asked,
    Assign,
    Attr,
    Const,
    Flow,
    Function,
    Import,
    Lit,
    Local,
    Many,
    Module,
    Name,
    Object,
    Ref,
    Rows,
    Seq,
    Thing,
    Type,
    Typed,
    joined,
    merged,
    options,
)
from .crypto_javascript_reader import Known, LinkedReader, TypeImport
from .crypto_javascript_reader import Reader as Reader
from .crypto_javascript_rules import (
    LOOPS,
    RULES,
    TLS_SETTINGS,
    Partly,
    loose_setting,
)
from .crypto_javascript_tokens import Tokens
from .crypto_outline import outline

LANGUAGE = "javascript"
TYPED = (".ts", ".mts", ".cts", ".tsx")
SUFFIXES = (".js", ".mjs", ".cjs", ".jsx", *TYPED)
# What a promise or a list can do with its value.
MOVED = "moved"  # not every statement stands where the file has it
PROMISE = ("then", "catch", "finally")
LIST = (*LOOPS, "join")
BORROWED = ("apply", "bind", "call")  # what every function has
MAX_JOINS = 20  # joins that one text is remembered for
MAX_GROWTH = 3  # times that a text goes through the same join
MAX_APART = 20  # possible option objects of one call that are looked at alone


# Rules for the language itself. They say nothing about cryptography.
LANGUAGE_RULES = """list text promise Object Map Set Array String Buffer require import module
util structuredClone TextEncoder __importDefault __importStar __toESM _interopDefault
_interopRequireDefault _interopRequireWildcard _interopDefaultLegacy _interopNamespace
global process""".split()


def root(name):
    return name.split("/")[0].split(".")[0]


KNOWN = {root(name) for name in (*RULES.calls, *RULES.libraries)} - {*LANGUAGE_RULES}
GLOBALS = {name for name, full in RULES.builtins.items() if root(full) in KNOWN}


def plain(option):
    """A value without the call that it came through."""
    if isinstance(option, (Lit, Ref)):
        return replace(option, through=None, default=None)
    return option


class JavaScriptFlow(Flow):
    """What JavaScript does differently: spread, super, text from parts, promises."""

    def __init__(self, rules, linker=None):
        super().__init__(rules, linker)
        self.handlers |= {TypeImport: self._type_import, Known: self._known}
        # TLS settings of all objects by their place, and those a rule has read.
        self.settings, self.settled, self.places = {}, set(), {}
        self.written = {}  # the scope in which a setting was written
        self.joins, self.growing = {}, set()  # how often a text went through each join
        self.relevant = False  # whether a name or call has to do with known libraries
        self.whole = False  # whether a call takes several possible objects together
        self.others = {}  # places that write the same field of an object
        self.setters = {}  # where a function writes a setting, by its name
        self.exact = True  # whether every statement stands where the file has it
        self.unreached = False  # after a statement that always goes somewhere else

    def run(self, body):
        """TLS settings count on any object, if no rule of a library took them."""
        super().run(body)
        for value, node in self.settings.values():
            if id(node) not in self.settled:
                self.site = node.line
                loose_setting(
                    Asked(self, node, "tls", None, [value], {}, {}), node.name
                )
        return [use for use in self.uses.values() if not use.absorbed]

    def _start(self, scopes, owner):
        super()._start(scopes, owner)
        self.unreached = False

    def statements(self, body):
        """What follows a return or a break never runs, so it leads nowhere."""
        before, ended = self.unreached, False
        for node in body:
            self.ended = False
            self.value(node)
            ended = ended or self.ended
            self.unreached = before or ended and self.exact
        self.ended, self.unreached = ended, before

    def _exit(self, node):
        if self.unreached:
            self.ended = True
        else:
            super()._exit(node)

    def _return(self, node):
        if self.unreached:
            self._loose_reference(self.value(node.value), node.value)
            self.ended = True
        else:
            super()._return(node)

    def report(self, api, named, place, **more):
        """One call can get several option objects. The weakest size and hash count."""
        use = super().report(api, named, place, **more)
        if use.algorithm == named.algorithm:
            size, known = (
                p.get("key_bits") for p in (named.parameters, use.parameters)
            )
            if size is not None and (known is None or size < known):
                use.parameters["key_bits"] = size
            if named.parameters.get("signature_hash") in WEAK_HASHES:
                use.parameters["signature_hash"] = named.parameters["signature_hash"]
        return use

    def _matters(self):
        """Whether the file has to do with something that the rules know."""
        return self.relevant or any(
            root(self.rules.proper(node.full or node.target)) in KNOWN
            for node in self.imported.values()
        )

    def some(self, values, limit=MAX_GIVEN):
        """As many values as are followed. The file says so if some are left out."""
        values = [*islice(values, limit + 1)]
        self.steps += len(values)
        if len(values) > limit:
            self.problem = COMPLEX
        return values[:limit]

    def _known(self, node):
        for name in node.names:
            if name not in self.scopes[-1]:
                self._put(self.scopes[-1], name, None)

    def _type_import(self, node):
        if self.linker and self.linker.imported(self, node):
            return
        self._put(self.scopes[-1], node.name, Ref(self.rules.proper(node.target)))

    def _assign(self, node):
        value = super()._assign(node)
        inner = node.value.value if isinstance(node.value, Typed) else None
        if isinstance(inner, (Const, Attr)):
            self._mention(value, inner)
        return value

    def fill(self, owner, target, value, alone=True):
        """Set a field on something that is not an object literal."""
        if isinstance(owner, (Thing, Ref)):
            self._setting(owner, target, value)
        elif isinstance(owner, (Type, Object)):
            self._member(owner, target.name, value, alone)

    def spread(self, rows, value):
        """Copy the fields of an object. Of several, each can be the one that is there."""
        found = [
            {
                name: (self._field(option, name, place), place)
                for name, (_, place) in self.some(option.values.items())
            }
            for option in options(value)
            if isinstance(option, Rows)
        ]
        for name in dict.fromkeys(name for fields in found for name in fields):
            known = [fields[name] for fields in found if name in fields]
            always = len(known) == len(found)
            for _, place in known:
                self.replaced(rows, name, place, always)
            if not always and name in rows:
                known.insert(0, rows[name])
            rows[name] = joined(known)

    def _passed(self, args, named):
        """Look at each of several option objects alone, so that they do not mix."""
        found = super()._passed(args, named)
        if self.whole:
            return found
        return [(call, one, rest) for call, a, rest in found for one in self.alone(a)]

    def alone(self, args):
        found = [args]
        for index, value in enumerate(args):
            rows = [o for o in options(value) if isinstance(o, Rows)]
            if len(rows) > 1 and len(rows) * len(found) <= MAX_APART:
                rest = merged(*(o for o in options(value) if not isinstance(o, Rows)))
                each = rows if rest is None else [*rows, rest]
                self.steps += len(each) * len(found) * len(args)
                found = [
                    [*some[:index], one, *some[index + 1 :]]
                    for some in found
                    for one in each
                ]
        return found

    def _library(self, function, node, args, named, places):
        # The first object of Object.assign changes, whichever it is.
        self.whole = function.name == "Object.assign"
        return super()._library(function, node, args, named, places)

    def replaced(self, rows, name, by, always=True):
        """A setting that is written again right after has no effect of its own."""
        place = rows[name][1] if name in TLS_SETTINGS and name in rows else None
        if place is None or place is by:
            return
        if always and self.written.get(id(place)) is self.scopes[-1]:
            self.settled.add(id(place))
        group = self.others.setdefault(id(place), {id(place): place})
        group[id(by)] = by
        self.others[id(by)] = group

    def _affect(self, local, node, passed):
        """A setting that a called function writes stays where the file writes it."""
        rows = {id(o): o for v in passed.values() for o in options(v)}
        rows = [o.values for o in rows.values() if isinstance(o, Rows)]
        self.steps += len(rows)
        before = [{k: v[1] for k, v in r.items() if k in TLS_SETTINGS} for r in rows]
        super()._affect(local, node, passed)
        for row, places in zip(rows, before, strict=True):
            for name in TLS_SETTINGS.keys() & row.keys():
                if row[name][1] is node:
                    place = places.get(name) or self.setters.get((local, name), node)
                    row[name] = row[name][0], place

    def places_of(self, value, place):
        """What each place gives to a field that is written at several of them."""
        group = self.others.get(id(place), {})
        self.settled.update(group, (id(place),))
        self.steps += len(group)
        found, left = [], [*options(value)]
        for other in group.values():
            known = options(self.settings.get(id(other), (None,))[0])
            known = [plain(option) for option in known]
            now = [option for option in options(value) if plain(option) in known]
            if now:
                found.append((merged(*now), other))
                left = [option for option in left if option not in now]
        if left and id(place) not in self.settings:
            # A call set it, and nothing shows where the file writes it.
            found.append((merged(*left), place))
        return found or [(value, place)]

    def _store(self, target, value, node):
        if isinstance(target, Attr) and target.name in TLS_SETTINGS:
            self.relevant = True
            self.settings[id(target)] = value, target
            self.setters[self.current, target.name] = target
            base = target.base
            if isinstance(base, Name) or (
                isinstance(base, Attr) and isinstance(base.base, Name)
            ):
                for option in options(self.value(base)):
                    if isinstance(option, Rows):
                        self.replaced(option.values, target.name, target)
            self.written[id(target)] = self.scopes[-1]
        super()._store(target, value, node)

    def _unpack(self, value, name, item, node):
        """{...rest} of a library or its object still has the functions of it."""
        if name is not None:
            super()._unpack(value, name, item, node)
            return
        found = [o for o in options(value) if isinstance(o, (Ref, Thing))]
        self._store(item, merged(*found), node)

    def required(self, module, node):
        """Remember a module that a call loads, like an import."""
        found = Import(node.line, node.column, None, module, module)
        self.imported.setdefault((module, node.line), found)

    def entries(self, value):
        values = value.values if isinstance(value, Seq) else []
        self.steps += len(values)
        return self.together(option for v in values for option in options(v))

    def together(self, values, limit=MAX_GIVEN):
        """One value that can be any of these."""
        return merged(*self.some(dict.fromkeys(values), limit), limit=limit)

    def picked(self, values):
        """One of these, chosen at run time."""
        value = self.together(values, MAX_OPTIONS)
        return replace(value, picked=True) if isinstance(value, Many) else value

    def give(self, local, values):
        """What a library hands to a function of this file, such as a new key."""
        names = [name for name, _ in local.node.parameters]
        for name, value in zip(names, values, strict=False):
            known = local.given.setdefault(name, {})
            for option in self.some(options(value)):
                self.mentioned.pop(id(option), None)
                if len(known) < MAX_GIVEN or option in known:
                    known[option] = None
                else:
                    self.problem = COMPLEX

    def _function(self, node):
        if len(self.scopes) < MAX_SCOPES:
            return super()._function(node)
        self.problem = NESTED
        return Local(node, None)

    def _table(self, node):
        rows = {}
        for key, item in node.pairs:
            value = self.value(item)
            if key is None:
                # {...other}: later fields win
                self.spread(rows, value)
                continue
            name = self.value(key)
            self._mention(value, item)
            for option in options(name):
                if isinstance(option, Lit) and isinstance(option.value, str):
                    place = key
                    if option.value in TLS_SETTINGS and isinstance(key, Const):
                        place = Attr(key.line, key.column, None, option.value)
                        place = self.places.setdefault(id(key), place)
                        self.replaced(rows, option.value, place)
                        self.written[id(place)] = self.scopes[-1]
                        self.settings[id(place)] = value, place
                        self.relevant = True
                    rows[option.value] = value, place
        return self._rows(rows, node)

    def _class(self, node):
        """Members are not visible as bare names, unlike in the shared rules."""
        found = self.types.get(id(node))
        if found is None:
            found = self.types[id(node)] = Type()
        if node.name is not None:
            self._put(self.scopes[-1], node.name, found)
        outer = self.type
        for item in node.body:
            self.type = found
            if isinstance(item, Function) and item.name is not None:
                found.names[item.name] = self.method(item)
            elif isinstance(item, Assign) and isinstance(item.target, Name):
                value = self.value(item.value)
                name = item.target.name
                if name == "super":
                    bases = [o for o in options(value) if isinstance(o, Type)]
                    found.bases = tuple(bases)
                    found.names[name] = value
                else:
                    if isinstance(item.value, (Const, Attr)):
                        self._mention(value, item.value)
                    found.names[name] = merged(value, found.names.get(name))
            else:
                self.value(item)
        self.type = outer
        return found

    def method(self, node):
        name, node.name = node.name, None
        try:
            return self._function(node)
        finally:
            node.name = name

    def _name(self, node):
        if node.name == "super" and self.type is not None:
            return self.type.names.get("super")
        self.relevant = self.relevant or node.name in GLOBALS
        return super()._name(node)

    def _field(self, base, name, node):
        if name in PROMISE and isinstance(base, (Ref, Thing, Module)):
            return Ref(f"promise.{name}", base)
        if name in BORROWED and isinstance(base, Ref) and base.name in self.rules.calls:
            borrowed = base.name.startswith("function.")
            return None if borrowed else Ref(f"function.{name}", base)
        if isinstance(base, Seq):
            return Ref(f"list.{name}", base) if name in LIST else None
        if name in GLOBALS and isinstance(base, Ref) and base.name == "global":
            self.relevant = True
        return super()._field(base, name, node)

    def _join(self, node):
        """Text is put together from numbers as well: `aes-${256}-gcm`."""
        if node.operator not in ("+", "text"):
            return super()._join(node)
        values = [self.value(item) for item in node.items]
        if id(node) in self.growing:
            return None
        texts, places, before = [""], set(), {}
        written = node.operator == "text"
        for value in values:
            known = [o for o in options(value) if isinstance(o, Lit)]
            places.update(o.place for o in known if o.place is not None)
            found = [o.value for o in known]
            found = [v for v in found if isinstance(v, (str, int))]
            for part in found[:8]:
                for join, times in self.joins.get(part, {}).items():
                    before[join] = max(times, before.get(join, 0))
            written = written or any(isinstance(v, str) for v in found)
            if not found or len(texts) * len(found) > 8:
                start = texts[0] if len(texts) == 1 else ""
                return Partly(start[:80]) if start and written else None
            if len(texts[0]) > 4096:
                return None
            texts = [text + str(part) for text in texts for part in found]
        if not written:
            return super()._join(node) if len(values) < 9 else None
        before[id(node)] = before.get(id(node), 0) + 1
        self.steps += len(before)
        for text in texts if len(before) <= MAX_JOINS else ():
            known = self.joins.setdefault(text, before)
            if known.get(id(node), 0) > MAX_GROWTH:
                # A loop makes the text longer every time, so it has no end.
                self.growing.add(id(node))
                return None
        place = places.pop() if len(places) == 1 else None
        return merged(*(Lit(text, place) for text in texts))


def wants(path, head):
    return path.lower().endswith(SUFFIXES)


def decode(content):
    """Text in the usual encodings. What cannot be read becomes a mark."""
    if content.startswith((b"\xff\xfe", b"\xfe\xff")):
        return content.decode("utf-16", "replace")
    return content.decode("utf-8-sig", "replace")


def _nodes(path, content, start=0):
    """Return the statements of a file and its Reader."""
    path = path.lower()
    typed = path.endswith(TYPED)
    elements = not typed or path.endswith(".tsx")
    tokens = Tokens(decode(content), typed=typed, elements=elements)
    reader = LinkedReader(tokens, start)
    return reader.read(), reader


def read(path, content, start=0):
    """Return the statements of a file, and why part of it was left out, or None."""
    nodes, reader = _nodes(path, content, start)
    return nodes, reader.problem() or (MOVED if reader.flat else None)


def follow(linker):
    """A Flow through several files, see crypto_project."""
    flow = JavaScriptFlow(RULES, linker)
    flow.exact = linker.exact
    return flow


def analyze(path, content):
    nodes, reader = _nodes(path, content)
    flow = JavaScriptFlow(RULES)
    flow.exact = not (reader.problem() or reader.flat)
    uses = flow.run(nodes)
    return Analysis(
        "typescript" if path.lower().endswith(TYPED) else LANGUAGE,
        uses,
        flow.hints(),
        reader.problem() or flow.problem,
        outline(nodes),
        tuple(flow.wanting),
        flow.carried(),
    )
