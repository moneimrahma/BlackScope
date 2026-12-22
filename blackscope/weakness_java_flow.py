"""The flow engine for Java: what a call reaches is found by the types that are written."""

import re
from dataclasses import replace

from . import weakness_flow, weakness_units
from .weakness import Step
from .weakness_flow import HOST, PASSED, add, longer
from .weakness_java_rules import MARKUP, RULES, SENT
from .weakness_java_units import EQUAL, plain, textual
from .weakness_rules import Sink
from .weakness_units import EVERY, NOTHING, UNKNOWN, entry

FILES = frozenset(("path-traversal",))
# Helpers that look at a value in a way that is not understood here.
CHECKING = re.compile(
    r"(?:check|valid|verify|ensure|require|sanit|assert|guard|deny|reject|filter|"
    r"is(?:Safe|Valid|Illegal|Legal|Allow|Trust|Permit|Inner|Internal|Black|White|Http|"
    r"Contain|Sql|Not))",
    re.IGNORECASE,
)
CHECKED = frozenset(("checked",))
CHECKED_QUESTION = "A helper looks at this value first. Does it stop harmful input?"
MAX_NESTED = 8
# Results of library calls that say something about a text and do not contain it.
ABOUT = (
    frozenset(
        "length size isEmpty isBlank isNotBlank isNotEmpty hashCode indexOf lastIndexOf "
        "compareTo matches contains containsKey containsValue startsWith endsWith getSize "
        "intValue longValue getTime exists isFile isDirectory isPresent hasNext getStatus "
        "getStatusCode getContentLength getPort hasText nonNull isNull available read "
        "hasMoreElements anyMatch allMatch noneMatch count ordinal".split()
    )
    | EQUAL
)
# Calls that look something up. What they return is not what they were asked with.
ASKING = (
    *("find", "select", "query", "get", "load", "list", "count", "exists", "is", "has"),
    *("save", "insert", "update", "delete", "remove", "contains", "search", "fetch"),
    *("read", "create", "execute", "send", "authenticate", "log", "info", "debug"),
)
HANDS_ON = ("java.lang.", "java.util.", "java.io.", "java.net.", "java.nio.")
HANDS_ON += ("java.text.", "file.", "org.springframework.web.util.")
HANDS_ON += ("javax.ws.rs.core.UriBuilder", "org.json.", "com.alibaba.fastjson")
HANDS_ON += ("com.google.gson.", "com.fasterxml.jackson.", "cn.hutool.core.")
SILENT = (
    "java.util.logging",
    "org.slf4j",
    "org.apache.log4j",
    "org.apache.commons.logging",
)
# A path that was made plain, so that a comparison of its beginning means something.
MADE_PLAIN = frozenset(
    "normalize getCanonicalPath getCanonicalFile toRealPath cleanPath".split()
)
CONTENT = (
    *("getInputStream()", "getBytes()", "openStream()", "getString()", "upload.get()"),
    *("getReader()", "getRequestBody()"),
)
STREAMS = (
    "InputStream()",
    "Reader()",
    "getInputStream()",
    "getBytes()",
    "OutputStream()",
)
# Browsers write these with %, so no markup arrives, and the host is the own one.
ADDRESS = ("getRequestURL()", "getRequestURI()")
QUIET_PAGES = ("json", "plain", "csv", "octet", "image", "pdf", "zip", "excel", "xml")
QUIET_PAGES += ("javascript", "css", "audio", "video", "download", "event-stream")
SHELLS = frozenset("sh bash zsh cmd cmd.exe powershell powershell.exe pwsh ksh".split())
WORDS_QUESTION = "Can more words in this command make the program do harm?"
PATH_QUESTION = "Can this part of the address contain a slash or two dots here?"
HEADER_QUESTION = "Can another site make a visitor send this header or cookie?"
VIEW = Sink("open-redirect", (0,), SENT, "spring.redirect", HOST)
ANSWER = Sink("xss", (0,), MARKUP, "spring.ResponseBody")


class Space:
    """What the engine asks a project for, answered for Java."""

    def __init__(self, project, space):
        self.project, self.space = project, space
        self.routes, self.names = (), None

    def facts(self, name):
        return self.space.files

    def resolve(self, path, name):
        return self.space.resolve(path, name)

    def partial(self, path, reason):
        self.project.partial(path, reason)


class Flow(weakness_flow.Flow):
    def __init__(self, project, space, handlers, extra=None):
        self.space = space
        self.handlers = {one.unit.id: one for one in handlers}
        self.passing, self.receiver, self.typing = True, {}, {}
        super().__init__(Space(project, space))
        more = extra or {}
        table = RULES
        if "java" in more:
            table = weakness_flow.together(RULES, more["java"])
        self.rules = {"java": table}
        self.table = table

    def entries(self):
        return {
            (one.unit.id, number): source
            for one in self.handlers.values()
            for number, source in one.inputs.items()
        }

    def handler(self, unit, rules):
        pass

    def language(self, unit):
        return self.table

    def called(self, unit):
        found = []
        for site in unit.sites:
            for _, base, path, *_ in site.func:
                if not path:
                    continue
                if base[0] == "param" and base[2] == 0 and unit.owner:
                    kind = unit.owner
                elif base[0] in ("class", "new"):
                    kind = base[1:]
                elif base[0] == "name" and base[1].endswith("()"):
                    target = self.space.resolve(unit.id[0], base[1][:-2])
                    if target is None or target.path is None:
                        continue
                    kind = target.path, target.name
                else:
                    continue
                if len(path) == 2:
                    known = self.space.field(kind, path[0])
                    if known is None:
                        continue
                    target = self.space.resolve(known[0][0], known[1][0])
                    if target is None or target.path is None:
                        continue
                    kind = target.path, target.name
                if len(path) < 3:
                    units = self.space.methods(kind, path[-1], len(site.args))
                    found += [one.id for one in units]
        return found

    # Values

    def parameter(self, base, depth):
        owner, number = self.units[base[1]], base[2]
        source = self.inputs.get((base[1], number))
        found = {}
        if source is not None:
            step = Step(owner.id[0], owner.line, source.what)
            key = "input", source.kind, owner.id[0], owner.line
            found[entry(key)] = (step,)
        elif base[0] == "param":
            found[entry(base)] = ()
        if owner.owner and number == 0:
            found[entry(("new", *owner.owner))] = ()
        for kind in owner.types.get(number, ()):
            for item, trail in self.typed(owner, kind).items():
                add(found, item, trail)
        return found

    def typed(self, unit, kind):
        return self.of_type(unit.id[0], kind)

    def of_type(self, path, kind):
        """The entry for an object of a written type. Nothing for texts and arrays."""
        key = path, kind
        if key in self.typing:
            return self.typing[key]
        found = {}
        if kind and not kind.endswith("[]") and not plain(kind) and not textual(kind):
            target = self.space.resolve(path, kind)
            if target is None:
                found = {entry(("name", kind + "()")): ()}
            elif target.path is None:
                name = self.named(self.table, target.name + "()", ())
                found = {entry(("name", name)): ()}
            elif self.space.shape((target.path, target.name)):
                found = {entry(("new", target.path, target.name)): ()}
        self.typing[key] = found
        return found

    def is_enum(self, path, kind):
        target = self.space.resolve(path, kind) if kind else None
        shape = target and target.path and self.space.shape((target.path, target.name))
        return bool(shape) and shape.kind == "enum"

    def normal(self, unit, item, depth):
        at, base, path, exact, lead, clean = item
        if base[0] == "name":
            for base2, path2 in self.known(unit.id[0], base[1], path):
                item = at, base2, path2, exact, lead, clean
                if base2[0] in ("new", "class") and path2:
                    yield from self.normal(unit, item, depth)
                else:
                    yield item
            return
        if base[0] in ("new", "class") and path and exact and depth < MAX_NESTED:
            holder = self.space.field(base[1:], path[0])
            if holder is not None:
                yield from self.stored(holder, path[0], item, depth)
                return
        yield item

    def stored(self, holder, name, item, depth):
        """What a field of a class can hold."""
        at, _, path, exact, lead, clean = item
        kind, (written, marks, _) = holder
        if plain(written):
            return
        self.use("field", *kind, name)
        outer = at, None, path[1:], exact, lead, clean
        values = [*self.fields.get((*kind, name), {})]
        values += self.of_type(kind[0], written)
        unit = self.units[kind[0], 0]
        for inner in values:
            for found in self.compose(outer, inner):
                if found[1][0] in ("new", "class", "name") and found[2]:
                    yield from self.normal(unit, found, depth + 1)
                else:
                    yield found

    def known(self, path, name, rest):
        """What a written name with a path is: (base, path)."""
        called, given = name.endswith("()"), rest
        whole = name.removesuffix("()")
        if not called:
            size = 0
            while size < len(rest) and rest[size].isidentifier():
                size += 1
            whole, rest = ".".join((name, *rest[:size])), rest[size:]
        target = self.space.resolve(path, whole)
        if target is None:
            full = self.named(self.table, name, given)
            yield self.source(self.table, full, None), ()
        elif target.path is None:
            full = self.named(self.table, target.name + "()" * called, rest)
            yield self.source(self.table, full, None), ()
        else:
            classes = self.space.files[target.path].classes
            own = target.name
            while own and own not in classes:
                own = own.rpartition(".")[0]
            inner = target.name[len(own) + 1 :]
            path2 = (*(inner.split(".") if inner else ()), *rest)
            yield ("new" if called else "class", target.path, own), path2

    # Calls

    def targets(self, unit, site, depth=0):
        found, count = {}, len(site.args)
        plain_func = frozenset((*e[:5], NOTHING) for e in site.func)
        for item in [*self.solve(unit, plain_func, depth)]:
            at, base, path, exact, lead, clean = item
            if at:
                continue
            last = path[-1] if path else self.last(site)
            if not exact or base[0] in ("input", "param"):
                if base[0] in ("input", "param", "name"):
                    found.setdefault(("name", "?." + last), item)
                continue
            before = at, base, path[:-1], exact, lead, clean
            if base[0] == "class" and not path:
                found[base] = None
            elif base[0] in ("new", "class", "super") and len(path) == 1:
                some = [*self.reached(base, last, count)]
                if len(some) > 1:
                    some = self.fitting(unit, site, some, depth)
                for target in some:
                    receiver = before
                    if target[0] == "unit" and self.units[target[1]].owner is None:
                        receiver = None
                    found[target] = receiver
            elif base[0] in ("new", "class", "super"):
                found.setdefault(("name", "?." + last), before)
            elif base[0] == "unit" and not path:
                found[base] = None
            elif base[0] == "name":
                found[base] = None
        sure = [t for t in found if t[0] != "name" or not t[1].startswith("?")]
        if sure:
            found = {t: found[t] for t in sure}
        return [*found.items()][: weakness_flow.MAX_TARGETS]

    def fitting(self, unit, site, targets, depth):
        """Methods with the same name and number of arguments differ by their types."""
        for number, (value, _) in enumerate(site.args):
            kinds, texts = set(), False
            for _, base, path, exact, *_ in self.solve(unit, value, depth):
                if base[0] in ("name", "new") and exact and not path:
                    kinds.add(base[-1].removesuffix("()").rpartition(".")[2])
                texts = texts or base[0] == "const" and isinstance(base[1], str)
                texts = texts or base[0] == "input"
            fits = []
            for target in targets:
                if target[0] != "unit":
                    return targets
                callee = self.units[target[1]]
                position = number + (callee.owner is not None)
                written = callee.types.get(position, ("",))[0].rpartition(".")[2]
                text = written in ("String", "CharSequence", "T", "Object")
                if kinds and written in kinds or not kinds and texts and text:
                    fits.append(target)
            targets = fits or targets
        return targets

    def reached(self, base, name, count):
        """What a method of an object of the project is."""
        kind = base[1:]
        if name == "<init>":
            kinds = self.space.bases(kind)[:1] if base[0] == "super" else [kind]
            for one in kinds:
                if one[0] is not None:
                    for unit in self.space.declared(one, name, count):
                        yield "unit", unit.id
            return
        units = self.space.methods(kind, name, count, base[0] == "super")
        if units:
            for unit in units:
                yield "unit", unit.id
            return
        some = self.accessor(kind, name, count)
        if some is not None:
            yield some
            return
        library = [b for b in self.space.bases(kind) if b[0] is None]
        for _, other in library:
            yield "name", self.named(self.table, other + "()", (name,))
        if not library:
            yield "name", "?." + name

    def accessor(self, kind, name, count):
        """getName and setName that a program writes, such as Lombok."""
        for front, wanted in (("get", 0), ("is", 0), ("set", 1), ("", count)):
            if not name.startswith(front) or count != wanted or count > 1:
                continue
            short = name[len(front) :]
            for one in (short[:1].lower() + short[1:], short, name):
                holder = self.space.field(kind, one) if one else None
                if holder is not None:
                    return ("set" if count else "get"), one, holder[0], holder[1][0]
        return None

    def call(self, unit, number, site, rules):
        if site.kind == "return":
            self.answered(unit, site)
            return
        args = [(self.solve(unit, value), spread) for value, spread in site.args]
        result = {}
        before = self.solve(unit, self.object(site))
        for target, receiver in self.targets(unit, site):
            if target[0] == "unit":
                own = before or {receiver: ()} if receiver is not None else None
                some = self.enter(unit, site, target[1], own, args, {})
            elif target[0] == "class":
                some = self.make(unit, site, target, args, {})
            elif target[0] == "get":
                some = self.got(before, target)
            elif target[0] == "set":
                self.put(unit, self.raw(site), {(target[1],): args[0][0]})
                some = before  # for builders and chains
            else:
                self.receiver = before
                some = self.library(unit, site, target[1], receiver, args, {}, rules)
            for item, trail in some.items():
                add(result, item, trail)
        key = unit.id, number
        self.grow(self.results, key, result, "call", *key)

    def got(self, before, target):
        """A field, read by a method that is not written in the file."""
        _, name, kind, written = target
        if plain(written) or self.is_enum(kind[0], written):
            return {}
        found = {}
        for item, trail in before.items():
            for one in weakness_units.read(frozenset((item,)), name):
                if one[1][0] in ("input", "param") or item[0]:
                    add(found, one, trail)
                elif one[1][0] in ("new", "class") and one[3]:
                    for last in self.normal(self.units[self.unit], one, 1):
                        add(found, last, trail)
        for item, trail in self.of_type(kind[0], written).items():
            add(found, item, trail)
        return found

    @staticmethod
    def object(site):
        return site.before

    @staticmethod
    def raw(site):
        """What stands before the dot, before calls and variables are looked up."""
        return [(e[1], e[2]) for e in site.before if not e[0] and e[3]]

    def put(self, unit, places, values):
        """Values that a call puts into an object, for everybody who has the object."""
        for base, inner in places:
            for path, value in values.items():
                place = (*inner, *path)[: weakness_units.MAX_PATH]
                new = {
                    ((*place, *e[0])[: weakness_units.MAX_PATH], *e[1:]): t
                    for e, t in value.items()
                    if e[1][0] != "const"
                }
                if base[0] == "call":
                    key = base[1], base[2]
                    self.grow(self.results, key, new, "call", *key)
                elif base[0] == "param":
                    if base[2] == 0 and self.units[base[1]].owner and place:
                        self.keep(self.units[base[1]].owner, place, value)
                    self.grow(self.effects, base[1:], new, "effects", base[1])

    def keep(self, kind, place, value):
        """A field of the object that the method belongs to."""
        holder = self.space.field(kind, place[0])
        if holder is None:
            return
        key = *holder[0], place[0]
        put = {
            ((*place[1:], *e[0]), *e[1:]): trail
            for e, trail in value.items()
            if e[1][0] != "param"
        }
        self.grow(self.fields, key, put, "field", *key)

    def effect(self, unit, target, path, value):
        kept = {}
        for one in target:
            at, base, inner, exact, *_ = one
            if at or not exact:
                continue
            if base[0] in ("class", "new"):
                self.keep(base[1:], (*inner, *path), value)
            elif base[0] in ("param", "call"):
                kept[base, inner] = None
            elif base[0] == "var":
                owner = self.units[base[1]]
                for e in owner.vars.get(base[2], ()):
                    if not e[0] and e[1][0] in ("param", "call"):
                        kept[e[1], (*e[2], *inner)] = None
        self.put(unit, kept, {path: value})

    def enter(self, unit, site, target, receiver, args, named):
        callee = self.units[target]
        result = super().enter(unit, site, target, receiver, args, named)
        bound = self.bind(callee, receiver, args, named)
        step = Step(unit.id[0], site.line, PASSED)
        first = callee.owner is not None
        for number in range(len(callee.params)):
            some = self.effects.get((target, number))
            if not some or site.kind == "make":
                continue
            values = {}
            for item, trail in [*some.items()]:
                for found, before in self.replaced(target, item, bound).items():
                    if found[1][0] != "param" or found[1][1] != target:
                        values[found] = longer(before, step) if before else trail
            if first and number == 0:
                places = self.raw(site)
            else:
                position = number - first
                if position >= len(site.args):
                    continue
                value = site.args[position][0]
                places = [(e[1], e[2]) for e in value if not e[0] and e[3]]
            if values:
                self.put(unit, places, {(): values})
        kind = callee.result
        if not kind or kind == "void":
            return result if not kind else {}
        if plain(kind) or self.is_enum(target[0], kind):
            return {}
        if callee.inner and all(plain(k) for k in callee.inner):
            result = {i: t for i, t in result.items() if i[1][0] != "input"}
        for item, trail in self.typed(callee, kind).items():
            add(result, item, trail)
        return result

    def replaced(self, target, item, bound):
        base = item[1]
        if base[0] != "param" or base[1] != target:
            return {item: ()}
        found = {}
        for inner, trail in bound.get(base[2], {}).items():
            for one in self.compose(item, inner):
                if one[1][0] in ("new", "class", "name") and one[2]:
                    if not one[3]:
                        continue
                    for last in self.normal(self.units[self.unit], one, 2):
                        add(found, last, trail)
                else:
                    add(found, one, trail)
        return found

    def make(self, unit, site, kind, args, named):
        base = "new", kind[1], kind[2]
        result = {entry(base): ()}
        units = self.space.declared(kind[1:], "<init>", len(args))
        for maker in units:
            target = maker.id
            before = {entry(base): ()}
            weakness_flow.Flow.enter(self, unit, site, target, before, args, named)
            bound = self.bind(maker, {}, args, named)
            step = Step(unit.id[0], site.line, PASSED)
            for item, trail in [*self.effects.get((target, 0), {}).items()]:
                for found, before in self.replaced(target, item, bound).items():
                    if found[1][0] != "param" or found[1][1] != target:
                        add(result, found, longer(before, step) if before else trail)
        if not units and args:
            shape = self.space.shape(kind[1:])
            names = [n for n, f in shape.fields.items() if "static" not in f[2]]
            for name, (value, _) in zip(names, args, strict=False):
                for item, trail in value.items():
                    if item[1][0] in ("input", "param"):
                        add(result, ((name, *item[0]), *item[1:]), trail)
        return result

    # Libraries

    def library(self, unit, site, name, receiver, args, named, rules):
        front, _, last = name.rpartition(".")
        self.passing = self.hands_on(front, last)
        if last in ABOUT:
            sinks = self.first(rules.sinks, [name])
            self.sink(unit, site, sinks, args, named)
            return {}
        result = super().library(unit, site, name, receiver, args, named, rules)
        for value, _ in args:
            for item in value:
                if item[1][0] == "type":  # load(text, T.class) gives a T
                    result |= self.of_type(item[1][1], item[1][2])
        if name == "org.yaml.snakeyaml.Yaml" and args:
            if any("Safe" in str(i[1][-1]) for i in args[0][0]):
                return {entry(("name", "safeyaml")): ()}
        if last in MADE_PLAIN:
            result = {(*i[:5], i[5] | {"plain"}): t for i, t in result.items()}
        return result

    @staticmethod
    def hands_on(front, last):
        """Whether what goes into a library call comes out of it again."""
        if front.startswith(SILENT):
            return False
        if "()" in front or front == "?":
            if last.lower().startswith(ASKING):
                return False
            made = front.rpartition(".build()")[2]
            return front == "?" or front.startswith(HANDS_ON) or "uilder" in made
        return front in ("file",) or "()" not in front

    def through(self, unit, site, last, receiver, args, named, labels, result):
        given = (
            args
            if self.passing
            else [
                ({i: t for i, t in v.items() if i[1][0] == "unit"}, s) for v, s in args
            ]
        )
        super().through(unit, site, last, receiver, given, named, labels, result)

    # Tests

    def tested(self, label, depth):
        kind, owner, number, argument, *holds = label
        unit = self.units[owner]
        site = unit.sites[number]
        last = self.last(site)
        if last == "startsWith" and kind == "test":
            if argument == -1 and holds[0]:
                for item in self.solve(unit, self.object(site), depth):
                    if "plain" in item[5]:
                        return FILES
                if self.whole_address(unit, site, depth):
                    return frozenset(("ssrf", "open-redirect"))
            targets = self.targets(unit, site, depth)
            if all(t[0] == "name" for t, _ in targets):
                return NOTHING
        found = super().tested(label, depth)
        if not found and CHECKING.match(self.name_of(unit, site)):
            return CHECKED
        return found

    @staticmethod
    def name_of(unit, site):
        names = [e[2][-1] for e in site.func if e[2]]
        names += [e[1][1].rpartition(".")[2] for e in site.func if e[1][0] == "name"]
        return min(names, default="")

    def whole_address(self, unit, site, depth):
        """startsWith("https://host.example/")"""
        for value, _ in site.args[:1]:
            for item in self.solve(unit, value, depth):
                if item[1][0] == "const" and isinstance(item[1][1], str):
                    if weakness_flow.LEADS.match(item[1][1]):
                        return True
        return False

    # Dangerous calls

    def argument(self, sink, spec, args, named):
        if spec == "this":
            value = self.receiver
            args, spec = [(value, False)], 0
        found = super().argument(sink, spec, args, named)
        if spec == EVERY:
            for value, _ in args:
                for item, trail in value.items():
                    if item[0]:
                        add(found, ((), *item[1:]), trail)
        if sink.rule in ("path-traversal", "ssrf") and isinstance(spec, int):
            value = args[spec][0] if spec < len(args) else {}
            if any(self.is_stream(e) for e in value):
                return {}
        return found

    @staticmethod
    def is_stream(item):
        """The content of a file or a message, not its name."""
        at, base, path, exact, *_ = item
        if at or not exact:
            return False
        if base[0] == "input" and len(base) > 3 and isinstance(base[3], str):
            return base[3].endswith(CONTENT)
        return base[0] == "name" and ".".join((base[1], *path)).endswith(STREAMS)

    def sink(self, unit, site, sinks, args, named):
        if sinks and sinks[0].api == "servlet.Writer" and self.no_page(unit):
            return
        if sinks and sinks[0].rule == "command-injection":
            self.command(unit, site, sinks[0], args)
            return
        super().sink(unit, site, sinks, args, named)

    def command(self, unit, site, sink, args):
        """A program is started with a list of words, or one text that Java splits."""
        words, whole = [], False
        for value, _ in args:
            for item, trail in value.items():
                words.append((item, trail))
                whole = whole or not item[0]
        said = {
            str(i[1][1]).lower().rpartition("/")[2]
            for i, _ in words
            if i[1][0] == "const"
        }
        fronts = {i[4].split(" ")[0].lower().rpartition("/")[2] for i, _ in words}
        shell = bool((said | fronts) & SHELLS)
        place = Step(unit.id[0], site.line, sink.what)
        first = args[0][0] if args else {}
        for item, trail in words:
            program = item in first and not item[4] and item[0] in ((), ("0",))
            if not shell and not program:
                if item[0]:
                    continue  # one word for a fixed program
                if len(args) > 1 and sink.api != "java.Runtime.exec":
                    continue
                if item[4].startswith(UNKNOWN) or item not in first:
                    continue
                one = replace(sink, check=WORDS_QUESTION)
            else:
                one = sink
            self.hit(((), *item[1:]), one, (place, site.column), trail, (place,))

    def no_page(self, unit):
        """Whether the method says that its answer is not a page."""
        said = []
        for site in unit.sites:
            names = {e[2][-1] for e in site.func if e[2]}
            if names & {"setContentType", "setHeader", "addHeader"} and site.args:
                for item in self.solve(unit, site.args[-1][0]):
                    if item[1][0] in ("const", "name"):
                        said.append(str(item[1][1]).lower())
        return any(word in text for text in said for word in QUIET_PAGES)

    def answered(self, unit, site):
        """What the method of a route returns."""
        route = self.handlers.get(unit.id)
        if route is None or not (route.page or route.view):
            return
        kind = unit.result.rpartition(".")[2]
        if kind not in ("String", "CharSequence", "ResponseEntity", "Mono"):
            return
        if kind in ("ResponseEntity", "Mono") and unit.inner[:1] != ("String",):
            return
        for item, trail in self.solve(unit, site.args[0][0]).items():
            if item[0]:
                continue
            sink = ANSWER
            if route.view:
                lead = item[4]
                if not lead.startswith("redirect:"):
                    continue
                item, sink = (*item[:4], lead[9:], item[5]), VIEW
            elif self.no_page(unit):
                continue
            place = Step(unit.id[0], site.line, sink.what)
            self.hit(item, sink, (place, site.column), trail, (place,))

    def hit(self, item, sink, place, trail, steps):
        base = item[1]
        if base[0] == "input":
            source = base[3] if len(base) > 3 and isinstance(base[3], str) else ""
            if sink.rule == "path-traversal" and source.endswith(CONTENT):
                return
            if sink.rule == "open-redirect" and base[1] in ("header", "cookie"):
                return
            if source.endswith(ADDRESS) and sink.rule in ("xss", "open-redirect"):
                return
            if sink.rule == "xss" and base[1] == "file":
                return
            if "checked" in item[5]:
                sink = replace(sink, check=CHECKED_QUESTION)
            elif sink.rule == "path-traversal" and base[1] == "path":
                sink = replace(sink, check=PATH_QUESTION)
            if sink.rule == "xss" and base[1] in ("header", "cookie"):
                sink = replace(sink, check=HEADER_QUESTION)
        super().hit(item, sink, place, trail, steps)


__all__ = ["EVERY", "UNKNOWN", "Flow"]
