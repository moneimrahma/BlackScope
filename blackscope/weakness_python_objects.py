"""Views, forms and records: what Python frameworks put into classes of a project.

A framework calls the methods of a view, fills the fields of a form and makes records
from rows of a database. None of that stands in a call of the project, so the engine
asks here what such an object has (member), what the parameters of such a method are
(starts) and what a call gives that finds records (OBJECTS).
"""

import re

from .weakness_python import chained, typed
from .weakness_python_calls import REDIRECTED, SENT_FILE, SHOWN
from .weakness_python_files import TOOL, tools
from .weakness_rules import Source
from .weakness_templates import fits
from .weakness_templates import written as written_by_templates
from .weakness_units import EVERY, NAMES, NOTHING, constants, entry, put, read

SEGMENT = frozenset(("segment",))  # no slash, but it can be two dots
ANSWER = "Input: part of the address of the request"
VERBS = frozenset("get post put patch delete head options".split())
ACTIONS = VERBS | set("list create retrieve update partial_update destroy".split())
ROUTERS = frozenset(
    "path re_path url route add_url_rule add_resource Route WebSocketRoute add_route "
    "add_websocket_route add_api_route add_get add_post add_put add_patch add_delete "
    "add_view get post put patch delete view".split()
)
# <int:number>, <name>, (?P<name>[0-9]+) and {name:path}
MARKED = re.compile(r"(?<!\?P)<(?:([a-z]\w*)(?:\([^)]*\))?:)?(\w+)>")
GROUPED = re.compile(r"\(\?P<(\w+)>((?:[^()\\\[]|\\.|\[(?:[^\]\\]|\\.)*\])*)\)")
BRACED = re.compile(r"\{(\w+)(?::([^{}]*))?\}")
NUMBERS = frozenset(("int", "float", "uuid", "UUID", "any"))
DIGITS = re.compile(r"(?:(?:\\d|\[0-9\]|\[\\d\])(?:[+*]|\{[\d,]+\})?)+")
PLACE = re.compile(r"\.[*+]|\[[^\]^]*/[^\]]*\]|\[\^[^/\]]*\]")

DJANGO = "django", "rest_framework"
SERVERS = frozenset(
    "flask quart django rest_framework fastapi starlette aiohttp tornado bottle".split()
)
SHARED = "flask.views.", "flask_restful.", "flask_restx.", "tornado.", "starlette."
VIEWS = "django.views.", "rest_framework.", "django.contrib."
MANAGERS = re.compile(r"objects$|^(?:query|_default_manager|_base_manager)$")
# Fields of forms, serializers and models by the last part of their names.
IN_MEMORY = ("name", "io.BytesIO"), ("name", "io.StringIO")
MAX_STREAMS = 200  # calls and names that are followed to find where a stream is made
TEXTS = frozenset(
    "CharField TextField URLField RegexField JSONField DictField ListField HStoreField "
    "StringField TextAreaField HiddenField Field String Str Url Raw Dict List "
    "RichTextField MarkdownField HTMLField RichTextUploadingField "
    "Text Unicode UnicodeText VARCHAR TEXT JSON JSONB AutoString CITEXT".split()
)
FILES = frozenset(("FileField", "ImageField", "FilePathField", "MultipleFileField"))
# str is a type, and the others make a column whose type stands elsewhere.
MAKES = frozenset(("Column", "mapped_column", "relationship", "ForeignKey"))
RELATED = frozenset(("ForeignKey", "OneToOneField", "ParentalKey", "relationship"))
CLIENTS = "requests.", "httpx.", "aiohttp."
FORMS = "django.forms.", "rest_framework.", "wtforms.", "flask_wtf."
RECORDS = re.compile(
    r"^django\.db\.models\.|^django\.contrib\.auth\.models\.|^~alchemy\.Model$|"
    r"\.declarative_base\(\)$|\.DeclarativeBase$|^sqlmodel\.SQLModel$|^peewee\.Model$|"
    r"^tortoise\.models\.Model$|^mongoengine\.|\.models\.\w+$"
)


# Addresses


def places(flow):
    """{name of a parameter: labels}, from every address that is written somewhere."""
    kinds = {}
    for _, site in routers(flow):
        for value, _ in site.args:
            for text in constants(value):
                if isinstance(text, str):
                    for name, kind in marked(text):
                        kinds.setdefault(name, set()).add(kind)
    return {
        name: frozenset(("*",))
        if found == {"number"}
        else SEGMENT
        if "path" not in found
        else NOTHING
        for name, found in kinds.items()
    }


def marked(text):
    for kind, name in MARKED.findall(text):
        yield (
            name,
            "number" if kind in NUMBERS else "path" if kind == "path" else "part",
        )
    for name, pattern in GROUPED.findall(text):
        kind = "path" if PLACE.search(pattern) else "part"
        yield name, "number" if DIGITS.fullmatch(pattern) else kind
    for name, kind in BRACED.findall(text) if text.startswith("/") else ():
        number = kind in NUMBERS or DIGITS.fullmatch(kind)
        path = kind == "path" or PLACE.search(kind)
        yield name, "number" if number else "path" if path else "part"


def python(flow):
    for path, facts in flow.files.items():
        if facts.language == "python":
            yield path, facts


def routers(flow):
    """(unit, call) for calls that may tie an address to a function."""
    for _, facts in python(flow):
        for unit in facts.units:
            for site in unit.sites:
                if last(site) in ROUTERS and site.kind == "call":
                    yield unit, site


def last(site):
    if site.name:
        return site.name
    for _, base, path, *_ in site.func:
        if path or base[0] == "name":
            return path[-1] if path else base[1].rpartition(".")[2]
    return ""


def views(flow):
    """Units that stand beside an address in a call, such as path("a/", views.a)."""
    found = {}
    for unit, site in routers(flow):
        values = [value for value, _ in site.args[1:]] + [*site.named.values()]
        for value in values:
            for target in named_units(flow, unit, value, 0):
                found[target] = None
    return found


def named_units(flow, unit, value, depth):
    for e in value:
        if e[1][0] == "call" and depth < 3 and not e[2]:
            maker = flow.units[e[1][1]]
            for inner, _ in maker.sites[e[1][2]].args:  # login_required(view)
                yield from named_units(flow, maker, inner, depth + 1)
        elif e[1][0] in ("name", "unit"):
            for one in flow.solve(unit, (e,)):
                if one[1][0] == "unit" and not one[2]:
                    yield one[1][1]


def imported(flow, path):
    """The first part of the name of each library that a file imports."""
    known = flow.notes.setdefault("imported", {})
    if path not in known:
        module = flow.project.names.modules.get(path)
        sources = module.imported.values() if module else ()
        known[path] = {source.partition(".")[0] for source, _ in sources}
    return known[path]


# Parameters


def starts(flow):
    """{(unit, number of the parameter): Source, or the short name of an object}"""
    flow.notes["places"] = labels = places(flow)
    flow.notes["settled"] = {
        f"~view.kwargs.{name}": some for name, some in labels.items() if some
    }
    found, tied = {}, views(flow)
    for path, facts in python(flow):
        libraries = imported(flow, path)
        if libraries & {"click", "typer", "argparse"} and not libraries & SERVERS:
            for unit in facts.units:  # whoever starts it chooses the values
                flow.harmless |= {(unit.id, n) for n in range(len(unit.params))}
        for unit in facts.units[1:]:
            for number, start in parameters(flow, unit, libraries, unit.id in tied):
                found[unit.id, number] = start
        shown = written_by_templates(flow) if flow.pages else ()
        for unit in facts.units:
            name = unit.name.rpartition(".")[2]
            if unit.owner and name in shown:
                if sinks := fits(shown[name], unit.owner[1]):
                    flow.inserted[unit.id] = sinks
            for one in tools(flow, unit):
                for number in range(len(flow.units[one].params)):
                    if number != flow.units[one].more:
                        found.setdefault((one, number), TOOL)
    flow.memo.clear()
    flow.tests.clear()
    flow.sets.clear()
    flow.variables.clear()
    flow.made_of.clear()
    return found


def parameters(flow, unit, libraries, tied):
    first = 1 if unit.owner else 0
    params = unit.params[first:]
    if not params:
        return
    if unit.owner:
        yield from method(flow, unit, libraries)
        return
    kind = request(libraries) if params[0] in ("request", "req") else None
    if kind and not unit.types.get(0):
        if kind != "django.request" or "django" not in libraries:
            yield 0, kind
        if tied or kind == "sanic.request" and unit.decorators:
            yield from rest(flow, unit, 1)
    elif tied and libraries & {"flask", "quart", "bottle"}:
        yield from rest(flow, unit, 0)


def request(libraries):
    """What a parameter called request is in a file that imports these."""
    for library, kind in (
        *((name, "django.request") for name in DJANGO),
        *(("aiohttp", "aiohttp.request"), ("sanic", "sanic.request")),
        *((name, "starlette.request") for name in ("starlette", "fastapi")),
    ):
        if library in libraries:
            return kind
    return None


def rest(flow, unit, first, sure=False):
    """The parameters that an address gives a view."""
    for number in range(first, len(unit.params)):
        name = unit.params[number]
        flow.harmless.add((unit.id, number))
        kinds = unit.types.get(number, ())
        if kinds and all(flow.plain(unit, kind, flow.language(unit)) for kind in kinds):
            continue
        if name in ("args", "kwargs"):
            yield number, f"~view.{name}"
            continue
        clean = flow.notes["places"].get(name)
        if clean is None and not sure:
            continue  # a decorator gives it
        clean = SEGMENT if clean is None else clean
        if "*" not in clean:
            yield number, Source(ANSWER, "query", clean)


def method(flow, unit, libraries):
    """The parameters of a method that a framework calls."""
    name, params = unit.name.rpartition(".")[2], unit.params
    bases = flow.libraries(unit.owner)
    actions = any(
        "action" in (e[1][1] if e[1][0] == "name" else called(flow, e))
        for mark in unit.decorators
        for e in mark
        if e[1][0] in ("name", "call")
    )
    if name in ("get_redirect_url", "get_success_url"):
        flow.views[unit.id] = (REDIRECTED,)
    if len(params) < 2:
        return
    if params[1] == "request" and libraries & {*DJANGO}:
        if "django" not in libraries:
            yield 1, "django.request"
        if name in ACTIONS or actions:
            yield from rest(flow, unit, 2)
    elif name in ("form_valid", "form_invalid") and params[1] == "form":
        yield 1, "~form"
    elif any(base.startswith("rest_framework.") for base in bases):
        if name in ("create", "update", "validate") and params[-1] != "instance":
            yield len(params) - 1, "~form.cleaned_data"
    elif name not in VERBS:
        return
    elif any(base.startswith("starlette.endpoints.") for base in bases):
        yield 1, "starlette.request"
    elif any(
        base.startswith(("flask.views.", "flask_restful.", "flask_restx.", "tornado."))
        for base in bases
    ):
        yield from rest(
            flow, unit, 1, any(base.startswith("tornado.") for base in bases)
        )
        if any(base.startswith("flask.views.") for base in bases):
            flow.views[unit.id] = SHOWN


def called(flow, e):
    """The last part of the name of the function whose result this is."""
    return last(flow.units[e[1][1]].sites[e[1][2]])


def apart(flow, kind):
    """A framework makes one view for each request, so its methods share the fields."""
    if any(base.startswith((*VIEWS, *SHARED)) for base in flow.libraries(kind)):
        return False
    return flow.method(kind, "__init__") not in flow.dependencies


def in_memory(flow, unit, value):
    """Whether each thing that this can be is a stream, made here or by a function of
    the project."""
    left, seen, found = [value], set(), False
    while left:
        value = left.pop()
        if not value or len(seen) > MAX_STREAMS:
            return False
        for at, base, path, *_ in value:
            if base == ("const", None):
                continue
            if at or path or base[0] not in ("call", "var"):
                return False
            if base in seen:
                continue
            seen.add(base)
            owner = flow.units[base[1]]
            if base[0] == "var":
                left.append(owner.vars.get(base[2]))
                continue
            targets = flow.targets(owner, owner.sites[base[2]])
            if not targets:
                return False
            for target, _ in targets:
                if target[0] == "unit":
                    left.append(flow.units[target[1]].returns)
                elif target in IN_MEMORY:
                    found = True
                else:
                    return False
    return found


def excused(flow, unit, site, sink):
    """send_file(BytesIO(data)) opens no file, and record.save() and
    record.save(**fields) keep no uploaded one."""
    if sink.api == "flask.send_file":
        given = [value for value, _ in site.args[:1]]
        given += [site.named[name] for name in SENT_FILE if name in site.named]
        return bool(given) and all(in_memory(flow, unit, value) for value in given)
    if sink.api != "file.save":
        return False
    if any(spread for _, spread in site.args[:1]) or NAMES in site.named:
        return True
    if any(e[1] == ("name", "super()") for e in flow.solve(unit, flow.object(site))):
        return True
    return any(
        e[1][0] in ("new", "class") and not e[0]
        for e in flow.solve(unit, flow.object(site))
    )


def settles(flow, unit, name):
    return flow.notes.get("settled", {}).get(name, frozenset())


# Fields


def columns(flow, kind, depth=0):
    """{name of a field: "text", "file", "plain" or a class (path, name)}"""
    known = flow.notes.setdefault("columns", {})
    if kind in known or depth > 8:
        return known.get(kind, {})
    found = known[kind] = {}
    facts = flow.files.get(kind[0])
    own = facts.classes.get(kind[1]) if facts else None
    if own is None:
        return found
    for base in own.bases:
        target = flow.project.resolve(kind[0], base)
        if target and target.path:
            found.update(columns(flow, (target.path, target.name), depth + 1))
    if any(b.startswith("sqlmodel.") for b in flow.libraries(kind)):
        for name, kinds in own.types.items():
            found[name] = "text" if "str" in kinds else "plain"
    for name, unit, value in written(flow).get(kind, ()):
        some = column(flow, unit, value, own.types.get(name, ()))
        if some:
            found[name] = some
    return found


def written(flow):
    """{class: [(name, unit, value)]} for what stands in the body of a class."""
    if "written" not in flow.notes:
        found = flow.notes["written"] = {}
        for _, facts in python(flow):
            for unit in facts.units:
                for target, path, value in unit.effects:
                    if len(path) == 1 and len(target) == 1:
                        at, base, inner, *_ = target[0]
                        if base[0] == "class" and not at and not inner:
                            row = path[0], unit, value
                            found.setdefault(base[1:], []).append(row)
    return flow.notes["written"]


def column(flow, unit, value, types):
    for e in value:
        if e[1][0] != "call" or e[0] or e[2]:
            continue
        maker = flow.units[e[1][1]]
        site = maker.sites[e[1][2]]
        name = last(site)
        if name in RELATED:
            return next(related(flow, maker, site), "plain")
        if "choices" in site.named:
            return "plain"
        if name in ("Column", "mapped_column"):
            named = [n for some, _ in site.args[:2] for n in words(flow, maker, some)]
            if not named:
                return "text" if "str" in types else "plain"
            return "text" if TEXTS.intersection(named) else "plain"
        if name in FILES:
            return "file"
        if name in TEXTS:
            return "text"
        if name.endswith("Field") or name[:1].isupper():
            return "plain"
    return None


def words(flow, unit, value):
    """The last parts of the names in a value, also of what it calls."""
    for e in value:
        if e[2]:
            yield e[2][-1]
        elif e[1][0] == "call":
            yield called(flow, e)
        elif e[1][0] == "name":
            yield e[1][1].rpartition(".")[2]


def related(flow, unit, site):
    """The class of the records that a foreign key leads to."""
    values = [value for value, _ in site.args[:1]] + [
        site.named[name] for name in ("to",) if name in site.named
    ]
    for value in values:
        for text in constants(value):
            if isinstance(text, str):
                target = flow.resolve(unit, text.rpartition(".")[2])
                if target and target.path:
                    yield target.path, target.name
        for e in value:
            if e[1][0] in ("name", "class"):
                for one in flow.solve(unit, (e,)):
                    if one[1][0] == "class" and not one[2]:
                        yield one[1][1:]


def recorded(flow, kind):
    """Whether objects of this class are records of a database."""
    known = flow.notes.setdefault("recorded", {})
    if kind not in known:
        found = any(RECORDS.search(base) for base in flow.libraries(kind))
        if kind not in flow.ancestry:
            return found  # what it is based on is not known yet
        known[kind] = found
    return known[kind]


# What an object has


def member(flow, unit, kind, path):
    """Entries for path in an object of a class of the project, or None."""
    if path[0] == EVERY:  # an entry of Page.objects.all()[:10]
        return [entry(("new", *kind), path[1:])] if recorded(flow, kind) else None
    if recorded(flow, kind):
        return record(flow, unit, kind, path)
    bases = flow.libraries(kind)
    if any(base.startswith(FORMS) for base in bases) or "arshmallow" in str(bases):
        if path[0] in ("cleaned_data", "validated_data", "initial_data"):
            return behind(sent(flow, unit, kind), path[1:])
        if path[1:] == ("data",) and columns(flow, kind).get(path[0]) == "text":
            return [flow.arrival(flow.language(unit), "~form.text", unit)]
    if path[0] == "object" and (model := held(flow, kind, "model")):
        return [entry(("new", *one), path[1:]) for one in model]
    rules, found = flow.language(unit), []
    facts = flow.files.get(kind[0])
    own = facts and facts.classes.get(kind[1])
    for base in bases:
        if own and own.methods and base.startswith(CLIENTS):
            continue  # a client of the project can check addresses itself
        full = flow.named(rules, base + "()", path)
        if not full.startswith(base + "()") or known(rules, full):
            found.append(flow.arrival(rules, full, unit))
    if found:
        return found
    if path[0] in ("request", "kwargs") and imported(flow, kind[0]) & {*DJANGO}:
        name = "django.request" if path[0] == "request" else "~view.kwargs"
        return [flow.arrival(rules, flow.named(rules, name, path[1:]), unit)]
    return None


def known(rules, name):
    """Whether the rules say anything about this name."""
    if name in rules.sinks or name in rules.special or name in rules.kinds:
        return True
    if name + "()" in rules.sources or name + "()" in rules.kinds:
        return True
    while name:
        if name in rules.sources:
            return True
        name = name.rpartition(".")[0]
    return False


def behind(value, path):
    for key in path:
        value = read(value, key)
    return value


def record(flow, unit, kind, path):
    """A field of a record. A text in it was stored before."""
    column = columns(flow, kind).get(path[0])
    if column is None:
        return None
    if isinstance(column, tuple):
        return [entry(("new", *column), path[1:])]
    if column != "text":
        return []
    known = flow.language(unit).sources["~record.text"]
    subject = f"{kind[1]}.{path[0]}"
    base = "input", known.kind, known.what, "~record.text", subject
    return [entry(base, clean=known.clean)]


def sent(flow, unit, kind):
    """What a visitor sent in a form, without the fields that hold no text."""
    value = frozenset((flow.arrival(flow.language(unit), "~form.text", unit),))
    for name, column in columns(flow, kind).items():
        if column != "text":
            value = put(value, name, NOTHING)
    return value


def held(flow, kind, name):
    """Classes that a field of a class holds, such as model = Page."""
    found = []
    for item in flow.fields.get((*kind, name), {}):
        if item[1][0] == "class" and not item[0] and not item[2]:
            found.append(item[1][1:])
        elif item[1][0] == "new" and item[0] == (EVERY,):
            found.append(item[1][1:])
    return found


# Calls that find records


def rows(flow, unit, site, receiver):
    """The classes of the records that a call is about."""
    found = {}
    for e in (*flow.solve(unit, flow.object(site)), *([receiver] if receiver else [])):
        at, base, path, exact, *_ = e
        if base[0] == "class" and path and MANAGERS.search(path[0]):
            if recorded(flow, base[1:]):
                found[base[1:]] = None
        elif base[0] == "new" and at == (EVERY,) and recorded(flow, base[1:]):
            found[base[1:]] = None
    return [*found]


def models(flow, value):
    """The classes of records that stand in an argument, as in query(Page)."""
    for at, base, path, *_ in value:
        if base[0] == "class" and not path and recorded(flow, base[1:]):
            yield base[1:]
        elif base[0] == "new" and at == (EVERY,) and recorded(flow, base[1:]):
            yield base[1:]


def many(kinds):
    return {entry(("new", *kind), at=(EVERY,)): () for kind in kinds}


def one(kinds):
    return {entry(("new", *kind)): () for kind in kinds}


def narrowed(flow, unit, site, receiver, args, named):
    """Page.objects.filter(...): still records of the same class."""
    kinds = rows(flow, unit, site, receiver)
    return many(kinds) if kinds else None


def kin(flow, unit, site, receiver, args, named):
    """page.descendants(): records of the same class in the libraries for trees"""
    kinds = rows(flow, unit, site, receiver)
    for e in flow.solve(unit, flow.object(site)):
        if e[1][0] == "new" and not e[0] and not e[2] and recorded(flow, e[1][1:]):
            kinds.append(e[1][1:])
    return many(kinds) if kinds else None


def attached(flow, unit, site, receiver, args, named):
    """Page.query.join(Author), and ", ".join(names)"""
    found = narrowed(flow, unit, site, receiver, args, named)
    return found or chained(flow, unit, site, receiver, args, named)


def single(flow, unit, site, receiver, args, named):
    """Page.objects.first()"""
    kinds = rows(flow, unit, site, receiver)
    return one(kinds) if kinds else None


def paired(flow, unit, site, receiver, args, named):
    """page, created = Page.objects.get_or_create(...)"""
    kinds = rows(flow, unit, site, receiver)
    return {entry(("new", *k), at=("0",)): () for k in kinds} if kinds else None


def fetched(flow, unit, site, receiver, args, named):
    """session.get(Page, 1), Page.objects.get(id=1) and request.args.get("a")"""
    kinds = rows(flow, unit, site, receiver)
    kinds = kinds or (models(flow, args[0][0]) if len(args) > 1 else ())
    if picked := one(kinds) or chosen(flow, unit, site, args):
        return picked
    return typed(flow, unit, site, receiver, args, named)


def chosen(flow, unit, site, args):
    """TOOLS.get(name, usual) gives one of the functions or classes in a table, or what
    else stands there."""
    keys = constants(args[0][0]) if args else ()
    key = str(next(iter(keys))) if len(keys) == 1 else EVERY
    found = flow.inside(flow.solve(unit, flow.object(site)), key)
    if not any(e[1][0] in ("unit", "class") and not e[2] for e in found):
        return {}
    return {**found, **args[1][0]} if len(args) > 1 else found


def asked(name=None):
    """session.query(Page), select(Page) and session.scalars(select(Page))"""

    def give(flow, unit, site, receiver, args, named):
        found = many(kind for value, _ in args for kind in models(flow, value))
        if found and name:
            found[entry(("name", name + "()"))] = ()
        return found or None

    return give


def certain(flow, unit, site, receiver, args, named):
    """get_object_or_404(Page, ...)"""
    value = args[0][0] if args else {}
    return one([*models(flow, value)]) or None


def of_view(field, make):
    """self.get_object() in a view with model = Page"""

    def give(flow, unit, site, receiver, args, named):
        for e in flow.solve(unit, flow.object(site)):
            if e[1][0] == "new" and not e[0] and not e[2]:
                kinds = [k for name in field for k in held(flow, e[1][1:], name)]
                if kinds:
                    return make(kinds)
        return None

    return give


def loaded(flow, unit, site, receiver, args, named):
    """PageSchema().load(request.json)"""
    for e in flow.solve(unit, flow.object(site)):
        if e[1][0] == "new" and not e[0] and not e[2]:
            if "arshmallow" in str(flow.libraries(e[1][1:])):
                return dict.fromkeys(sent(flow, unit, e[1][1:]), ())
    return None


OBJECTS = {
    **{
        f"*.{name}": narrowed
        for name in (
            *("filter", "exclude", "all", "order_by", "select_related", "distinct"),
            *("prefetch_related", "annotate", "only", "defer", "iterator", "using"),
            *("filter_by", "where", "limit", "offset", "options", "scalars"),
            *("outerjoin", "select_for_update", "with_for_update", "unique", "reverse"),
            "with_tree_fields",
        )
    },
    **{
        f"*.{name}": kin
        for word in ("ancestors", "descendants", "children", "siblings", "family")
        for name in (word, f"get_{word}")
    },
    **{
        f"*.{name}": single
        for name in (
            *("first", "last", "latest", "earliest", "one", "one_or_none", "scalar"),
            *("scalar_one", "scalar_one_or_none", "first_or_404", "get_or_404", "aget"),
            *("afirst", "alast", "one_or_404", "create", "acreate"),
        )
    },
    "*.join": attached,
    "*.get_or_create": paired,
    "*.update_or_create": paired,
    "*.get": fetched,
    **{f"{n}.select": asked(f"{n}.select") for n in ("sqlalchemy", "sqlmodel")},
    "sqlalchemy.future.select": asked("sqlalchemy.select"),
    "*.query": asked("~alchemy.query"),
    **{f"~alchemy.{n}": asked(f"~alchemy.{n}") for n in ("execute", "scalars", "exec")},
    "~alchemy.query": asked("~alchemy.query"),
    **{
        f"django.shortcuts.{name}": certain
        for name in ("get_object_or_404", "aget_object_or_404")
    },
    "*.get_object": of_view(("model", "queryset"), one),
    "*.get_queryset": of_view(("model", "queryset"), many),
    "*.get_serializer": of_view(("serializer_class",), one),
    "*.get_form": of_view(("form_class",), one),
    "*.load": loaded,
    "*.loads": loaded,
}
