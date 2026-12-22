"""Templates of Python web applications: values that are written without escaping.

Jinja and Django escape what stands in {{ x }}. They do not after |safe and where
autoescape is off. The engine puts together what a view hands to a template (rendering)
and what a method of a record gives that a template writes (written).
"""

import re
from collections import defaultdict
from dataclasses import dataclass

from .weakness import Step
from .weakness_rules import TAGS, TEXT, Sink
from .weakness_units import EVERY, NAMES, read

SUFFIXES = (".html", ".htm", ".jinja", ".jinja2", ".j2", ".djhtml", ".jinja.html")
WHAT = "A template writes it into the page without escaping"
HANDED = "It is handed to a template"
SIGNS = re.compile(rb"\|\s*safe\b|autoescape")
TAG = re.compile(r"\{\{(.*?)\}\}|\{%[-+]?\s*(.*?)\s*[-+]?%\}|\{#.*?#\}", re.DOTALL)
SPLIT = re.compile(r"\|(?=(?:[^\"']|\"[^\"]*\"|'[^']*')*$)")
PLACE = re.compile(r"[A-Za-z_]\w*(?:\.\w+|\[(?:\"\w+\"|'\w+'|\d+)\])*(?:\(\))?")
LOOP = re.compile(
    r"for\s+([\w\s,()]+?)\s+in\s+(.+?)(?:\s+(?:if|recursive|reversed)\b.*)?"
)
GIVEN = re.compile(r"(?:set|with)\s+(\w+)\s*=\s*([^\s|]+)")
NAMED = re.compile(r"with\s+([^\s|]+)\s+as\s+(\w+)")
OTHER = re.compile(r"(?:include|extends)\s+[\"']([^\"']+)[\"']")
# Filters that leave the text as it was.
SAME = frozenset(
    "safe default d trim strip replace title upper lower capitalize truncate join string "
    "first last indent default_if_none truncatechars truncatewords cut".split()
)
ANY = frozenset(("object", "obj", "instance", "item", "record"))
MAX_PAGES = 3
MAX_DEEP = 60
MAX_WAY = 5
SINKS = (
    Sink(
        "xss", (0,), WHAT, "template", TEXT, kinds=("query", "field", "input", "body")
    ),
    Sink("xss", (0,), WHAT, "template", TAGS, kinds=("stored",)),
)


@dataclass(slots=True)
class Page:
    marks: tuple  # (line, column, (name, field, ...)) of what is not escaped
    others: tuple  # names of templates that get the same values


def wants(path):
    return path.lower().endswith(SUFFIXES)


def read_page(content):
    """What stands in one template, or None if everything is escaped."""
    text = content.decode("utf-8", "replace")
    others = tuple(dict.fromkeys(OTHER.findall(text)))
    if not SIGNS.search(content):
        return Page((), others) if others else None
    marks, off, scopes, raw = [], [False], [{}], False
    line, start, before = 1, 0, 0
    for found in TAG.finditer(text):
        line += text.count("\n", before, found.start())
        if (last := text.rfind("\n", before, found.start())) >= 0:
            start = last + 1
        before = found.start()
        value, tag = found[1], found[2]
        if tag is not None:
            word = tag.partition(" ")[0]
            if raw:
                raw = word not in ("endraw", "endverbatim")
            elif word in ("raw", "verbatim"):
                raw = True
            else:
                block(tag, word, off, scopes)
        elif value is not None and not raw:
            value = value.strip(" \t\r\n-+")
            for way in unescaped(value, off[-1], scopes):
                marks.append((line, before - start + 1, way))
    return Page(tuple(dict.fromkeys(marks)), others) if marks or others else None


def block(tag, word, off, scopes):
    if word == "autoescape":
        off.append(tag.split()[-1].lower() in ("off", "false"))
    elif word == "endautoescape" and len(off) > 1:
        off.pop()
    elif word == "for" and (loop := LOOP.fullmatch(tag)):
        names = re.findall(r"\w+", loop[1])
        value = SPLIT.split(loop[2])[0].strip()
        pairs = re.fullmatch(r"(.+)\.items(?:\(\))?", value)
        way = placed(pairs[1] if pairs else value, scopes)
        scopes.append(inner(scopes))
        for number, name in enumerate(names):
            if way is None or pairs and number == 0:
                scopes[-1][name] = None
            elif len(names) == 1 or pairs:
                scopes[-1][name] = (*way, EVERY)
            else:
                scopes[-1][name] = (*way, EVERY, str(number))
    elif word in ("endfor", "endwith") and len(scopes) > 1:
        scopes.pop()
    elif word == "with":
        scopes.append(inner(scopes))
        given = [(n, v) for v, n in NAMED.findall(tag)]
        for name, value in given or re.findall(r"(\w+)\s*=\s*([^\s|]+)", tag):
            scopes[-1][name] = placed(value, scopes)
    elif word == "set" and (given := GIVEN.fullmatch(tag)):
        scopes[-1][given[1]] = placed(given[2], scopes)


def inner(scopes):
    """The names inside one more block. No real page goes deeper than this."""
    return dict(scopes[-1]) if len(scopes) < MAX_DEEP else scopes[-1]


def placed(value, scopes):
    """("post", "body") for post.body, with the names that loops gave replaced."""
    if not PLACE.fullmatch(value):
        return None
    first, *rest = re.findall(r"\w+", value)
    if first in scopes[-1]:
        around = scopes[-1][first]
        return None if around is None else (*around, *rest)[:MAX_WAY]
    return (first, *rest)[:MAX_WAY]


def unescaped(value, off, scopes):
    text, *filters = SPLIT.split(value)
    names = {re.match(r"\s*(\w*)", one)[1] for one in filters}
    if "safe" not in names and not off or not names <= SAME:
        return
    if way := placed(text.strip(), scopes):
        yield way


def pages(flow, name):
    """The templates with this name, and those that they include or extend."""
    known, found, waiting = flow.pages, {}, [name]
    while waiting and len(found) < 20:
        name = waiting.pop().lstrip("./")
        fits = [p for p in known if p == name or p.endswith("/" + name)]
        for path in sorted(fits, key=len)[:MAX_PAGES]:
            if path not in found:
                found[path] = known[path]
                waiting += known[path].others
    return found


def rendering(first, context=None, spread=False):
    """render(request, "a.html", {"name": x}) and render_template("a.html", name=x)"""

    def give(flow, unit, site, receiver, args, named):
        if not flow.pages:
            return None
        names, given = [], [*named.items()]
        for number, (value, _) in enumerate(args):
            texts = [e[1][1] for e in value if e[1][0] == "const" and not e[0]]
            if number <= first and not names:
                names = [
                    t for t in texts if isinstance(t, str) and t.endswith(SUFFIXES)
                ]
        for key in ("template_name", "name"):
            for e in named.get(key, ()):
                if e[1][0] == "const" and isinstance(e[1][1], str) and not names:
                    names.append(e[1][1])
        values = {}
        if spread:
            for name, value in given:
                for item, trail in value.items():
                    whole = name == NAMES
                    at = item[0] if whole else (name, *item[0])
                    values[(at, *item[1:])] = trail
        else:
            tables = [value for value, _ in args[1:]]
            tables.append(named.get("context", {}))
            for value in tables:
                values.update(value)
        for name in names[:MAX_PAGES]:
            for path, page in pages(flow, name).items():
                for mark in page.marks:
                    shown(flow, unit, site, values, path, mark)
        return None

    return give


def shown(flow, unit, site, values, path, mark):
    line, column, way = mark
    end, handed = Step(path, line, WHAT), Step(unit.id[0], site.line, HANDED)
    for item, trail in values.items():
        if item[0] and item[0][0] not in (way[0], EVERY):
            continue
        if not item[0] and not (item[3] and item[1][0] in ("input", "param")):
            continue  # only a whole dictionary, such as request.args
        some = frozenset((item,))
        for key in way:
            some = read(some, key)
        for one in some:
            if not one[0]:
                for sink in SINKS:
                    steps = (handed, end)
                    flow.hit(one, sink, (end, column), trail, steps)


def written(flow):
    """{name of a method or property: what it is read from, where some template writes
    it without escaping}, as {"text": {"note"}} for {{ note.text|safe }}"""
    found = defaultdict(set)
    for page in flow.pages.values():
        for mark in page.marks:
            names = [part for part in mark[2] if part != EVERY]
            if len(names) > 1:
                found[names[-1]].add(names[-2].replace("_", "").lower())
    return found


def fits(names, kind):
    """The sinks for a method of the class Note, if note, its_note or object is what a
    template reads it from. An object can be of any class, so that is only asked about."""
    kind = kind.lower()
    for name in names - ANY:
        short, long = sorted((name, kind), key=len)
        if len(short) > 2 and (long.endswith(short) or long.startswith(short)):
            return SINKS
    return () if names.isdisjoint(ANY) else SINKS[1:]


RENDERS = {
    "flask.render_template": rendering(0, spread=True),
    "quart.render_template": rendering(0, spread=True),
    "django.shortcuts.render": rendering(1),
    "django.template.loader.render_to_string": rendering(0),
    "django.template.response.TemplateResponse": rendering(1),
    **{
        f"{m}.templating.Jinja2Templates().TemplateResponse": rendering(1)
        for m in ("fastapi", "starlette")
    },
}
