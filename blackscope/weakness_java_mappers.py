"""Database commands of MyBatis, which stand in annotations or in files beside the code.

#{name} hands a value over apart from the command. ${name} writes it into the text, so
the parameter of that name is as dangerous as an argument of Statement.execute.
"""

import re

from .weakness_units import EVERY, entry

SUFFIX = ".xml"
MAX_HOLES = 400
MAX_PARTS = 400  # that one command includes, also through others
MARKS = frozenset(("Select", "Update", "Insert", "Delete"))
MAPPER = re.compile(
    r"<mapper\b[^<>]{0,400}?\bnamespace\s*=\s*[\"']([\w.$]{1,300})[\"']"
)
PART = re.compile(
    r"<(?P<end>/?)(?P<kind>select|insert|update|delete|sql|foreach|include|property)\b"
    r"(?P<rest>(?:[^<>\"']|\"[^<\"]*\"|'[^<']*')*+)>|\$\{(?P<hole>[^{}]{1,200})\}|"
    # What stands in these tags is asked, and does not become part of the command.
    r"</?(?:if|when|choose|otherwise|trim|where|set|bind|selectKey)\b"
    r"(?:[^<>\"']|\"[^<\"]*\"|'[^<']*')*+>"
)
GIVEN = re.compile(r"\b(id|refid|item|collection|name)\s*=\s*[\"']([\w.$]{1,200})[\"']")
NAME = re.compile(r"\s*([A-Za-z_]\w*(?:\.\w+)*)\s*(?:,.*)?")
COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.DOTALL)
# What the generator of MyBatis and MyBatis-Plus fill in by themselves.
OWN = ("criterion.", "ew.", "example.ored", "param2.ew")


def blank(match):
    return re.sub(r"[^\n]", " ", match[0])


def wants(path, head):
    return path.lower().endswith(SUFFIX) and b"<mapper" in head


def read(content):
    """(name of the interface, {name of the method: ((name with dots, line), ...)})."""
    text = COMMENT.sub(blank, content.decode("utf-8", "replace"))
    first = MAPPER.search(text)
    if first is None or "${" not in text:
        return None
    found, uses, now, around, count = {}, {}, None, [], 0
    line, before, fixed = 1, 0, set()
    for part in PART.finditer(text, first.end()):
        line += text.count("\n", before, part.start())
        before = part.start()
        if part["hole"]:
            name = NAME.fullmatch(part["hole"])
            if now and name and count < MAX_HOLES and not name[1].startswith(OWN):
                front, dot, rest = name[1].partition(".")
                for item, collection in reversed(around):
                    if front == item:
                        front = f"{collection}.{EVERY}"
                        break
                found[now].append((front + dot + rest, line))
                count += 1
            continue
        if not part["kind"]:
            continue
        given = dict(GIVEN.findall(part["rest"]))
        kind, closed = part["kind"], part["rest"].endswith("/")
        if kind == "include":
            if now and "refid" in given:
                fixed = set()
                used = given["refid"].rpartition(".")[2], fixed
                uses.setdefault(now, []).append(used)
        elif kind == "property":
            # The file itself says what stands for this name in the part.
            fixed.add(given.get("name"))
        elif kind == "foreach":
            if part["end"]:
                del around[-1:]
            elif not closed:
                around.append((given.get("item", ""), given.get("collection", "")))
        elif part["end"]:
            now, around = None, []
        elif "id" in given and not closed:
            now, around = given["id"], []
            found.setdefault(now, [])
    own = {name: tuple(some) for name, some in found.items()}
    for name in [*uses]:
        # The same part can be included again with other values for its places.
        seen, waiting = {(name, frozenset())}, [(name, frozenset())]
        while waiting:
            part, known = waiting.pop()
            for other, given in uses.get(part, ())[:MAX_PARTS]:
                hidden = known | given
                if (other, hidden) in seen or len(seen) > MAX_PARTS:
                    continue
                seen.add((other, hidden))
                waiting.append((other, hidden))
                found[name] += [
                    hole
                    for hole in own.get(other, ())
                    if hole[0].partition(".")[0] not in hidden
                ]
    holes = {name: tuple(some) for name, some in found.items() if some}
    return (first[1], holes) if holes else None


def of_marks(unit):
    """The same for @Select("...") above a method."""
    for name, values in unit.notes:
        if name.rpartition(".")[2] not in MARKS:
            continue
        for text in values.get("value", ()):
            for hole in re.findall(r"\$\{([^{}]{1,200})\}", str(text)):
                found = NAME.fullmatch(hole)
                if found and not found[1].startswith(OWN):
                    yield found[1], unit.line


def holes(space, mappers):
    """{unit: [(entry of its parameter, path of the file, line)]}"""
    found = {}
    for path, facts in space.files.items():
        for unit in facts.units:
            if unit.open and unit.notes and unit.owner:
                for name, line in of_marks(unit):
                    for item in chosen(unit, name):
                        found.setdefault(unit.id, []).append((item, path, line))
    for path, (interface, methods) in sorted(mappers.items()):
        target = space.full(interface)
        shape = space.shape((target.path, target.name)) if target.path else None
        if shape is None:
            continue
        units = space.files[target.path].units
        for method, some in methods.items():
            for number in shape.methods.get(method, ()):
                for name, line in some:
                    for item in chosen(units[number], name):
                        row = item, path, line
                        found.setdefault(units[number].id, []).append(row)
    return found


def chosen(unit, name):
    """The parameter, or a field of it, that a name in a command means."""
    first, _, rest = name.partition(".")
    rest = tuple(rest.split(".")) if rest else ()
    start = unit.owner is not None
    for number, param in enumerate(unit.params[start:], start):
        said = [
            text
            for mark, values in unit.given.get(param, ())
            if mark.rpartition(".")[2] == "Param"
            for text in values.get("value", ())
        ]
        if first in (*said, param, f"param{number - start + 1}"):
            yield entry(("param", unit.id, number), rest)
            return
    if len(unit.params) == start + 1:
        kind = unit.types.get(start, ("",))[0].rpartition(".")[2]
        whole = kind in ("String", "Object") or first in ("_parameter", "value")
        path = () if whole else tuple(name.split("."))
        yield entry(("param", unit.id, start), path)
