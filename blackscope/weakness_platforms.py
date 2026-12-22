"""Rules for the settings of hosts: fly.toml, render.yaml, app.yaml, and for nginx."""

import re

from .weakness_containers import DATABASE_PORTS
from .weakness_spots import (
    CHECK,
    FOUND,
    Spot,
    development_server,
    real_value,
    secret_name,
    switched,
)
from .weakness_yaml import Map, Scalar, items, pairs, text

SECTION = re.compile(r"\s*\[{1,2}\s*([^\[\]]+?)\s*\]{1,2}\s*(?:#.*)?")
SETTING = re.compile(
    r"\s*(?P<key>[\w.-]+|\"[^\"]*\"|'[^']*')\s*=\s*"
    r"(?P<value>\"(?:[^\"\\]|\\.)*+\"|'[^']*'|[^#\s]+)"
)
HOSTED = {"render.yaml", "render.yml", "app.yaml", "app.yml"}
START = ("startCommand", "dockerCommand", "entrypoint", "run_command")
VARIABLES = ("envVars", "envs", "env_variables", "env")


def variable(name, value, place, dev=False):
    """The result for one variable that a settings file sets, or None."""
    kind = switched(name, value)
    if kind == "certificate-check-off":
        return Spot(kind, *place, FOUND, "wrong-answer")
    if kind:
        return None if dev else Spot(kind, *place, FOUND, "shows-internals")
    if secret_name(name) and real_value(value):
        return Spot("secret-in-settings", *place, FOUND, "code-readers")
    return None


def fly(source):
    """fly.toml. Services without handlers give their port to everyone as it is."""
    spots, section = [], ""
    for row, line in enumerate(source.split("\n"), 1):
        if match := SECTION.fullmatch(line):
            section = match[1]
            continue
        match = SETTING.match(line)
        if not match:
            continue
        name = match["key"].strip("\"'")
        value = match["value"].strip("\"'")
        place = row, match.start("key") + 1
        if section in ("env", "build.args"):
            spots.append(variable(name, value, place))
        elif section == "processes" or name == "release_command":
            if section == "processes" and development_server(value):
                spots.append(Spot("debug-server", *place, CHECK, "shows-internals"))
        elif section == "services" and name == "internal_port":
            if value.isdigit() and len(value) < 6 and int(value) in DATABASE_PORTS:
                spots.append(Spot("database-port-open", *place, FOUND, "one-lock"))
        elif name == "force_https" and value == "false":
            spots.append(Spot("https-not-forced", *place, FOUND, "wrong-answer"))
    return [spot for spot in spots if spot], True


def hosted(document):
    """render.yaml and the app.yaml of App Engine or DigitalOcean."""
    spots, waiting = [], [(document, "")]
    count = 0
    while waiting and count < 100_000:
        node, name = waiting.pop()
        count += 1
        if name in VARIABLES:
            spots += _variables(node)
        elif isinstance(node, Map):
            if name == "databases":
                spots += _allowed(node)
            for key, value in node.items:
                if key.text in START and isinstance(value, Scalar):
                    if development_server(value.text):
                        place = key.line, key.column
                        spots.append(
                            Spot("debug-server", *place, CHECK, "shows-internals")
                        )
                waiting.append((value, key.text))
        else:
            waiting += ((entry, name) for entry in items(node))
    return [spot for spot in spots if spot]


def _variables(node):
    for key, value in pairs(node):
        yield variable(key.text, text(value), (key.line, key.column))
    for entry in items(node):
        if isinstance(entry, Map):
            name = text(entry.get("key")) or text(entry.get("name"))
            value = entry.get("value")
            if isinstance(value, Scalar):
                yield variable(name, value.text, (value.line, value.column))


def _allowed(node):
    for entry in items(node.get("ipAllowList")):
        source = entry.get("source") if isinstance(entry, Map) else None
        if text(source) in ("0.0.0.0/0", "::/0"):
            place = source.line, source.column
            yield Spot("database-port-open", *place, FOUND, "one-lock")


WORD = re.compile(
    r"\s+|#[^\n]*|(?P<word>\"(?:[^\"\\]|\\[\s\S])*+\"|'(?:[^'\\]|\\[\s\S])*+'|"
    r"[^\s;{}\"'#][^\s;{}]*|[\"'])|(?P<mark>[;{}])"
)


def nginx(source):
    """Headers that let every site read answers made for a signed-in visitor."""
    starts = [m.end() for m in re.finditer("\n", source)]
    row, spots, words, first = 0, [], [], 0
    blocks = [({}, "")]
    for match in WORD.finditer(source):
        if match["word"]:
            if not words:
                first = match.start()
            words.append(match["word"].strip("\"'"))
            continue
        if not match["mark"]:
            continue
        if match["mark"] == ";" and words[:1] == ["add_header"] and len(words) > 2:
            while row < len(starts) and starts[row] <= first:
                row += 1
            column = first - (starts[row - 1] if row else 0) + 1
            blocks[-1][0][words[1].lower()] = words[2], (row + 1, column)
        elif match["mark"] == "{":
            blocks.append(({}, words[0] if words else ""))
        elif match["mark"] == "}" and len(blocks) > 1:
            spots.append(_reflected(*blocks.pop()))
        words = []
    spots += [_reflected(*block) for block in blocks]
    return [spot for spot in spots if spot]


def _reflected(names, block):
    origin = names.get("access-control-allow-origin")
    given = names.get("access-control-allow-credentials")
    if not origin or not given or given[0].lower() != "true":
        return None
    if origin[0] == "*":
        return Spot("any-origin-with-cookies", *origin[1], FOUND, "browsers-refuse")
    if origin[0].lower() == "$http_origin":
        certainty = CHECK if block == "if" else FOUND
        return Spot(
            "every-origin-with-cookies", *origin[1], certainty, "visitor-session"
        )
    return None
