"""Vue, Svelte and Astro files as TypeScript with the same line numbers.

Only the scripts and the places that put a value into the page as markup are kept.
Such a place becomes a call: v-html="x" is read as vHtml(unref(x)). Nothing else of the
template is looked at.
"""

import re

SUFFIXES = (".vue", ".svelte", ".astro")
MAX_PLACES = 2000
MAX_EXPRESSION = 4000
SCRIPT = re.compile(r"(?i)<script\b((?:[^>\"']|\"[^\"]*+\"|'[^']*+')*+)>")
END = re.compile(r"(?i)</script\s*+>")
OTHER = re.compile(r"(?i)\b(?:src|type)\s*+=\s*+[\"']?([^\"'\s>]*+)")
COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.S)
FRONT = re.compile(r"\s*+---[ \t]*+\r?\n(.*?)^---[ \t]*+$", re.S | re.M)
VUE = re.compile(
    r"\s(?:v-html|(?::|v-bind:)(?:inner-?html|srcdoc)(?:\.prop)?)\s*+=\s*+"
    r"(?:\"([^\"]*+)\"|'([^']*+)')",
    re.I,
)
SVELTE = re.compile(r"\{@html\s")
STORE = re.compile(r"(?<![\w$.'\"])\$([a-z]\w*+)(?!\s*+[(:=]|\w)")
ASTRO = re.compile(r"\sset:html\s*+=\s*+\{")
QUOTES = {"&quot;": '"', "&#39;": "'", "&lt;": "<", "&gt;": ">", "&amp;": "&"}


def script(path, text):
    """The script of one component file, line by line where it was."""
    low, pieces = path.lower(), []
    if low.endswith(".astro") and (front := FRONT.match(text)):
        pieces.append((front.start(1), front[1]))
        rest = front.end()
    else:
        rest = 0
    hidden = [(m.start(), m.end()) for m in COMMENT.finditer(text, rest)]
    position, count = rest, 0
    while count < MAX_PLACES and (found := SCRIPT.search(text, position)):
        count += 1
        if inside := next((b for a, b in hidden if a <= found.start() < b), None):
            position = inside
            continue
        end = END.search(text, found.end())
        stop = end.start() if end else len(text)
        kind = OTHER.search(found[1])
        if not kind or "script" in kind[1].lower() or kind[1].lower() == "module":
            pieces.append((found.end(), text[found.end() : stop]))
        hidden.append((found.start(), end.end() if end else stop))
        position = end.end() if end else stop
    for start, code in _markup(low, text, rest):
        if not any(a <= start < b for a, b in hidden):
            pieces.append((start, code))
    if low.endswith(".svelte"):
        # $page is what the store page holds now.
        stores = dict.fromkeys(STORE.findall("".join(code for _, code in pieces)))
        lines = [f"const ${name}={name};" for name in [*stores][:20]]
        pieces.append((0, "".join(lines)))
    return _placed(text, sorted(pieces))


def _markup(low, text, rest):
    """(position, call) for each value that becomes markup in the template."""
    if low.endswith(".vue"):
        for number, found in enumerate(VUE.finditer(text, rest)):
            if number >= MAX_PLACES:
                return
            group = 1 if found[1] is not None else 2
            value = re.sub(r"&\w+;|&#39;", _plain, found[group])
            if value.strip():
                yield found.start(group), f";(()=>{{vHtml(unref({value}))}});"
        return
    svelte = low.endswith(".svelte")
    name = "svelteHtml" if svelte else "astroHtml"
    for number, found in enumerate((SVELTE if svelte else ASTRO).finditer(text, rest)):
        if number >= MAX_PLACES:
            return
        value = _braced(text, found.end())
        if value:
            yield found.end(), f";(()=>{{{name}({value})}});"


def _plain(found):
    return QUOTES.get(found[0], found[0])


def _braced(text, start):
    """What stands before the } that ends an expression."""
    depth, position, quote = 0, start, ""
    while position < min(len(text), start + MAX_EXPRESSION):
        mark = text[position]
        if quote:
            if mark == "\\":
                position += 1
            elif mark == quote:
                quote = ""
        elif mark in "\"'`":
            quote = mark
        elif mark in "{[(":
            depth += 1
        elif mark in "}])":
            if not depth:
                return text[start:position].strip()
            depth -= 1
        position += 1
    return None


def _placed(text, pieces):
    parts, line, position = [], 0, 0
    for start, code in pieces:
        if start < position:
            continue
        wanted = text.count("\n", 0, start)
        parts.append("\n" * max(0, wanted - line))
        parts.append(code)
        line = wanted + code.count("\n")
        position = start
    return "".join(parts)
