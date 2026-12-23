"""Vue, Svelte and Astro files as TypeScript with the same line numbers.

Only the scripts and the places that put a value into the page as markup are kept.
Such a place becomes a call: v-html="x" is read as vHtml(unref(x)). Nothing else of the
template is looked at.
"""

import bisect
import re
from itertools import islice

SUFFIXES = (".vue", ".svelte", ".astro")
MAX_PLACES = 2000
MAX_EXPRESSION = 4000
# A tag is read as a whole, so that <!-- in a text of it, or in a script, is no comment.
PART = re.compile(
    r"<!--(?:-?>|.*?(?:-->|\Z))|<style(?=[\s/>]).*?(?:</style\s*+>|\Z)|"
    r"<(?P<tag>/?[a-z][^\s>/\"']*+)"
    r"(?P<rest>(?:[^>\"']|\"[^\"]*+(?:\"|\Z)|'[^']*+(?:'|\Z))*+)>?|"
    r"\{\{(?:[^}\"'`]|\"[^\"\n]*+\"|'[^'\n]*+'|`[^`]*+`){0,150}+\}\}",
    re.I | re.S,
)
END = re.compile(r"(?i)</script\s*+>")
OTHER = re.compile(r"(?i)(?<![\w-])(?:src|type)\s*+=\s*+[\"']?([^\"'\s>]*+)")
FRONT = re.compile(
    r"(?:\s++|<!--(?:(?!-->).)*+-->)*+---[ \t]*+\r?\n(.*?)^---[ \t]*+$", re.S | re.M
)
VUE = re.compile(
    r"[\s\"'/](?:v-html|(?::|v-bind:)(?:inner-?html|srcdoc)(?:\.prop)?)\s*+=\s*+"
    r"(?:\"([^\"]*+)\"|'([^']*+)'|([^\s\"'>]++))",
    re.I,
)
SVELTE = re.compile(r"\{\s*+@html\s")
STORE = re.compile(r"(?<![\w$.'\"])\$([a-z]\w*+)(?!\s*+[(:=]|\w)")
ASTRO = re.compile(r"\sset:html\s*+=\s*+\{")
QUOTES = {"&quot;": '"', "&#39;": "'", "&lt;": "<", "&gt;": ">", "&amp;": "&"}


def script(path, text):
    """The script of one component file, line by line where it was, and whether it was
    too much to read all of it."""
    low, pieces = path.lower(), []
    if low.endswith(".astro") and (front := FRONT.match(text)):
        pieces.append((front.start(1), front[1]))
        rest = front.end()
    else:
        rest = 0
    hidden, position, count, cut = [], rest, 0, False
    while found := PART.search(text, position):
        position = found.end()
        if found[0][:4] == "<!--" or found[0][:6].lower() == "<style":
            hidden.append((found.start(), position))
        if (found["tag"] or "").lower() != "script":
            continue
        count += 1
        if count > MAX_PLACES:
            cut = True
            break
        end = END.search(text, position)
        stop = end.start() if end else len(text)
        kind = OTHER.search(found["rest"])
        if not kind or "script" in kind[1].lower() or kind[1].lower() == "module":
            pieces.append((position, text[position:stop]))
        position = end.end() if end else stop
        hidden.append((found.start(), position))
    starts = [start for start, _ in hidden]
    for number, (start, code) in enumerate(_markup(low, text, rest)):
        if number >= MAX_PLACES or code is None:
            cut = True
            continue
        before = bisect.bisect_right(starts, start) - 1
        if before < 0 or start >= hidden[before][1]:
            pieces.append((start, code))
    if low.endswith(".svelte"):
        # $page is what the store page holds now.
        stores = dict.fromkeys(STORE.findall("".join(code for _, code in pieces)))
        lines = [f"const ${name}={name};" for name in [*stores][:20]]
        pieces.append((0, "".join(lines)))
    return _placed(text, sorted(pieces)), cut


def _markup(low, text, rest):
    """(position, call) for each value that becomes markup in the template. The call is
    None if the value is too long."""
    if low.endswith(".vue"):
        for found in islice(VUE.finditer(text, rest), MAX_PLACES + 1):
            group = next(n for n in (1, 2, 3) if found[n] is not None)
            value = re.sub(r"&\w+;|&#39;", _plain, found[group])
            if value.strip():
                yield found.start(group), f";(()=>{{vHtml(unref({value}))}});"
        return
    svelte = low.endswith(".svelte")
    name = "svelteHtml" if svelte else "astroHtml"
    places = (SVELTE if svelte else ASTRO).finditer(text, rest)
    for found in islice(places, MAX_PLACES + 1):
        value = _braced(text, found.end())
        if value != "":
            call = f";(()=>{{{name}({value})}});"
            yield found.end(), None if value is None else call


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
