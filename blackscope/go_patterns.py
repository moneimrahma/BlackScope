"""What a text is safe for once a regular expression of a Go project fits it, or does not.

The expression is read here and never run on a text. Its parts are single signs, sets of
signs and groups. Each sign that could do harm is tried on each part.
"""

import re

from .weakness_units import own_path

NOTHING = frozenset()
# Signs that end a text or a command, or begin something new in it.
SPECIAL = "'\"`\\;|&$<>\n"
SIGNS = SPECIAL + "/.:@%#?=(){}[]~*! "
MAX_LENGTH = 1000
NAMED = {
    "alnum": "a-zA-Z0-9",
    "alpha": "a-zA-Z",
    "digit": "0-9",
    "lower": "a-z",
    "upper": "A-Z",
    "word": r"\w",
    "xdigit": "0-9a-fA-F",
    "space": r"\s",
}
PART = re.compile(
    r"(?P<set>\[\^?\]?(?:\[:\^?\w+:\]|\\.|[^\]\\])*\])|(?P<sort>\\[pP](?:\{\^?\w+\}|\w))|"
    r"(?P<code>\\x(?:\{[0-9a-fA-F]+\}|[0-9a-fA-F]{2}))|(?P<escape>\\.)|"
    r"(?P<flags>\(\?[a-zA-Z-]+\))|(?P<group>\((?:\?P?<\w+>|\?[a-zA-Z-]*:)?)|"
    r"(?P<times>[*+?]\??|\{\d*,?\d*\}\??)|(?P<mark>[)|^$])|(?P<sign>.)",
    re.DOTALL,
)
HOST = re.compile(
    r"(?:\(\?i\))?\^(?:https\??:|\(\?:https\??\):|\(https\??\):)//"
    # In front of a name such as amazonaws\.com other names may stand: [a-z0-9-]+
    r"(?:(?:(?:[\w-]+|\[(?:a-z|A-Z|0-9|\\w|\\?-|_)+\][+*]?)\\\.)*[\w-]+\\\.[\w-]+|[\w-]+)"
    r"(?:\(\\\.\w+\)\?)?(?::\d+)?(?:/|\$)"
)
DOTS = re.compile(r"(?:\\\.){2}(?:\\?/|\\\\|\[\\?/(?:\\\\)+\])?")
LETTERS_ALIKE = re.compile(r"^\(\?i\)")


class Unread(Exception):
    pass


def fits(part, kind):
    """The dangerous signs that one part of an expression takes."""
    if kind == "set":
        text = re.sub(
            r"\[:(\w+):\]", lambda m: NAMED.get(m[1], "\0"), part.replace("[:^", "\0")
        )
        text = re.sub(r"\\p(?:\{(?:L|Lu|Ll|Latin|N|Nd|Han)\}|[LN])", "a-z0-9", text)
        if "\0" in text or re.search(r"\\[pPxQ]", text):
            raise Unread
        text = text[:1] + text[1:].replace("[", r"\[")
        try:
            found = re.compile(text)
        except re.error as error:
            raise Unread from error
        return {sign for sign in SIGNS if found.fullmatch(sign)}
    if kind == "sort":
        if re.fullmatch(r"\\p(?:\{(?:L|Lu|Ll|Latin|N|Nd|Han)\}|[LN])", part):
            return set()
        raise Unread
    if kind == "escape":
        sign = part[1]
        if sign in "wdbAzB":
            return set()
        if sign in "WD":
            return set(SIGNS)
        if sign == "s":
            return {" ", "\n"}
        if sign == "S":
            return set(SIGNS) - {" ", "\n"}
        if sign.isalnum():
            raise Unread
        return {sign} & set(SIGNS)
    if kind == "sign":
        return set(SIGNS) if part == "." else {part} & set(SIGNS)
    if kind in ("code", "flags"):
        raise Unread
    return set()


def parts(text):
    return [(m[0], m.lastgroup) for m in PART.finditer(text)]


def bound(found):
    """Whether an expression has to fit a text from its start to its end."""
    level = 0
    if not found or found[0][0] not in ("^", "\\A") or found[-1][0] not in ("$", "\\z"):
        return False
    for number, (part, kind) in enumerate(found):
        level += (kind == "group") - (part == ")" and kind == "mark")
        if part == "|" and kind == "mark" and level == 0:
            return False
        if part == "^" and kind == "mark" and number:
            return False
    return True


def either(found):
    """Whether an expression is made of several, of which one has to fit: ^a|^b"""
    level = 0
    for part, kind in found:
        level += (kind == "group") - (part == ")" and kind == "mark")
        if part == "|" and kind == "mark" and level == 0:
            return True
    return False


def only_dots(found):
    """Whether two dots alone could fit: every part can be left out or takes a dot."""
    for (part, kind), after in zip(found, [*found[1:], ("", "")], strict=True):
        if kind in ("group", "times", "mark"):
            if part == "|":
                return True
            continue
        if part in ("\\A", "\\z", "\\b"):
            continue
        optional = after[1] == "times" and re.match(r"[*?]|\{0?,|\{0\}", after[0])
        if not optional and "." not in fits(part, kind):
            level = 0
            place = next(n for n, one in enumerate(found) if one[0] is part)
            for one, sort in found[:place]:
                level += (sort == "group") - (one == ")" and sort == "mark")
            if level == 0:
                return False
    return True


def settled(signs, dots=True):
    """The rules for which a text without these signs is harmless."""
    found = NOTHING
    if set(SPECIAL) <= signs:
        found |= {"sql-injection", "command-injection", "xss", "code-injection"}
    if "/" in signs and "\\" in signs:
        found |= {"open-redirect"}
        if "." in signs or not dots:
            found |= {"path-traversal"}
        if "." in signs and ":" in signs:
            found |= {"ssrf"}
    elif "." in signs:
        found |= {"path-traversal"}
    if "/" in signs:
        found |= {"segment"}
    return found


def unwanted(text):
    """The signs that an expression such as [^a-z0-9]+ or ;|& finds wherever they are,
    or None if it looks for something else."""
    found = [one for one in parts(text) if one[1] not in ("group",) and one[0] != ")"]
    if found and found[-1][1] == "times" and found[-1][0] in ("+", "*"):
        found.pop()
    if any(one[0] != "|" for one in found[1::2]) or len(found) % 2 == 0:
        return None
    if any(one[1] in ("times", "mark") for one in found[::2]):
        return None
    return set().union(*(fits(*one) for one in found[::2]))


def removed(text):
    """The rules for which a text is harmless once all that fits is taken out of it."""
    try:
        return settled(unwanted(LETTERS_ALIKE.sub("", text)) or set())
    except (Unread, RecursionError):
        return NOTHING


def proven(text):
    """(rules, whether the expression has to fit for that), or None if it is not known.
    The rules are empty if a dangerous text passes the test."""
    if not text or len(text) > MAX_LENGTH:
        return None
    text = LETTERS_ALIKE.sub("", text)
    hosts = NOTHING
    try:
        found = parts(text)
        if HOST.match(text) and not either(found):
            hosts = frozenset(("ssrf", "open-redirect"))
        if bound(found):
            taken = set().union(*(fits(*one) for one in found))
            rules = settled(set(SIGNS) - taken, only_dots(found))
            first = next((one for one in found[1:] if one[1] != "group"), None)
            if first and "/" in fits(*first):
                rules -= {"path-traversal"}  # it can be a path from the root
            if rules or hosts:
                return rules | hosts, True
        elif DOTS.fullmatch(text):
            return frozenset(("path-traversal",)), False
        elif rules := settled(unwanted(text) or set()):
            return rules, False
    except (Unread, RecursionError):
        return None
    if hosts:
        return hosts, True
    if text.startswith("^"):
        return own_path(text[1:]), True
    return NOTHING, True


# A name for each set of rules, so that a call can say which of them its pattern settles.
CODES = {
    "t": frozenset(("sql-injection", "command-injection", "xss", "code-injection")),
    "p": frozenset(("path-traversal",)),
    "o": frozenset(("open-redirect",)),
    "r": frozenset(("ssrf",)),
    "s": frozenset(("segment",)),
    "b": frozenset(("begins with /",)),
    "n": frozenset(("does not begin with //",)),
}


def code(rules):
    return "".join(key for key, some in CODES.items() if some <= rules)


def named():
    """{code: rules} for all sets."""
    found = {"": NOTHING}
    for key, some in CODES.items():
        found |= {name + key: rules | some for name, rules in found.items()}
    return found
