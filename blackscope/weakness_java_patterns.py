"""What a regular expression lets through. It is read here, and never run."""

import re

DANGEROUS = "/\\'\"`;&|$<>(){}[]!*?#%=,.: \t\r\n-@+~^"
WORD = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
ALL = WORD | frozenset(DANGEROUS)
CLASSES = {
    "w": WORD,
    "d": frozenset("0123456789"),
    "s": frozenset(" \t\r\n"),
    "W": ALL - WORD,
    "D": ALL - frozenset("0123456789"),
    "S": ALL - frozenset(" \t\r\n"),
    "n": frozenset("\n"),
    "r": frozenset("\r"),
    "t": frozenset("\t"),
}
MARKS = frozenset("bBAzZG")
NAMED = re.compile(r"\{(\w+)\}")
NAMES = {
    "Alnum": WORD - {"_"},
    "Alpha": frozenset(c for c in WORD if c.isalpha()),
    "Digit": CLASSES["d"],
    "Lower": frozenset(c for c in WORD if c.islower()),
    "Upper": frozenset(c for c in WORD if c.isupper()),
    "L": frozenset(c for c in WORD if c.isalpha()),
    "N": CLASSES["d"],
}
# A text without these signs cannot do harm in such a place.
NEEDS = {
    "path-traversal": "/\\",
    "command-injection": " \t\r\n;&|$`<>()'\"\\*?{}!",
    "sql-injection": " \t\r\n'\"`;()*/\\#",
    "code-injection": " .(){}[]$#%'\"\\<>`;=",
    "xss": "<>\"'&",
    "ssrf": "/\\.:@?#",
    "open-redirect": "/\\.:",
    "unsafe-deserialization": "<>{}!/ ",
}
LEAD = re.compile(r"\^?https?\??:(?:\\?/){2}((?:[\w-]|\\\.)+)(?:\\?/|$|\$)")


def allows(text):
    """The signs that a text can have if the whole of it fits."""
    try:
        return _read(text)[0]
    except (IndexError, ValueError):
        return ALL


def only(text):
    """The signs that are left if a pattern such as [^a-z] is nowhere found."""
    found = re.fullmatch(r"(\[\^?(?:[^\]\\]|\\.)+\])[+*]?", text)
    if not found:
        return ALL
    try:
        return ALL - _read(found[1])[0]
    except (IndexError, ValueError):
        return ALL


def safe(signs, text=""):
    """The rules for which a text of these signs is harmless."""
    found = {rule for rule, bad in NEEDS.items() if signs.isdisjoint(bad)}
    if LEAD.match(text) and "|" not in text:
        found |= {"ssrf", "open-redirect"}  # the host is written in the pattern
    return frozenset(found)


def promised(marks, first=False):
    """The rules for which annotations such as @Pattern make a value harmless, or
    "checked" if only some of what it holds is tested. first: it is a key of a map."""
    found = frozenset()
    for name, values in marks.items() if isinstance(marks, dict) else marks:
        name, _, place = name.rpartition(".")[2].partition("<")
        if name in ("UUID", "Digits"):
            some = frozenset("*")
        elif name == "Pattern" and values.get("regexp"):
            text = str(values["regexp"][0])
            some = safe(allows(text), text)
        else:
            continue
        if place and place != "0/1" and not (first and place.startswith("0/")):
            some = frozenset(("checked",)) if some else some
        found |= some
    return found


def anchored(text):
    """Whether find() needs the whole text to fit."""
    front, end = text.startswith(("^", "\\A")), text.endswith(("$", "\\z", "\\Z"))
    if not front or not end or text.endswith("\\$"):
        return False
    depth = 0
    for sign in re.sub(r"\\.|\[(?:[^\]\\]|\\.)*\]", "", text):
        depth += (sign == "(") - (sign == ")")
        if sign == "|" and not depth:
            return False
    return True


def _escape(text, at):
    """(signs, next place) for what follows a backslash."""
    sign = text[at]
    if sign in "pP":
        named = NAMED.match(text, at + 1)
        known = NAMES.get(named[1].removeprefix("Is")) if named else None
        end = named.end() if named else at + 2
        if known is None:
            return ALL, end
        return (known if sign == "p" else ALL - known), end
    if sign == "Q":
        end = text.find("\\E", at)
        end = len(text) if end < 0 else end
        return frozenset(text[at + 1 : end]), end + 2
    if sign in "ux":
        size = 4 if sign == "u" else 2
        return frozenset(chr(int(text[at + 1 : at + 1 + size], 16))), at + 1 + size
    if sign in CLASSES:
        return CLASSES[sign], at + 1
    if sign in MARKS:
        return frozenset(), at + 1
    if sign.isalnum():
        return ALL, at + 1  # a group from before, or a sign by its number
    return frozenset(sign), at + 1


def _set(text, at):
    """(signs, next place) for what stands between [ and ]."""
    other = text[at] == "^"
    at += other
    found, first = frozenset(), True
    while text[at] != "]" or first:
        first = False
        if text[at] == "[" or text.startswith("&&", at):
            return ALL, _end(text, at)
        if text[at] == "\\":
            signs, at = _escape(text, at + 1)
        else:
            signs, at = frozenset(text[at]), at + 1
        if text[at] == "-" and text[at + 1] != "]" and len(signs) == 1:
            last, at = frozenset(text[at + 1]), at + 2
            if last == {"\\"}:
                last, at = _escape(text, at)
            if len(last) != 1:
                raise ValueError("Not a known range")
            low, high = ord(next(iter(signs))), ord(next(iter(last)))
            signs = signs | {c for c in ALL if low <= ord(c) <= high}
        found |= signs
    return (ALL - found if other else found), at + 1


def _end(text, at):
    depth = 1
    while depth:
        if text[at] == "\\":
            at += 1
        else:
            depth += (text[at] == "[") - (text[at] == "]")
        at += 1
    return at


def _read(text):
    found, at = frozenset(), 0
    while at < len(text):
        sign = text[at]
        at += 1
        if sign == "\\":
            signs, at = _escape(text, at)
        elif sign == "[":
            signs, at = _set(text, at)
        elif sign == ".":
            signs = ALL
        elif sign == "(":
            if text.startswith("?", at):
                group = re.compile(r"\?(?:[:=!>]|<[=!]|<\w+>|[a-zA-Z-]+[:)])").match(
                    text, at
                )
                if not group or "x" in group[0]:
                    raise ValueError("Not a known group")
                at = group.end()
            continue
        elif sign in ")|^$?*+":
            continue
        elif sign == "{":
            at = text.index("}", at) + 1
            continue
        else:
            signs = frozenset(sign)
        found |= signs
    return found, at
