"""Put versions of packages in the order of their own index, and look them up in ranges.

A version that does not follow the rules of its package index has no order. It is then
unknown whether it is affected, and that is what the caller is told.
"""

import re
from functools import cmp_to_key, lru_cache
from itertools import zip_longest

SEMVER = re.compile(
    r"[v=]?([0-9]{1,16})\.([0-9]{1,16})\.([0-9]{1,16})"
    r"(?:-([0-9A-Za-z-]{1,100}(?:\.[0-9A-Za-z-]{1,100}){0,20}))?(?:\+[0-9A-Za-z.-]{1,200})?"
)
SHORT = re.compile(r"([0-9]{1,16})(?:\.([0-9]{1,16}))?")
PEP440 = re.compile(
    r"v?(?:([0-9]{1,16})!)?([0-9]{1,16}(?:\.[0-9]{1,16}){0,20})"
    r"(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?([0-9]{0,16}))?"
    r"(?:-([0-9]{1,16})|[-_.]?(post|rev|r)[-_.]?([0-9]{0,16}))?"
    r"(?:[-_.]?(dev)[-_.]?([0-9]{0,16}))?"
    r"(?:\+[a-z0-9]{1,100}(?:[-_.][a-z0-9]{1,100}){0,20})?",
    re.IGNORECASE,
)
STAGES = {
    "alpha": 0,
    "a": 0,
    "beta": 1,
    "b": 1,
    "preview": 2,
    "pre": 2,
    "c": 2,
    "rc": 2,
}
FIRST, LAST = -1, 9


def semver(text):
    """The place of an npm version in the order, or None."""
    found = SEMVER.fullmatch(text)
    if not found:
        # Advisories also name bounds such as 0 or 13.0.
        found = SHORT.fullmatch(text)
        return found and (int(found[1]), int(found[2] or 0), 0, (1,))
    numbers = tuple(int(found[n]) for n in (1, 2, 3))
    if found[4] is None:
        return *numbers, (1,)
    parts = tuple(
        (0, int(part), "") if part.isdecimal() else (1, 0, part)
        for part in found[4].split(".")
    )
    return *numbers, (0, parts)


def python(text):
    """The place of a Python version in the order, or None. A local part has no say."""
    found = PEP440.fullmatch(text.strip())
    if not found:
        return None
    epoch, release, stage, number, dash, post, after, dev, build = found.groups()
    numbers = [int(part) for part in release.split(".")]
    while numbers and not numbers[-1]:
        numbers.pop()
    later = int(dash) if dash else int(after or 0) if post else FIRST
    built = int(build or 0) if dev else None
    if stage:
        before = STAGES[stage.lower()], int(number or 0)
    else:
        # 1.0.dev1 comes before 1.0a1, and 1.0a1 before 1.0.
        before = (FIRST if dev and later == FIRST else LAST), 0
    return (
        int(epoch or 0),
        tuple(numbers),
        before,
        later,
        (1, 0) if built is None else (0, built),
    )


def go(text):
    """Go writes semantic versions with a v. Advisories leave it out."""
    return semver(text)


# --- Maven ----------------------------------------------------------------------------
# The order of Maven's own ComparableVersion. A version is a list of numbers, words and
# lists: a hyphen, or a change between digits and letters, begins an inner list.

MAVEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,100}")
WORDS = {
    **{
        w: str(n)
        for n, w in enumerate(("alpha", "beta", "milestone", "rc", "snapshot"))
    },
    **{"cr": "3", "": "5", "ga": "5", "final": "5", "release": "5", "sp": "6"},
}
SHORT_WORDS = {"a": "alpha", "b": "beta", "m": "milestone"}
PLAIN = "5"


def _word(text, before_digit=False):
    text = SHORT_WORDS.get(text, text) if before_digit else text
    return WORDS.get(text, "7-" + text)


def _empty(item):
    return item in (0, PLAIN) or item == []


def _maven_items(text):
    root = here = []
    every, start, digits = [root], 0, False

    def inner():
        fresh = []
        here.append(fresh)
        every.append(fresh)
        return fresh

    def item(part):
        return int(part) if digits else _word(part)

    for place, char in enumerate(text):
        if char in ".-":
            here.append(item(text[start:place]) if place > start else 0)
            start = place + 1
            if char == "-":
                here = inner()
        elif char.isdigit():
            if not digits and place > start:
                here = inner() if here else here
                here.append(_word(text[start:place], True))
                start, here = place, inner()
            digits = True
        else:
            if digits and place > start:
                here.append(int(text[start:place]))
                start, here = place, inner()
            digits = False
    if len(text) > start:
        if not digits and here:
            here = inner()
        here.append(item(text[start:]))
    for part in reversed(every):
        for place in range(len(part) - 1, -1, -1):
            if _empty(part[place]):
                del part[place]
            elif not isinstance(part[place], list):
                break
    return root


def _sign(one, other):
    return (one > other) - (one < other)


RANK = {str: 0, list: 1, int: 2}


def _maven_compare(one, other):
    if one is None:
        return 0 if other is None else -_maven_compare(other, None)
    if other is None:
        if isinstance(one, list):
            return next(filter(None, (_maven_compare(i, None) for i in one)), 0)
        return _sign(one, 0 if isinstance(one, int) else PLAIN)
    if type(one) is not type(other):
        # A word comes before a list, and a list before a number.
        return _sign(RANK[type(one)], RANK[type(other)])
    if isinstance(one, list):
        pairs = zip_longest(one, other)
        return next(filter(None, (_maven_compare(*pair) for pair in pairs)), 0)
    return _sign(one, other)


_maven_place = cmp_to_key(_maven_compare)


def maven(text):
    """The place of a Maven version in the order. Nearly every text has one."""
    if not MAVEN.fullmatch(text):
        return None
    return _maven_place(_maven_items(text.lower()))


ORDER = {"npm": semver, "PyPI": python, "Go": go, "Maven": maven}
NUMBERS = re.compile(r"v?(?:[0-9]+!)?([0-9]{1,16})(?:\.([0-9]{1,16}))?")


@lru_cache(maxsize=100_000)
def order(ecosystem, version):
    return ORDER[ecosystem](version)


def major(version):
    """The number that announces a break. Before 1.0 that is the second one."""
    found = NUMBERS.match(version)
    if not found:
        return None
    first, second = int(found[1]), int(found[2] or 0)
    return (first,) if first else (0, second)


def inside(ecosystem, version, interval):
    """Whether an interval has the version. None if unknown.

    It is [introduced, fixed, last affected], and a limit if the advisory gives one.
    """
    place = order(ecosystem, version)
    # An advisory writes 0 for "from the first version on", also before 0.0.0.
    start = None if interval[0] == "0" else interval[0]
    interval = start, *interval[1:]
    bounds = [None if bound is None else order(ecosystem, bound) for bound in interval]
    if place is None or any(
        there is None and bound is not None
        for there, bound in zip(bounds, interval, strict=True)
    ):
        return None
    start, fixed, last, *limit = bounds
    return (
        (start is None or start <= place)
        and all(end is None or place < end for end in (fixed, *limit))
        and (last is None or place <= last)
    )
