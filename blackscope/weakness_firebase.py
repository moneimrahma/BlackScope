"""Rules for Firebase: Firestore, Cloud Storage and the Realtime Database."""

import re
from bisect import bisect_right
from datetime import date

from .weakness_logic import Condition
from .weakness_spots import CHECK, FOUND, Spot
from .weakness_yaml import Map, Scalar, pairs, read_json, text

TOKEN = re.compile(
    r"(?P<space>\s+|//[^\n]*|/\*(?:[^*]|\*(?!/))*+(?:\*/|\Z))|(?P<text>'(?:[^'\\]|\\.)*+'|\"(?:[^\"\\]|\\.)*+\")"
    r"|(?P<word>[A-Za-z_]\w*)|(?P<number>\d+(?:\.\d+)?)|(?P<mark>&&|\|\||[=!<>]=|\*\*|[^\w\s'\"])"
)
CLOSED, LIMITED, SIGNED, OPEN = range(4)
PRIVATE = re.compile(
    r"(?i)users?\b|profile|account|customer|patient|order|payment|invoice|message|chat|"
    r"private|secret|token|email|subscription|document|\{\w+=\*\*\}"
)
READS = frozenset(("read", "get", "list"))
MAX_DEPTH = 60
SIGNED_IN = re.compile(
    r"(?:request\.)?auth(?:\.uid)?!=null|null!=(?:request\.)?auth(?:\.uid)?|"
    r"'uid'inrequest\.auth"
)
STAMP = re.compile(
    r"request\.time(<=?|>=?)timestamp\.date\((\d{4}),(\d{1,2}),(\d{1,2})\)"
)
NOW = re.compile(r"now(<=?|>=?)(\d{10,13})")


class Token(str):
    __slots__ = ("start",)


def tokens(source):
    found, position = [], 0
    while position < len(source):
        match = TOKEN.match(source, position)
        if not match:
            return found, False
        if match.lastgroup != "space":
            word = Token(match[0])
            word.start = position
            found.append(word)
        position = match.end()
    return found, True


# Functions that call each other twice would be followed in endlessly many ways.
MAX_ASKED = 20_000


class Judge:
    """Whom a condition lets in. functions: name to the condition it returns."""

    def __init__(self, functions, today):
        self.functions, self.today, self.active = functions, today, []
        self.timed = False
        self.known, self.asked = {}, 0

    def level(self, parts):
        return Condition(parts, self.one, max, min, LIMITED).answer()

    def one(self, parts, negated):
        line = "".join(parts).replace('"', "'")
        if line in ("true", "false"):
            return OPEN if (line == "true") != negated else CLOSED
        if negated:
            return LIMITED
        if SIGNED_IN.fullmatch(line):
            return SIGNED
        if match := STAMP.fullmatch(line):
            try:
                limit = date(int(match[2]), int(match[3]), int(match[4]))
            except ValueError:
                return LIMITED
            return self.until(match[1][0] == "<", limit)
        if match := NOW.fullmatch(line):
            seconds = int(match[2]) / (1000 if len(match[2]) > 11 else 1)
            return self.until(match[1][0] == "<", date.fromtimestamp(seconds))
        if len(parts) > 2 and parts[1] == "(" and parts[-1] == ")":
            name = str(parts[0])
            if name in self.known:
                return self.known[name]
            if name in self.functions and name not in self.active:
                self.asked += 1
                if self.asked > MAX_ASKED:
                    return LIMITED
                self.active.append(name)
                found = self.level(self.functions[name])
                self.active.pop()
                if not self.active:
                    self.known[name] = found
                return found
        return LIMITED

    def until(self, before, limit):
        """A rule for a test period: open to everyone until a day."""
        is_open = self.today <= limit if before else self.today >= limit
        self.timed = self.timed or is_open
        return OPEN if is_open else CLOSED


def _functions(parts):
    """Every function by name, with the condition of its return."""
    found = {}
    for index, word in enumerate(parts):
        if word != "function" or index + 1 >= len(parts):
            continue
        name, start = str(parts[index + 1]), None
        for i in range(index + 2, min(index + 400, len(parts))):
            if parts[i] == "return":
                start = i + 1
            elif parts[i] in (";", "}") and start:
                # Two functions of one name in different places: nothing is known.
                found[name] = [] if name in found else parts[start:i]
                break
            elif parts[i] == "}":
                break
    return found


def rules(source, today):
    """Return (spots, whether all of it was read) of a .rules file."""
    parts, whole = tokens(source)
    judge = Judge(_functions(parts), today)
    starts = [0, *(m.end() for m in re.finditer("\n", source))]

    def place(word):
        line = bisect_right(starts, word.start)
        return line, word.start - starts[line - 1] + 1

    storage, spots, stack, index = False, [], [], 0
    pending = ""
    while index < len(parts):
        word = parts[index]
        if word == "service":
            storage = "".join(parts[index + 1 : index + 4]).startswith(
                "firebase.storage"
            )
        if word == "match" and parts[index + 1 : index + 2] == ["/"]:
            index += 1
            names = []
            while index < len(parts):
                part = parts[index]
                if part == "{" and index > 0 and parts[index - 1] != "/":
                    break
                if part == "{":
                    while index < len(parts) and parts[index] != "}":
                        names.append(str(parts[index]))
                        index += 1
                    names.append("}")
                elif part == "$":
                    names.append("$")
                else:
                    names.append(str(part))
                index += 1
            pending = "".join(names)
            continue
        if word == "{":
            stack.append(pending)
            pending = ""
        elif word == "}":
            if stack:
                stack.pop()
            else:
                whole = False
        elif word == "allow":
            end = index + 1
            while end < len(parts) and parts[end] not in (";", "}", "allow"):
                end += 1
            clause = parts[index + 1 : end]
            colon = clause.index(":") if ":" in clause else len(clause)
            verbs = {str(t) for t in clause[:colon] if t != ","}
            condition = clause[colon + 1 :]
            if condition[:1] == ["if"]:
                condition = condition[1:]
            judge.timed = False
            level = judge.level(condition) if condition else OPEN
            spot = _spot(level, verbs, "".join(stack), storage, judge.timed)
            if spot:
                kind, certainty, reason = spot
                spots.append(Spot(kind, *place(word), certainty, reason))
            index = end
            continue
        index += 1
    return spots, whole and not stack and judge.asked <= MAX_ASKED


def _spot(level, verbs, where, storage, timed):
    writes = bool(verbs - READS)
    where = re.sub(r"^/databases/\{\w+\}/documents|^/b/\{\w+\}/o", "", where)
    every = bool(re.fullmatch(r"/\{\w+=\*\*\}", where))
    if level == OPEN:
        if timed and (writes or every):
            return "rules-in-test-mode", FOUND, "until-a-day"
        if writes and verbs <= {"create"} and not every:
            return "rules-anyone-adds", CHECK, "no-account"
        if writes:
            return "rules-open-to-everyone", FOUND, "no-account"
        if every:
            if storage:
                return "rules-everyone-reads-files", CHECK, "no-account"
            return "rules-everyone-reads", FOUND, "no-account"
        if PRIVATE.search(where) and not storage:
            return "rules-everyone-reads", CHECK, "no-account"
        return None  # Such as the posts of a blog.
    if level == SIGNED:
        if every and (writes or not storage):
            return "rules-any-account", FOUND, "any-account"
        if (
            verbs - READS - {"create"}
            or PRIVATE.search(where)
            and not storage
            and verbs - {"create"}
        ):
            return "rules-any-account", CHECK, "any-account"
    return None


def realtime(source, today):
    """Return (spots, whether all of it was read) of the rules of a Realtime Database."""
    node, whole = read_json(source)
    top = node.get("rules") if isinstance(node, Map) else None
    if not isinstance(top, Map):
        return [], False
    judge, spots, waiting = Judge({}, today), [], [(top, "", 0)]
    while waiting:
        node, where, depth = waiting.pop()
        for key, value in pairs(node):
            if isinstance(value, Map):
                if depth < MAX_DEPTH:
                    waiting.append((value, f"{where}/{key.text}", depth + 1))
                continue
            if key.text not in (".read", ".write") or not isinstance(value, Scalar):
                continue
            parts, clean = tokens(text(value))
            whole = whole and clean
            judge.timed = False
            level = judge.level(parts)
            verbs = {"read"} if key.text == ".read" else {"write"}
            spot = _spot(level, verbs, where or "/{all=**}", False, judge.timed)
            if spot:
                spots.append(Spot(spot[0], key.line, key.column, *spot[1:]))
    return spots, whole
