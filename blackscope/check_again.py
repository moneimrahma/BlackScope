"""Compare a check with the last one of the same project.

Every result ends up in one of four groups: new, still there, not compared or gone. Gone
only means that this scan looked at the same code in the same way and no longer sees it.
Wherever that is not sure, the result was not compared, and the reason is named.
"""

import json
import re
import sys
from collections import Counter, defaultdict
from functools import cache
from hashlib import sha256
from itertools import islice
from pathlib import Path

from . import crypto_store, dependency_check, workflow
from .check_marks import Lines, alike, around, counted, numbers
from .crypto_analysis import UNSUPPORTED
from .crypto_catalog import OUTDATED, UNKNOWN, VULNERABLE
from .crypto_report import REASON_TEXT, where
from .crypto_scan import is_test
from .crypto_walk import ON_PURPOSE, OTHER
from .guidance import many
from .policy import Denied, encode
from .weakness import PROBLEMS
from .weakness_code import language

NEW, STILL, OPEN, GONE = GROUPS = ("new", "still_there", "not_compared", "gone")
MAX_MARKS = 24_000_000  # Characters of all files together. The others have no marks.
PACKAGE = "known-vulnerable-dependency"
SIGN_IN, FRAME = "missing-sign-in-check", "missing-frame-or-content-rule"
# Which parts of the check find these. Any part can matter for the other classes.
FOUND_BY = {
    PACKAGE: {"dependencies"},
    "unsafe-container": {"settings"},
    "unsafe-workflow": {"settings"},
    "open-database-rules": {"settings"},
}
SCRIPTS = {"javascript", "typescript"}
IN_CODE = "secret-in-code"
# Folders with copies of foreign code, to which own code could have been moved.
COPIES = re.compile(r"(?:.*/)?(?:_?vendor(?:ed)?|third[_-]?party|Godeps|Pods)")
NAMED = re.compile(r'"([^"\n]{1,300})":([0-9]{1,7})')
WORDS = re.compile(
    r"check(?!_marks).*|cli|console|errors|status|findings_.*|guidance|"
    r"weakness_(?:advice|brief|fix.*|recommend)|crypto_(?:brief|cli|recommend|report|store)"
)
NEVER_READ = {"dependency-folder", "cache-folder"}
ALIKE = 0.5
MOST_PAIRS = 20_000
MOST_NAMED = 6
MOST_ALIKE = 20  # Files with the same name that are tried for one that is gone.

VERSION = "BlackScope or its Python was another version, which can see more or less"
REACHED = "Not every file was reached"
FAILED = "A part of the check did not finish"
LIMIT = "There were more results than can be kept"
ADVISORIES = "The advisories are missing or older than the ones before"
PACKAGES = "The exact versions of the packages could not be compared"
ALONE = "This file belongs to more code than was followed"
MOVED = "The file is no longer there, but more files are left out on purpose now, so it may only have been moved"
IN_TESTS = "The file counts as test code now, where the check looks for less"

SEVERAL = "The last check named one place for several of this kind. This is one of the others."
PERHAPS_SEVERAL = "This code was there last time. One question may have stood for several places then, and for this one too."
CHANGED = "The code there was changed, and the scan still reports it."
SAME_ID = "The code was changed or moved within the file. This can be the same result, or a new one of the same kind."
WHICH = "Several results of this kind are close together there. Which one is which is unclear."
OTHER_VERSION = "The version was {} last time."
MOVED_HERE = "The code moved here from {}."
PERHAPS_MOVED = "A result of this kind at {} is gone together with its code. If that code was moved here, this is the same one."
LINE_KNOWN = (
    "This line was there last time, so something around it changed, or it was missed."
)
OTHER_REASON = "Last time this place was reported for another reason: {}."
NEWER = "The advisories are newer than last time, so the package may have been there before."
UNSEEN = "It is not known whether this code was there last time."
TESTS_NOW = "The file counts as test code now."


@cache
def rules():
    """What this BlackScope looks for, as one name. A change of any file changes it,
    except of those that only word and store what was found."""
    seen = sha256(repr(sys.version_info[:2]).encode())
    for path in sorted(Path(__file__).parent.glob("*.py")):
        if not WORDS.fullmatch(path.stem):
            seen.update(path.name.encode() + b"\0" + path.read_bytes())
    return seen.hexdigest()


def state(result):
    """What the next check needs to compare with this one."""
    files, size = {}, 0
    for path, text in sorted(result["read"].items()):
        size += len(text)
        files[path] = text if size <= MAX_MARKS else ""
    return {
        "rules": rules(),
        "files": files,
        "alone": result["alone"],
        "kept": {},
        "seen": {},
    }


def last(path=None, address=None, *, inside=False):
    """The latest check that may still be used, as (record ID, subject), or None.

    path: only of this directory. Without one, a check of the directory that a person is
    in, or of the nearest one above it, comes before a newer one of another project.
    inside: never one of another project.
    """
    found = []
    for folder in crypto_store.folders():
        try:
            context = workflow.validate(folder.name)[1]
            made = (folder / "authorization.json").stat().st_mtime_ns
        except (Denied, OSError, ValueError):
            continue
        if context["source"] == crypto_store.CHECK:
            subject = context["authorization"]["subject"]
            found.append((context["opened"], made, folder.name, subject))
    found.sort(reverse=True)
    if path or address:
        found = [one for one in found if one[3] == (address or path)]
    else:
        here = _here()
        if inside:
            found = [one for one in found if one[3] in here]
        found.sort(key=lambda one: here.get(one[3], len(here)))
    return found[0][2:] if found else None


def _here():
    """{directory: how far above} for the one a person is in and those above it."""
    try:
        place = Path.cwd()
    except OSError:
        return {}
    return {str(p): away for away, p in enumerate((place, *place.parents))}


def _every(report):
    """Every result, also the questions that a person answered."""
    wanted = {OUTDATED, VULNERABLE, UNKNOWN}
    crypto = report["cryptography"]["items"]
    return [*report["items"], *(i for i in crypto if wanted & {*i["classes"]})]


def items(report):
    """Everything in a report that asks for work, in its order."""
    return [item for item in _every(report) if not item.get("answered")]


def kind(item):
    """What a result is about. Only results of one kind can be the same one."""
    if "classes" in item:
        return "cryptography", item["algorithm"]
    if item["class"] == PACKAGE:
        return PACKAGE, (item["subject"] or "").rpartition(" ")[0]
    return item["class"], None


def _steps(item):
    return item.get("steps") or []


def _title(item):
    return item.get("title") or f"{item['algorithm']} is used"


class Seen:
    """What a check that saw a result knew, kept until the result can be compared."""

    def __init__(self, held):
        self.rules, self.advisories = held["rules"], held["advisories"]
        self.unread, self.copied = held["unread"], held["copied"]

    def held(self):
        """The same as plain data."""
        unread = {p: r for p, r in self.unread.items() if r not in ON_PURPOSE}
        return {
            "rules": self.rules,
            "advisories": self.advisories,
            "unread": unread,
            "copied": self.copied,
        }

    def code_unread(self):
        """Files and folders of the project itself that were not read to the end."""
        return {
            path: reason
            for path, reason in self.unread.items()
            if reason not in ON_PURPOSE and reason not in PROBLEMS
        }

    def lists(self):
        """Lists of packages that say too little to be compared."""
        return {(p, reason) for p, reason in self.unread.items() if reason in PROBLEMS}


class Side(Seen):
    """One of the two checks: what it read, and what it did not."""

    def __init__(self, report, state):
        self.report, self.rules = report, state.get("rules")
        self.advisories, self.origins = report["advisories"], state.get("seen", {})
        self.files, self.alone = state.get("files", {}), {*state.get("alone", ())}
        self.kept = state.get("kept", {})
        skipped, counts = report["skipped"], report["skipped"]["counts"]
        self.unread = {e["path"]: e["reason"] for e in skipped["entries"]}
        self.copied = {
            e["path"]: e["files"]
            for e in skipped["entries"]
            if e["reason"] in ("minified", "generated", "symbolic-link")
            or e["reason"] == "dependency-folder"
            and COPIES.fullmatch(e["path"])
        }
        listed = sum(e["files"] for e in skipped["entries"] if e["reason"] != OTHER)
        left = sum(n for name, n in counts.items() if name != OTHER)
        partly = report["summary"]["files"]["partly_examined"]
        self.cut = listed < left + partly or not counts.keys().isdisjoint(
            ("file-limit", "time-limit", "too-deep")
        )

    def reason(self, path):
        """(path, reason) if a file or a folder above it was not read to the end."""
        parts = path.split("/")
        for count in range(len(parts), 0, -1):
            name = "/".join(parts[:count])
            if (reason := self.unread.get(name)) and reason not in PROBLEMS:
                return name, reason
        reason = self.unread.get(".")
        return (".", reason) if reason else None


def _folder(path):
    return path.rpartition("/")[0]


def _related(path, reason, item, read):
    """Whether a file can matter for a result in another one. Folders always can.

    read: whether its text was read. A file with the same reason can be left unopened."""
    if item.get("class") == IN_CODE:
        # Keys are found in the text of any language, but not always in broken code.
        return not read or reason != UNSUPPORTED
    one, two = language(path), language(item["path"])
    if two and reason == UNSUPPORTED and path.lower().endswith(".sh"):
        return False  # The scan follows no way through a shell script.
    return not one or one == two or {one, two} <= SCRIPTS


def _why(path, reason):
    return {
        "path": path,
        "text": f"Not read, or only in part ({REASON_TEXT[reason]})",
    }


def _whole(item, there, other):
    """What speaks against every comparison, wherever the code of a result is."""
    if there.rules is None or there.rules != other.rules:
        return {"path": None, "text": VERSION}
    summary, rule = there.report["summary"], item.get("class")
    if rule:
        failed = {*summary["failed"]}
        if failed & FOUND_BY.get(rule, failed):
            return {"path": None, "text": FAILED}
        if summary["not_kept"]:
            return {"path": None, "text": LIMIT}
    return None


def doubt(item, paths, there, other, *, older=True):
    """Why a result that one check has and this one has not says nothing, or None.

    there: the Side without the result. other: what is Seen by the one that has it.
    paths: where the result and its way are, as this Side names these files. older:
    whether older advisories are a reason, and not only missing ones.
    """
    if why := _whole(item, there, other):
        return why
    for path in paths:
        if found := there.reason(path):
            return _why(*found)
    if there.cut and any(path not in there.files for path in paths):
        return {"path": None, "text": REACHED}
    rule = item.get("class")
    if rule == PACKAGE:
        return _package_doubt(paths[0], there, other, older)
    if not rule and paths[0] in there.alone:
        return {"path": paths[0], "text": ALONE}
    return _elsewhere(item, there, other)


def _elsewhere(item, there, other):
    """Another file that this Side did not read and the other one did. The way of an
    input, a check in front of a route or moved code can be in it."""
    known = other.code_unread()
    for path, reason in sorted(there.code_unread().items()):
        read = path in there.files
        if path not in known and _related(path, reason, item, read):
            return _why(path, reason)
    return None


def _package_doubt(path, there, other, older):
    near = [
        name
        for name, _ in sorted(there.lists() - other.lists())
        if name == path or _folder(name) == _folder(path)
    ]
    if near:
        return {"path": near[0], "text": PACKAGES}
    if path in there.files:
        for index in _indexes(path):
            day = there.advisories.get(index)
            if not day or older and day < other.advisories.get(index, ""):
                return {"path": None, "text": ADVISORIES}
    return None


def _indexes(path):
    """The names of the advisories that a list of packages is compared with."""
    return dependency_check.indexes([path])


def _end(path, parts):
    return path.split("/")[-parts:]


def _likely(gone, fresh):
    """Pairs of files whose paths end alike, those with the same folder first."""
    for parts in (2, 1):
        ends = defaultdict(list)
        for new in fresh:
            ends[*_end(new, parts)].append(new)
        for old in gone:
            for new in ends[*_end(old, parts)][:MOST_ALIKE]:
                yield old, new


class _Files:
    """Which file of the last check is which one now, and which line is which."""

    def __init__(self, before, now):
        self.before, self.now, self.lines = before, now, {}
        self.renamed = self._renamed()
        self.origin = {new: old for old, new in self.renamed.items()}

    def _renamed(self):
        """Files that are gone and look like one that was not there before."""
        gone = [p for p in self.before.files if self._lost(p)]
        fresh = [
            p
            for p in self.now.files
            if p not in self.before.files and not self.before.reason(p)
        ]
        if not gone or not fresh:
            return {}
        if len(gone) * len(fresh) <= MOST_PAIRS:
            pairs = [(old, new) for old in gone for new in fresh]
        else:
            pairs = [*islice(_likely(gone, fresh), MOST_PAIRS)]
        olds = {p: counted(self.before.files[p]) for p in {old for old, _ in pairs}}
        news = {p: counted(self.now.files[p]) for p in {new for _, new in pairs}}
        rated = []
        for old, new in pairs:
            part, same = alike(olds[old], news[new]), _end(old, 1) == _end(new, 1)
            if part >= ALIKE and (same or (olds[old] & news[new]).total() > 3):
                rated.append((-part, not same, old, new))
        result, taken = {}, set()
        for _, _, old, new in sorted(rated):
            if old not in result and new not in taken:
                result[old] = new
                taken.add(new)
        return result

    def _lost(self, path):
        return path not in self.now.files and not self.now.reason(path)

    def path(self, old):
        return self.renamed.get(old, old)

    def compared(self, old):
        """The Lines of a file of the last check, or None if they cannot be compared."""
        if old not in self.lines:
            one = self.before.files.get(old) or self.before.kept.get(old)
            two = self.now.files.get(self.path(old))
            self.lines[old] = Lines(one, two) if one and two else None
        return self.lines[old]

    def there(self, place):
        """(path, first line, last line) of an old place now, or None if unknown."""
        lines = self.compared(place["path"])
        if lines is None:
            return None
        return self.path(place["path"]), *lines.now(place["line"])

    def known(self, item):
        """Whether the line of a new result was there last time. None: not known."""
        old = self.origin.get(item["path"], item["path"])
        if lines := self.compared(old):
            return lines.known(item["line"])
        read = self.before.files
        if not read or old in read or self.before.cut or self.before.reason(old):
            return None
        return False

    def added(self, item):
        """Whether the code of a new result was put in, and not changed or there."""
        if self.known(item) is not False:
            return False
        lines = self.compared(self.origin.get(item["path"], item["path"]))
        if lines is None:
            return True
        first, last = lines.before(item["line"])
        return first > last

    @cache  # noqa: B019
    def marks(self, path):
        return numbers(self.now.files.get(path, ""))


class _Match:
    """Pairs of an old and a new result that are the same one."""

    def __init__(self, olds, news, files):
        self.files, self.pairs, self.notes = files, {}, defaultdict(list)
        self.olds, self.news = dict(enumerate(olds)), dict(enumerate(news))
        self.every = news
        self.all = olds
        self.place = {n: files.there(old) for n, old in self.olds.items()}
        self.packages()
        self.same_line()
        self.same_part()
        self.without_lines()
        self.moved()
        self.same_id()
        self.grouped()

    def take(self, old, new, *notes):
        """One pair. Several places can come from one old result that named them all."""
        self.olds.pop(old, None)
        self.pairs[new] = self.all[old]
        self.notes[new] += notes
        del self.news[new]

    def by_kind(self, which):
        found = defaultdict(list)
        for number, item in which.items():
            found[kind(item)].append(number)
        return found

    def closest(self, olds, news, *notes):
        """Pair what has the most in common first, and the rest in its order."""

        def distance(pair):
            one, two = self.all[pair[0]], self.news[pair[1]]
            return (
                one.get("subject") != two.get("subject"),
                one["api"] != two["api"],
                one["id"] != two["id"],
                *pair,
            )

        pairs = zip(olds, news, strict=False)
        if len(olds) * len(news) <= MOST_PAIRS:
            pairs = sorted(((o, n) for o in olds for n in news), key=distance)
        for old, new in pairs:
            if old in self.olds and new in self.news:
                self.take(old, new, *notes)

    def packages(self):
        news = self.by_kind(self.news)
        for key, olds in self.by_kind(self.olds).items():
            if key[0] != PACKAGE:
                continue
            for same_file in (True, False):
                for old in olds:
                    fits = [
                        new
                        for new in news[key]
                        if new in self.news and old in self.olds
                        if self._list(self.olds[old], self.news[new], same_file)
                    ]
                    if not fits:
                        continue
                    text = self.olds[old]["subject"]
                    fits.sort(key=lambda n, t=text: self.news[n]["subject"] != t)
                    version = text.rpartition(" ")[2]
                    note = OTHER_VERSION.format(version)
                    same = self.news[fits[0]]["subject"] == text
                    self.take(old, fits[0], *(() if same else (note,)))

    def _list(self, old, new, same):
        """Whether two results are in the same list, or in one that took its place."""
        path = self.files.path(old["path"])
        if same:
            return path == new["path"]
        return path not in self.files.now.files and not self.files.now.reason(path)

    def _near(self, whole):
        news = defaultdict(list)
        for number, item in self.news.items():
            news[kind(item), item["path"]].append(number)
        parts = defaultdict(list)
        for number, item in self.olds.items():
            place = self.place[number]
            if kind(item)[0] == PACKAGE or place is None:
                continue
            path, first, last = place
            exact = self.files.compared(item["path"]).kept(item["line"])
            if exact != whole:
                parts[kind(item), path, first, last].append(number)
        for (key, path, first, last), olds in parts.items():
            fits = [n for n in news[key, path] if first <= self.news_line(n) <= last]
            yield olds, [n for n in fits if n in self.news]

    def news_line(self, number):
        item = self.news.get(number)
        return item["line"] if item else 0

    def same_line(self):
        for olds, news in self._near(False):
            self.closest(olds, news)

    def same_part(self):
        for olds, news in self._near(True):
            unclear = len(olds) != len(news) and olds and news
            self.closest(olds, news, WHICH if unclear else CHANGED)
            for new in news if unclear else ():
                if new in self.news:
                    self.notes[new].append(WHICH)

    def without_lines(self):
        """Files whose lines cannot be compared: only the kind and the order are left."""
        news = defaultdict(list)
        for number, item in self.news.items():
            news[kind(item), item["path"]].append(number)
        parts = defaultdict(list)
        for number, item in self.olds.items():
            if self.place[number] is None and kind(item)[0] != PACKAGE:
                path = self.files.path(item["path"])
                parts[kind(item), path].append(number)
        for key, olds in parts.items():
            fits = [n for n in news[key] if n in self.news]
            unclear = len(olds) != len(fits)
            self.closest(olds, fits, *((WHICH,) if unclear else ()))

    def lost(self, number):
        """Whether the code of an old result is no longer in its file."""
        old, place = self.olds[number], self.place[number]
        if place is None:
            return self.files._lost(self.files.path(old["path"]))
        return not self.files.compared(old["path"]).kept(old["line"])

    def moved(self):
        """Code that was cut out at one place and put in at another."""
        fresh = defaultdict(list)
        for number, item in self.news.items():
            if kind(item)[0] != PACKAGE and self.files.known(item) is False:
                its = around(self.files.marks(item["path"]), item["line"])
                fresh[kind(item), its[2]].append((number, its))
        for number in [*self.olds] if fresh else ():
            old = self.olds[number]
            text = self.files.before.files.get(old["path"])
            if kind(old)[0] == PACKAGE or not text or not self.lost(number):
                continue
            mine = around(numbers(text), old["line"])
            for new, its in fresh[kind(old), mine[2]] if mine[2] else ():
                same = sum(a == b and bool(a) for a, b in zip(mine, its, strict=True))
                if new in self.news and same > 2:
                    self.take(number, new, {"text": MOVED_HERE, "place": _spot(old)})
                    break

    def same_id(self):
        """What the scan itself calls the same result is never gone and new at once."""
        news = {item["id"]: number for number, item in self.news.items()}
        for number, old in [*self.olds.items()]:
            if (new := news.get(old["id"])) in self.news:
                self.take(number, new, SAME_ID)

    def grouped(self):
        """One result can stand for several places. The others are not new later."""
        named, first = defaultdict(list), {}
        several = Counter(item.get("class") for item in self.all)
        for number, old in enumerate(self.all):
            if (rule := old.get("class")) in (None, PACKAGE):
                continue
            first.setdefault(rule, number)
            places = [(s["path"], s["line"]) for s in _steps(old)]
            places += [(p, int(n)) for p, n in NAMED.findall(old.get("note") or "")]
            for path, line in places:
                own = (path, line) == (old["path"], old["line"])
                lines = self.files.compared(path)
                if own and lines and not lines.kept(line):
                    continue
                if place := self.files.there({"path": path, "line": line}):
                    named[rule, place[0]].append((*place[1:], number))
        for new, item in [*self.news.items()]:
            rule, line = item.get("class"), item["line"]
            asks = rule in (SIGN_IN, FRAME) and self.files.known(item)
            for start, end, number in named[rule, item["path"]]:
                if start <= line <= end:
                    self.take(number, new, SEVERAL)
                    break
            else:
                if asks and (several[rule] == 1 or self._shares(item, named)):
                    self.take(first[rule], new, PERHAPS_SEVERAL)

    def _shares(self, item, named):
        """Whether an old question ended at the same helper as this one."""
        end = (_steps(item) or [item])[-1]
        places = named[item["class"], end["path"]]
        return any(start == end["line"] == last for start, last, _ in places)


def _spot(item):
    return {"path": item["path"], "line": item["line"]}


def _gone(item, files, now):
    """What became of the code, as far as this scan can tell."""
    old = item["path"]
    path = files.path(old)
    if kind(item)[0] == PACKAGE:
        if path not in now.files:
            return "The list of packages is no longer there."
        return "The list no longer has this version, or it has no known advisory."
    if files._lost(path):
        return "The file is no longer there."
    text = "The code there was changed."
    if (place := files.there(item)) is None:
        text = "The scan no longer reports it."
    elif files.compared(old).kept(item["line"]):
        # A check in between can have seen the change without being sure of the result.
        text = "The line looks the same, and the scan no longer reports it. The change was somewhere else, or only in a value. Ask your assistant which change did it."
        text = item.get("became", text)
    elif place[1] > place[2]:
        text = "The code is no longer there."
    return text


def _unseen(item, files, now, other):
    """Why an old result that this scan does not show is not called gone, or None."""
    path = files.path(item["path"])
    if is_test(path) and not item["test_code"]:
        return {"path": path, "text": IN_TESTS}
    if not files._lost(path):
        ways = [files.path(step["path"]) for step in _steps(item)]
        return doubt(item, [path, *ways], now, other)
    for name, number in sorted(now.copied.items()):
        if number > other.copied.get(name, 0):
            return {"path": name, "text": MOVED}
    if now.cut:
        return {"path": None, "text": REACHED}
    # Its code can be in another file now, where only a whole scan would see it.
    if why := _whole(item, now, other):
        return why
    if kind(item)[0] == PACKAGE:
        return _package_doubt(path, now, other, True)
    return _elsewhere(item, now, other)


def _hidden(before, now):
    """Where lost code could be without any other sign: files that were not read last time
    either, and folders that are never read. Neither is a reason to doubt a result,
    because then no result could ever be gone. Folders of version control are not named:
    every commit changes them."""
    files = sorted(now.code_unread().keys() & before.code_unread().keys())
    return files + sorted(p for p, why in now.unread.items() if why in NEVER_READ)


def _remarks(files, before, now, moved):
    """What changed for the whole project and can make results disappear.

    moved: whether code of a result that is gone could have been moved."""
    if moved and (places := _hidden(before, now)):
        more = len(places) - MOST_NAMED
        text = ", ".join(places[:MOST_NAMED]) + (
            f" and {more} more" if more > 0 else ""
        )
        yield f"Code of results that are gone is not at its place any more. If it was moved into one of these, this scan cannot see it: {text}."
    lost = [path for path in before.files if files._lost(path)]
    lost = [path for path in lost if path not in files.renamed]
    if lost:
        have = "is" if len(lost) == 1 else "are"
        yield f"{many(len(lost), 'file')} that the last check read {have} no longer there."
    more = sum(max(0, n - before.copied.get(p, 0)) for p, n in now.copied.items())
    if more:
        have = "is" if more == 1 else "are"
        yield f"{many(more, 'file')} more than last time {have} left out on purpose, such as copies of foreign code. Your own code must not be there."


def compare(before, now, earlier):
    """Return (the comparison for the report, what to keep for the next one).

    before and now: (report, state). earlier: what to say about the last check.
    """
    before, now = Side(*before), Side(*now)
    files, name = _Files(before, now), earlier["earlier"]
    held = before.report.get("comparison") or {}
    waiting = [entry for entry in held.get(OPEN, ()) if "item" in entry]
    known = _every(before.report)
    seen = [name] * len(known) + [entry["seen"] for entry in waiting]
    match = _Match([*known, *(e["item"] for e in waiting)], _every(now.report), files)
    groups, kept, origins = {name: [] for name in GROUPS}, {}, {}
    for new, old in match.pairs.items():
        item, notes = match.every[new], match.notes[new]
        if item["test_code"] and not old["test_code"]:
            notes.append(TESTS_NOW)
        if not item.get("answered"):
            groups[STILL].append(
                {"id": item["id"], "was": _spot(old), "notes": [*map(_note, notes)]}
            )
    gone = []
    for number, item in match.olds.items():
        if item.get("answered"):
            continue
        origin = seen[number]
        other = before if origin == name else Seen(before.origins[origin])
        if (why := _unseen(item, files, now, other)) is None:
            gone.append(number)
            continue
        origins[origin] = other.held()
        place, text = files.there(item), before.files.get(item["path"])
        if place:
            if not files.compared(item["path"]).kept(item["line"]):
                item = item | {"became": _gone(item, files, now)}
            item = item | {"path": place[0], "line": max(1, place[1])}
        elif text := text or before.kept.get(item["path"]):
            kept[item["path"]] = text
        groups[OPEN].append({"item": item, "reason": why, "seen": origin})
    for number, item in match.news.items():
        if item.get("answered"):
            continue
        entry = {"id": item["id"], "notes": [*map(_note, match.notes[number])]}
        if why := None if files.added(item) else _unsure(item, files, before, now):
            groups[OPEN].append(entry | {"reason": why})
            continue
        entry["notes"] += _about_new(item, match, gone, files, before, now)
        groups[NEW].append(entry)
    for number in gone:
        item = match.olds[number]
        groups[GONE].append(
            _spot(item)
            | {
                "id": item["id"],
                "title": _title(item),
                "severity": item.get("severity"),
                "subject": item.get("subject"),
                "now": files.renamed.get(item["path"]),
                "text": _gone(item, files, now),
            }
        )
    order = {item["id"]: number for number, item in enumerate(match.every)}
    for part in (NEW, STILL):
        groups[part].sort(key=lambda entry: order[entry["id"]])
    result = earlier | {"counts": {part: len(groups[part]) for part in GROUPS}}
    moved = any(kind(match.olds[n])[0] != PACKAGE and match.lost(n) for n in gone)
    result |= groups | {"remarks": [*_remarks(files, before, now, moved)]}
    result["nothing_moved"] = not groups[NEW] and all(
        entry.get("seen", name) != name for entry in groups[OPEN]
    )
    result["nothing_moved"] &= not groups[GONE]
    # It may be a new one, which nobody has worked on yet.
    result["nothing_moved"] &= not any(
        note["text"] == SAME_ID for entry in groups[STILL] for note in entry["notes"]
    )
    changed = held.get("code_changed", False) or before.files != now.files
    result["code_changed"] = changed
    return result, {"kept": kept, "seen": origins}


def _unsure(item, files, before, now):
    """Why it is not known whether a result is new."""
    old = files.origin.get(item["path"], item["path"])
    ways = [files.origin.get(s["path"], s["path"]) for s in _steps(item)]
    # A file that was not there before says nothing against a result.
    paths = [p for p in (old, *ways) if p in before.files or before.reason(p)]
    return doubt(item, paths or [old], before, now, older=False)


def _about_new(item, match, gone, files, before, now):
    """What a person should know about a new result before blaming the last change."""
    if kind(item)[0] == PACKAGE:
        for index in _indexes(item["path"]):
            if before.advisories.get(index, "") < now.advisories.get(index, ""):
                yield {"text": NEWER, "place": None}
        return
    for number in gone:
        old, place = match.olds[number], match.place[number]
        if place and place[0] == item["path"] and place[1] == item["line"] == place[2]:
            text = OTHER_REASON.format(_title(old))
            yield {"text": text, "place": None}
            return
    known = files.known(item)
    if known is not False:
        yield {"text": LINE_KNOWN if known else UNSEEN, "place": None}
        return
    for number in gone:
        if kind(match.olds[number]) == kind(item) and match.lost(number):
            yield {"text": PERHAPS_MOVED, "place": _spot(match.olds[number])}
            return


def _note(note):
    return note if isinstance(note, dict) else {"text": note, "place": None}


def said(note, name=None):
    """A note as text. name: how to write a place down, or it is written as it is."""
    place = note["place"]
    return note["text"].format((name or where)(place)) if place else note["text"]


def after(key, report, state):
    """Compare a new check with the record of an earlier one."""
    with crypto_store.opened(key, crypto_store.CHECK_STATE) as (before, held):
        said = {"earlier": key, "date": before["date"]}
        return compare((before, _read(held)), (report, state), said)


def written(key, state):
    """The state as a file. Lists hold the paths, because recovery takes some names of
    fields for the ID of a record, and a file can have any name."""
    pairs = {name: [*map(list, state[name].items())] for name in ("files", "kept")}
    return encode({"record_id": key} | state | pairs)


def _read(data):
    """The state of an earlier check. Before 0.6 there was none."""
    if data is None:
        return {}
    state = json.loads(data)
    return state | {name: dict(state[name]) for name in ("files", "kept")}


def left(report):
    """What is still open: (to do now, in test code only, cryptography for later)."""
    now, tests, later = [], [], []
    for item in items(report):
        if item["test_code"]:
            tests.append(item)
        elif "classes" in item and OUTDATED not in item["classes"]:
            later.append(item)
        else:
            now.append(item)
    return now, tests, later
