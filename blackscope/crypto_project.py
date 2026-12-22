"""Follow names and values from file to file, for the cryptography scan.

crypto_flow followed each file alone before. Here a file is followed once more together
with statements of other files, if one of its calls needs a value that it does not show,
or if it gets something of a library from another file. What its calls then show replaces
what the file showed alone.

Nothing is imported or run. An import is only looked up in the list of files that were
read, so nothing outside the directory is ever reached.
"""

import heapq
import re
import time
import zlib
from collections import OrderedDict, defaultdict, deque
from dataclasses import replace

from . import crypto_go, crypto_java, crypto_javascript, crypto_python, weakness_names
from .crypto_analysis import COMPLEX, UNUSED
from .crypto_catalog import UNKNOWN
from .crypto_flow import (
    ENOUGH,
    LINES,
    Module,
    Type,
    Unit,
    joined,
    merged,
    options,
    steady,
)
from .crypto_go_reader import Given
from .crypto_go_reader import module as plain
from .crypto_java_syntax import Names as Names_
from .crypto_outline import around, holder, member, without
from .weakness import File as Source
from .weakness_names import Module as Listed
from .weakness_names import Names

LANGUAGES = {
    "python": crypto_python,
    "javascript": crypto_javascript,
    "typescript": crypto_javascript,
    "java": crypto_java,
    "go": crypto_go,
}
SETTINGS, MODULES = "settings", "modules"
MODULE = re.compile(rb"^module[ \t]+[\"`]?([^\s\"`]{1,400})", re.M)
MAX_NODES = 30_000  # of other files that are followed with one file
MAX_FILES = 150  # that are followed with one file
MAX_APART = 4_000  # of other files, or the objects of a class share their fields
MAX_DEEP = 4  # how many functions lie between a call and what it uses at most
MAX_FAR = 5  # how many files lie between a file and one that uses it at most
MAX_ROUNDS = 4
MAX_CALLERS = 300  # places that name one function
MAX_KEPT = 64 * 1024 * 1024  # bytes of packed source
MAX_READ = 400_000  # nodes that stay in memory
MAX_HOPS = 10
MAX_ORIGINS = 50
ALL = "*"  # what a file gives as a whole, with module.exports
SECONDS = 20  # for one file with what belongs to it
MAX_SECONDS = 120  # for one family of languages, in each process


class File:
    """One file. number: its lines begin at number * LINES if several are followed."""

    def __init__(self, path, analysis, content):
        self.path, self.number, self.analysis = path, 0, analysis
        self.outline, self.packed = analysis.outline, zlib.compress(content, 1)
        self.sets, self.loads, self.exports = {}, {}, {}
        self.stars, self.passed, self.whole = [], [], False
        self.opening = set()  # the parts that import everything of a module
        for index, part in enumerate(self.outline.parts):
            for name in part.names:
                self.sets.setdefault(name, []).append(index)
                first = name.partition(".")[0]
                self.whole = self.whole or first in ("module", "exports")
            for name, module, inner in part.loads:
                self.loads.setdefault(name, (module, inner, index))
                if name in (None, "*") and inner == "":
                    self.stars.append(module)
                    self.opening.add(index)
        for name, local, target in self.outline.exports:
            if name == "*":
                self.passed.append(target)
            else:
                self.exports.setdefault(name, (local, target))

    def words(self):
        """Every name that is used somewhere in the file."""
        parts = self.outline.parts
        found = {word for part in parts for word in part.words}
        return found.union(*(m.words for part in parts for m in part.members))

    def at(self, line):
        """(number of the part, number of the method or None) for each part at a line."""
        for index, part in enumerate(self.outline.parts):
            if any(m.first <= line <= m.last for m in part.members):
                for number, inner in enumerate(part.members):
                    if inner.first <= line <= inner.last:
                        yield index, number
            elif part.first <= line <= part.last:
                yield index, None


class Project:
    """All files of a family of languages that can import each other."""

    def __init__(self, language, files, settings):
        self.language, self.reader = language, LANGUAGES[language]
        self.files = files
        self.python, self.go = language == "python", language == "go"
        self.by_path = {file.path: file for file in files}
        listed = {file.path: Listed(language) for file in files}
        self.names = Names({**settings, **listed})
        self.nodes, self.held = OrderedDict(), 0
        self.beside = {file.number: self._around(file) for file in files}
        self.slices = {}
        self.importers = self._importers()
        self.index, self.writers = self._index(), self._writers()
        self.takers = self._takers()

    # Files

    def read(self, file):
        """The statements of a file. The ones that were used last stay in memory."""
        found = self.nodes.get(file.number)
        if found is None:
            content = zlib.decompress(file.packed)
            found = self.parse(file, content)
            self.nodes[file.number] = found
            self.held += sum(part.size for part in file.outline.parts)
        self.nodes.move_to_end(file.number)
        return found

    def parse(self, file, content):
        return self.reader.read(file.path, content, file.number * LINES)

    def forget(self):
        while self.held > MAX_READ and len(self.nodes) > 1:
            number, _ = self.nodes.popitem(last=False)
            self.held -= sum(part.size for part in self.files[number].outline.parts)

    # Names

    def locate(self, file, module):
        """The file that a module name stands for in this file, or None."""
        path = self.names.locate(file.path, module) if module else None
        return self.by_path.get(path)

    def split(self, file, target):
        """(File or None, what is left) of a.b.c, which can be a module or a name."""
        level = len(target) - len(target.lstrip("."))
        parts = target[level:].split(".") if target[level:] else []
        for size in range(len(parts), -1 if level else 0, -1):
            found = self.locate(file, "." * level + ".".join(parts[:size]))
            if found is not None:
                return found, parts[size:]
        return None, parts

    def below(self, file, name):
        """The module of a package of Python, or None."""
        folder, _, last = file.path.rpartition("/")
        if last not in ("__init__.py", "__init__.pyi"):
            return None
        return self.by_path.get(
            self.names._python_at(f"{folder}/{name}" if folder else name)
        )

    def known(self, module):
        """Whether this is a library with rules. It stays one, whatever a file says."""
        rules = self.reader.RULES
        return module[:1] != "." and rules.library(module) is not None

    def loaded(self, file, module, inner):
        """(File, name or "" for the module) that an import gives, or None."""
        if self.known(module):
            return None
        if not self.python:
            found = self.locate(file, module)
            return (found, inner or "") if found else None
        found, rest = self.split(file, module)
        if found is None or len(rest) > 1:
            return None
        return found, rest[0] if rest else ""

    def near(self, file, word):
        """(File, name) that a word stands for without an import of its own, or None."""
        return None

    def all(self, file, name):
        """The same for each file that has it."""
        return [(file, name)]

    def offered(self, file):
        """The names that other files can get from this one."""
        return {*file.sets, *file.exports, *file.loads}

    def _importers(self):
        """{number of a file: {number of a file that imports from it: None}}"""
        result = defaultdict(dict)
        for file in self.files:
            targets = [*self.beside[file.number]]
            targets += [
                self.loaded(file, module, inner)
                for part in file.outline.parts
                for item in (part, *part.members)
                for _, module, inner in item.loads
            ]
            targets += [
                self.loaded(file, target, None)
                for _, _, target in file.outline.exports
                if target
            ]
            for found in [
                item for found in targets if found for item in self.all(*found)
            ]:
                if found[0] is not file:
                    result[found[0].number][file.number] = None
                    inner = found[1] and self.python and self.below(*found)
                    if inner:
                        result[inner.number][file.number] = None
        return result

    def _around(self, file):
        """What the words of a file stand for without an import of their own."""
        return {
            found: None for w in sorted(file.words()) if (found := self.near(file, w))
        }

    def origins(self, file, name):
        """Every (File, name) that a name of a file can stand for, through others."""
        found, waiting = {}, [(file, name)]
        while waiting and len(found) < MAX_ORIGINS:
            file, name = place = waiting.pop()
            if place in found:
                continue
            found[place] = None
            local, target = file.exports.get(name, (name, None))
            if target:
                other = self.locate(file, target)
                waiting += [(other, local)] if other else []
                continue
            if local != name and local:
                found[file, local] = None
            if local in file.sets:
                continue
            if local in file.loads:
                module, inner, _ = file.loads[local]
                other = self.loaded(file, module, inner)
                waiting += [other] if other else []
                continue
            if file.whole:
                found[file, ALL] = None
            for target in file.passed:
                other = self.locate(file, target)
                waiting += [(other, name)] if other else []
            for module in file.stars:
                other = self.loaded(file, module, None)
                waiting += [(other[0], name)] if other else []
            inner = self.below(file, name) if self.python else None
            waiting += [(inner, "")] if inner else []
        return found

    def _takers(self):
        """{(number of a file, name): {number of a file that gets it, also through
        others: the names it has there}}"""
        result = defaultdict(lambda: defaultdict(set))
        for file in self.files:
            wanted = defaultdict(set)
            for part in file.outline.parts:
                for item in (part, *part.members):
                    for own, module, inner in item.loads:
                        found = self.loaded(file, module, inner)
                        for one in self.all(*found) if found else ():
                            wanted[one].update((own,) if own else ())
            for found in self.beside[file.number]:
                wanted[found].add(found[1])
            for (other, name), names in wanted.items():
                places = self.origins(other, name)
                for one, inner in [*places]:
                    if not inner:
                        words = file.words()
                        offered = self.offered(one)
                        some = words if one.passed or one.stars else words & offered
                        for word in sorted(some)[:MAX_CALLERS]:
                            places.update(self.origins(one, word))
                for one, inner in places:
                    result[one.number, inner][file.number] |= names or {inner}
        return result

    def users(self, file, name=None):
        """{number: distance} of files that import this one, also through others."""
        found, waiting = {file.number: 0}, deque([file.number])
        while waiting:
            number = waiting.popleft()
            if found[number] < MAX_FAR:
                for other in self.importers.get(number, ()):
                    if other not in found:
                        found[other] = found[number] + 1
                        waiting.append(other)
        return found

    def taking(self, file, names, wanted):
        """The files that get one of these names, see Flow.carried.

        The names that they have for them are added to wanted.
        """
        found = {}
        for name, members in names.items():
            keys = [(file.number, name)]
            keys += [(file.number, ALL)] if file.whole else []
            for key in keys:
                for number, local in self.takers.get(key, {}).items():
                    other = self.files[number]
                    if members is None or not other.words().isdisjoint(members):
                        found[number] = other
                        wanted[number] |= local
        return found.values()

    def _common(self):
        """Names of methods that several classes of the project have."""
        seen, found = set(), set()
        for file in self.files:
            for part in file.outline.parts:
                names = {name for member in part.members for name in member.names}
                names |= {
                    n.partition(".")[2] for n in part.names if self.go and "." in n
                }
                found |= names & seen
                seen |= names
        return found

    def knows(self, number, file):
        """Whether a file imports from this one, without others in between."""
        return number == file.number or number in self.importers.get(file.number, ())

    def renamed_in(self, file, names):
        """[(1, place, name)] of what uses something of this file under another name."""
        keys = {name: None for name in names}
        for name, (local, target) in file.exports.items():
            if local in keys and not target:
                keys[name] = None
        for name in names:
            first, _, last = name.partition(".")
            if first in ("module", "exports"):
                last = "" if last in ("", "exports") else last.rpartition(".")[2]
                keys |= {last: None, ALL: None}
        found = {}
        for key in keys:
            for number, own in self.takers.get((file.number, key), {}).items():
                other = self.files[number] if number != file.number else None
                for word in own - {key, "", ALL} if other else ():
                    for index, part in enumerate(other.outline.parts):
                        for inner, item in ((None, part), *enumerate(part.members)):
                            if word in item.words:
                                found[1, (number, index, inner), word] = None
        return [*found]

    def renamed(self, number, file, words):
        """Whether a file has something of this one under one of these names, as with
        const settings = require("./config")."""
        other = self.files[number]
        for name in other.loads.keys() & words:
            found = self.loaded(other, *other.loads[name][:2])
            if found and found[0] is file and name not in file.sets:
                return True
        return False

    def together(self, number, file):
        """Whether two files share the names at their top, as in a package of Go."""
        package = self.go and self.files[number].outline.package
        return number == file.number or package == file.outline.package

    def _index(self):
        """Where each name is used that some file of the project sets."""
        wanted = {name.rpartition(".")[2] for file in self.files for name in file.sets}
        for file in self.files:
            for part in file.outline.parts:
                wanted.update(part.offers)
                wanted.update(name for m in part.members for name in m.names)
        found = defaultdict(list)
        self.common = self._common()
        for file in self.files:
            for index, part in enumerate(file.outline.parts):
                for word in wanted.intersection(part.words):
                    found[word].append((file.number, index, None))
                for number, inner in enumerate(part.members):
                    for word in wanted.intersection(inner.words):
                        found[word].append((file.number, index, number))
        return found

    def around(self, item, names):
        """The words of a part that decide what these names get, see crypto_outline."""
        key = item, names
        if key not in self.slices:
            number, index, inner = item
            node = self.read(self.files[number])[0][index]
            node = node if inner is None else member(node, inner)
            self.slices[key] = tuple(sorted(around(node, names)))
        return self.slices[key]

    def _writers(self):
        """The parts that set a name from outside, by that name."""
        wanted = {
            name
            for file in self.files
            for part in file.outline.parts
            for name in (*part.names, *part.fields)
        }
        found = defaultdict(list)
        for file in self.files:
            for index, part in enumerate(file.outline.parts):
                for number, item in ((None, part), *enumerate(part.members)):
                    for name in wanted.intersection((*item.writes, *item.outward)):
                        found[name].append((file.number, index, number))
        return found


class Packages(Project):
    """Files of Java. All classes of a package see each other."""

    def __init__(self, language, files, settings):
        self.packages, self.outside = defaultdict(dict), Names_()
        for file in files:
            for name in file.sets:
                self.packages[file.outline.package].setdefault(name, file)
            self.outside.add(file.outline.given)
        self.outside.settle()
        super().__init__(language, files, settings)

    def parse(self, file, content):
        start = file.number * LINES
        return self.reader.read(file.path, content, start, self.outside)

    def loaded(self, file, module, inner):
        if self.known(module):
            return None
        parts = module.split(".")
        for size in range(len(parts) - 1, 0, -1):
            found = self.packages.get(".".join(parts[:size]), {}).get(parts[size])
            if found:
                return found, parts[size]
        return None

    def near(self, file, word):
        if word in file.sets or word in file.loads:
            return None
        for package in (file.outline.package, *file.stars):
            found = self.packages.get(package, {}).get(word)
            if found:
                return found, word
        return None


class Folders(Packages):
    """Files of Go. A package is a folder, and what it is called stands in its files."""

    def __init__(self, language, files, settings):
        self.modules = {}  # the folder of each module, by the name that imports have
        for path, name in sorted(settings.items()):
            self.modules.setdefault(name, path.rpartition("/")[0])
        self.packages, self.outside = defaultdict(dict), defaultdict(Given)
        self.inside, self.methods = defaultdict(list), defaultdict(list)
        self.folders = {}  # the first file of the package that an import gives
        for file in files:
            package = file.outline.package
            self.inside[package].append(file)
            self.outside[package].add(file.outline.given)
            folder, _, name = package.rpartition(" ")
            if not file.path.endswith("_test.go") and name != "main":
                self.folders.setdefault(folder, file)
            for name, places in file.sets.items():
                self.packages[package].setdefault(name, []).append(file)
                kind, _, method = name.partition(".")
                if method:
                    found = [((file.number, index, None), method) for index in places]
                    self.methods[package, kind] += found
        self.names_ = {}
        for file in files:
            for name, (target, _, index) in [*file.loads.items()]:
                found = self.folder(target) if name else None
                if found:
                    called = found.outline.package.rpartition(" ")[2]
                    self.names_[target] = called
                    if name == plain(target).rpartition("/")[2]:
                        file.loads.setdefault(called, (target, "", index))
        Project.__init__(self, language, files, {})

    def parse(self, file, content):
        start, outside = file.number * LINES, self.outside[file.outline.package]
        return self.reader.read(file.path, content, start, outside, self.names_)

    def folder(self, target):
        """The first file of the package with this import path, or None."""
        name, rest = target, ""
        for _ in range(MAX_ORIGINS):
            if name in self.modules:
                path = "/".join(part for part in (self.modules[name], rest) if part)
                return self.folders.get(path)
            name, _, last = name.rpartition("/")
            if not name:
                return None
            rest = f"{last}/{rest}" if rest else last
        return None

    def loaded(self, file, module, inner):
        found = None if self.known(module) else self.folder(module)
        return (found, "") if found else None

    def near(self, file, word):
        if word in file.loads:
            return None
        packages = [file.outline.package]
        packages += [f.outline.package for m in file.stars if (f := self.folder(m))]
        for package in packages:
            for found in self.packages[package].get(word, ()):
                if found is not file:
                    return found, word
        return None

    def all(self, file, name):
        package = file.outline.package
        found = self.packages[package].get(name, ()) if name else self.inside[package]
        return [(one, name) for one in found]

    def offered(self, file):
        return {name for name in file.sets if name.rpartition(".")[2][:1].isupper()}

    def users(self, file, name=None):
        if name is None or name.rpartition(".")[2][:1].isupper():
            return super().users(file)
        return {
            one.number: int(one is not file)
            for one in self.inside[file.outline.package]
        }

    def _importers(self):
        """The files of a package use each other, also where only a method is used."""
        result = super()._importers()
        for some in self.inside.values():
            for file in some:
                result[file.number].update(
                    (f.number, None) for f in some if f is not file
                )
        return result


class Group:
    """The statements that are followed with one file, and what its names stand for.

    A part of another file is known by its number and the number of a method, or None.
    """

    def __init__(self, project, core, names=frozenset()):
        """names: imported names that matter although no call asks for a value."""
        self.project, self.core, self.exact = project, core, True
        self.parts = {core.number: None}  # None: all of it
        self.size = self.count = 0
        self.cut = False
        self.waiting, self.seen, self.words = [], set(), defaultdict(set)
        self.unused = defaultdict(list)  # methods that no name calls so far
        self.called = set()
        # The names because of which a part is here, if only what they get matters.
        self.partly, self.looked = {}, {}
        self.kept, self.passes, self.modules = None, None, {}
        for index, part in enumerate(core.outline.parts):
            for number, item in ((None, part), *enumerate(part.members)):
                if not names.isdisjoint(item.names):
                    self.include((core.number, index, number), 0)
                for name in sorted(names.intersection(item.words)):
                    self.include((core.number, index, number), 0, name)

    # What belongs together

    def open(self, item, depth):
        """Look for what this part uses, later."""
        if item not in self.seen:
            self.seen.add(item)
            self.count += 1
            heapq.heappush(self.waiting, (depth, self.count, item))

    def part(self, item):
        number, index, inner = item
        part = self.project.files[number].outline.parts[index]
        return part if inner is None else part.members[inner]

    def include(self, item, depth, name=None):
        """Follow this part as well, unless there is too much already.

        name: only what the part passes to this, or sets it to, matters.
        """
        if item in self.partly and name not in self.partly[item]:
            # It was looked at for something else, or it matters as a whole now.
            self.seen.discard(item)
        if item in self.seen:
            return
        if name is None:
            self.partly.pop(item, None)
        else:
            self.partly.setdefault(item, set()).add(name)
        number, index, inner = item
        if self.parts.get(number, ()) is None:
            self.seen_in(item, depth)
            return
        known = self.parts.setdefault(number, {})
        there = index in known and (inner is None or inner in known[index])
        size = 0 if there else self.part(item).size
        if inner is not None and index not in known:
            size += self.part((number, index, None)).size
        if self.size + size > MAX_NODES or len(self.parts) > MAX_FILES:
            if not known:
                del self.parts[number]
            self.cut = True
            return
        self.size += size
        methods = known.setdefault(index, set())
        if inner is not None:
            methods.add(inner)
        self.seen_in(item, depth)

    def seen_in(self, item, depth):
        """Look for what a part uses. The methods of a class count if they are named."""
        number, index, inner = item
        if inner is not None:
            self.open((number, index, None), depth)
        else:
            whole = self.project.files[number].outline.parts[index]
            for place, member in enumerate(whole.members):
                (name,) = member.names
                if self.named(name, number):
                    self.include((number, index, place), depth + 1)
                else:
                    self.unused[name].append((number, index, place))
        self.open(item, depth)

    def writers(self, file, part, depth):
        """Add what sets a variable or a field of a class from somewhere else."""
        for name in (*part.names, *part.fields):
            for place in self.project.writers.get(name, ())[:MAX_CALLERS]:
                other = self.part(place)
                if name in other.outward and name in part.names:
                    near = self.project.together(place[0], file)
                elif name in other.writes and self.project.knows(place[0], file):
                    near = (
                        name in part.names
                        or any(n in other.words for n in part.names)
                        or self.project.renamed(place[0], file, other.words)
                    )
                else:
                    near = False
                if near:
                    self.include(place, depth + 1, name)

    def named(self, name, number):
        """Whether a part names this method of a file, as far as names can show it."""
        if name not in self.project.common:
            return name in self.words
        file = self.project.files[number]
        return any(self.project.knows(n, file) for n in self.words.get(name, ()))

    def grow(self):
        while self.waiting:
            depth, _, item = heapq.heappop(self.waiting)
            if depth <= MAX_DEEP:
                self.uses(item, depth)

    def uses(self, item, depth):
        """Add what a part needs: names of its own file, and of those it imports."""
        file, part = self.project.files[item[0]], self.part(item)
        if item in self.partly:
            names = frozenset(self.partly[item])
            if names == self.looked.get(item):
                return
            self.looked[item] = names
            part = replace(part, words=self.project.around(item, names))
        elif item[2] is None:
            self.writers(file, part, depth)
        for word in part.words:
            if file.number not in self.words.get(word, ()):
                self.words[word].add(file.number)
                waiting = self.unused.pop(word, ())
                for method in waiting:
                    if self.named(word, method[0]):
                        self.include(method, depth + 1)
                    else:
                        self.unused[word].append(method)
            for index in file.sets.get(word, ()):
                self.include((file.number, index, None), depth + 1)
            if self.project.go and word in file.sets:
                self.want(file, word, part, depth + 1)
                continue
            found = self.project.near(file, word)
            if found:
                self.want(*found, part, depth + 1)
            if word in file.loads:
                module, inner, index = file.loads[word]
                self.load(file, index, module, inner, part, depth)
        for name, module, inner in part.loads:
            if name is None:
                self.load(file, None, module, inner, part, depth)
        for word in part.words if self.project.python else ():
            for module in file.stars:
                found = self.project.loaded(file, module, None)
                if found:
                    self.want(found[0], word, part, depth + 1)

    def load(self, file, index, module, inner, part, depth):
        found = self.project.loaded(file, module, inner)
        if index is not None and (found or self.project.known(module)):
            self.include((file.number, index, None), depth)
        if found:
            self.want(*found, part, depth + 1)

    def want(self, file, name, part, depth, hops=0):
        """Add what a name of a file stands for. No name stands for the module."""
        if hops > MAX_HOPS:
            return
        if self.project.go:
            self.shared(file, (name,) if name else part.words, depth)
            return
        if not name:
            if file.whole:
                self.whole(file, depth)
            for word in part.words:
                if word in file.sets or word in file.exports or word in file.loads:
                    self.want(file, word, part, depth, hops + 1)
                elif self.project.python and (inner := self.project.below(file, word)):
                    self.want(inner, "", part, depth, hops + 1)
            for target in file.passed:
                found = self.project.locate(file, target)
                if found:
                    self.want(found, "", part, depth, hops + 1)
            return
        if name in file.exports:
            local, target = file.exports[name]
            if target:
                found = self.project.locate(file, target)
                if found:
                    self.want(found, local, part, depth, hops + 1)
                return
            if local is None:
                self.values(file, name, depth)
                return
            name = local
        for index in file.sets.get(name, ()):
            self.include((file.number, index, None), depth)
        if name in file.sets:
            for whole, places in file.sets.items():
                if whole.startswith(name + "."):
                    for index in places:
                        self.include((file.number, index, None), depth)
            return
        if name in file.loads:
            module, inner, index = file.loads[name]
            self.include((file.number, index, None), depth)
            found = self.project.loaded(file, module, inner)
            if found:
                self.want(*found, part, depth, hops + 1)
            return
        if file.whole:
            self.whole(file, depth)
        for module in file.stars if self.project.python else ():
            found = self.project.loaded(file, module, None)
            if found:
                index = file.loads[None][2]
                self.include((file.number, index, None), depth)
                self.want(found[0], name, part, depth, hops + 1)
        for target in file.passed:
            found = self.project.locate(file, target)
            if found:
                self.want(found, name, part, depth, hops + 1)
        inner = self.project.below(file, name) if self.project.python else None
        if inner:
            self.want(inner, "", part, depth, hops + 1)

    def shared(self, file, names, depth):
        """Names of a package of Go. The methods of a type count if they are named."""
        package = file.outline.package
        for name in names:
            for found in self.project.packages[package].get(name, ()):
                for index in found.sets[name]:
                    self.include((found.number, index, None), depth)
            for item, method in self.project.methods.get((package, name), ()):
                if self.named(method, item[0]):
                    self.include(item, depth + 1)
                elif item not in self.seen:
                    self.unused[method].append(item)

    def whole(self, file, depth):
        """module.exports = ... and exports.x = ..."""
        for name, places in file.sets.items():
            if name.partition(".")[0] in ("module", "exports"):
                for index in places:
                    self.include((file.number, index, None), depth)

    def values(self, file, name, depth):
        """export default of something without a name"""
        for index, statement in enumerate(self.project.read(file)[0]):
            if getattr(statement, "name", None) == name and hasattr(statement, "local"):
                self.include((file.number, index, None), depth)

    def callers(self, lines):
        """Add what calls the functions around these lines, in every file."""
        more, files = False, self.project.files
        waiting = []
        for line in lines:
            number, line = divmod(line, LINES)
            waiting += [((number, *place), None) for place in files[number].at(line)]
        while waiting:
            item, used = waiting.pop()
            if item in self.called:
                continue
            self.called.add(item)
            self.include(item, 1, used)
            number, index, inner = item
            file, part = files[number], files[number].outline.parts[index]
            names = dict.fromkeys((*part.names, *part.offers))
            if inner is not None:
                names.update(dict.fromkeys(part.members[inner].names))
                for method in part.members:
                    if method.stores:
                        names.update(dict.fromkeys(method.names))
            found = []
            for name in names:
                near = self.project.users(file, name)
                last = name.rpartition(".")[2]
                far = 1 if last in self.project.common else MAX_FAR
                some = [
                    (near[p[0]], p, last)
                    for p in self.project.index.get(last, ())
                    if near.get(p[0], far + 1) <= far and p != item
                ]
                found.append(some)
            found.append(self.project.renamed_in(file, [*names, *part.gives]))
            for some in found:
                if len(some) > MAX_CALLERS:
                    self.cut = True
                some.sort(
                    key=lambda p: (p[0], *p[1][:2], -1 if p[1][2] is None else p[1][2])
                )
                for _, place, last in some[:MAX_CALLERS]:
                    other = files[place[0]].outline.parts[place[1]]
                    if place[0] == number or place[2] is None and other.renames:
                        waiting.append((place, last))
                    if place not in self.seen or place in self.partly:
                        self.include(place, 2, last)
                        more = (
                            more or place in self.seen and place[0] != self.core.number
                        )
        self.grow()
        return more

    # What crypto_flow asks

    def units(self, flow):
        """Yield the statements of each file. It comes after those that it imports."""
        if self.passes is not flow.module:
            self.passes = flow.module  # a new one if the flow starts again
            self.tops, self.values_, self.whole_, self.last = {}, {}, {}, {}
            self.packages = defaultdict(dict)
            for number in self.parts:
                self.tops[number] = {}
                if self.project.language == "javascript":
                    path = self.project.files[number].path
                    for name in ("module", "exports"):
                        self.tops[number][name] = self.module(path, name)
        if self.kept is None:
            self.kept = [(number, self.body(number)) for number in self.ordered()]
        self.asked = {}
        if self.project.go:
            yield from self.folders()
            return
        for number, body in self.kept:
            file, top = self.project.files[number], self.tops[number]
            if file.outline.package is None:
                yield Unit("", body, [top])
                continue
            package = self.packages[file.outline.package]
            yield Unit("", body, [package, top])
            package.update((name, top[name]) for name in file.sets if name in top)

    def folders(self):
        """The files of a package share their names, but not what they import."""
        done = defaultdict(set)
        for number, body in self.kept:
            file = self.project.files[number]
            names = self.packages[file.outline.package]
            self.tops[number] = names
            # Two files for two systems can set the same name.
            before = {n: names[n] for n in file.sets if n in done[file.outline.package]}
            yield Unit("", body, [{}, names])
            for name, value in before.items():
                names[name] = joined([value, names.get(name)])
            done[file.outline.package].update(n for n in file.sets if n in names)

    def body(self, number):
        file, chosen = self.project.files[number], self.parts[number]
        nodes, problem = self.project.read(file)
        self.exact = self.exact and problem is None
        if chosen is None:
            return nodes
        found = []
        for index in sorted(file.opening.union(chosen)):
            node, members = nodes[index], file.outline.parts[index].members
            left_out = set(range(len(members))) - chosen.get(index, set())
            if left_out and holder(node):
                node = without(node, left_out)
            found.append(node)
        return found

    def ordered(self):
        result, seen = [], set()
        stack = [(number, False) for number in [*sorted(self.parts), self.core.number]]
        while stack:
            number, done = stack.pop()
            if done:
                result.append(number)
                continue
            if number in seen:
                continue
            seen.add(number)
            stack.append((number, True))
            file = self.project.files[number]
            found = [self.project.loaded(file, m, i) for m, i, _ in file.loads.values()]
            found = [one for item in found if item for one in self.project.all(*item)]
            for other, _ in (*self.project.beside[number], *found):
                if other.number in self.parts:
                    stack.append((other.number, False))
        return result

    def module(self, path, name=""):
        """The same object each time, so that a pass can see that nothing changed."""
        return self.modules.setdefault((path, name), Module(path, name))

    def file(self, node):
        return self.project.files[node.line // LINES]

    def note(self, key, value):
        """What a file reads from another. That can be set by a third one, later on."""
        known = options(value)
        later = [option for option in self.last.get(key, ()) if option not in known]
        self.asked[key] = {o for o in (*known, *later) if steady(o)}
        return joined([value, *later]) if later else value

    def settle(self, flow):
        """Another pass is needed if there is something now that a file did not get."""
        self.last = {}
        for (number, name), before in self.asked.items():
            value = self.look(flow, self.project.files[number], name)
            now = self.last[number, name] = [o for o in options(value) if steady(o)]
            flow.again = flow.again or not before.issuperset(now)

    def imported(self, flow, node):
        """Give the names of an import their values. Return whether that was done."""
        file, inner = self.file(node), None
        if self.project.go:
            found = self.project.loaded(file, node.target, None)
            if found and node.name is None:
                for name in self.project.packages[found[0].outline.package]:
                    if name[:1].isupper():
                        flow._put(flow.scopes[0], name, self.get(flow, found[0], name))
            elif found:
                flow._put(flow.scopes[0], node.name, self.module(found[0].path))
            return found is not None
        if file.outline.package is not None:
            return self.packaged(flow, file, node)
        if not self.project.python:
            inner = node.target[len(node.full) :].removeprefix(".")
        if node.target[:1] != "." and self.project.known(node.full or node.target):
            return False
        if node.name is None or " " in node.name:
            found = self.project.loaded(file, node.full, None)
            if found and node.name is None:
                self.every(flow, found[0])
            return found is not None
        found = self.project.loaded(file, node.full, inner)
        if found is None:
            return False
        if self.project.python and node.target != node.full:
            # import a.b makes a visible.
            found = self.project.split(file, node.target)[0], ""
            if found[0] is None:
                # A folder without a file of its own. The name is seen from here.
                value = self.module(file.path, node.target)
                flow._put(flow.scopes[-1], node.name, value)
                return True
        value = self.get(flow, *found)
        flow._put(flow.scopes[-1], node.name, value)
        return True

    def packaged(self, flow, file, node):
        """An import of Java: a class, members of one, or a whole package."""
        full, name = node.full, node.name
        found = self.project.loaded(file, full, None)
        if found is None:
            for word, other in self.project.packages.get(full, {}).items():
                if name == "*" and other.number in self.parts:
                    flow._put(flow.scopes[-1], word, self.get(flow, other, word))
            return name == "*" and full in self.project.packages
        value, inside = self.get(flow, *found), full.split(".")
        for part in inside[inside.index(found[1]) + 1 :]:
            kind = next((o for o in options(value) if isinstance(o, Type)), None)
            if kind is None:
                return True
            if part == inside[-1]:
                self.members(flow, kind, part)
            value = kind.names.get(part)
        if name == "*":
            for kind in (o for o in options(value) if isinstance(o, Type)):
                self.members(flow, kind)
        else:
            flow._put(flow.scopes[-1], name, value)
        return True

    @staticmethod
    def members(flow, kind, wanted=None):
        """import static: the names of a class, with the number of parameters."""
        for name, value in [*kind.names.items()]:
            if wanted in (None, name.partition("()")[0]):
                flow._put(flow.scopes[-1], name, value)

    def every(self, flow, file):
        """from x import *"""
        for name in [*self.tops.get(file.number, ())]:
            if name[:1] != "_":
                flow._put(flow.scopes[-1], name, self.get(flow, file, name))

    def required(self, flow, module, node):
        file = self.file(node)
        found = self.project.loaded(file, module, None)
        return self.get(flow, found[0], "") if found else None

    def get(self, flow, file, name):
        return self.note((file.number, name), self.look(flow, file, name))

    def top(self, file):
        """The names of a file, or of all files of a package of Go."""
        if self.project.go:
            return self.packages.get(file.outline.package)
        return self.tops.get(file.number)

    def look(self, flow, file, name, hops=0):
        """What a name of a file holds now. No name stands for the module."""
        number = file.number
        if hops > MAX_HOPS:
            return None
        top, whole = self.top(file) or {}, self.whole_.get(number)
        if not name:
            if whole is not None:
                return whole
            return self.module(file.path)
        if self.project.language != "javascript":
            if name in top:
                return top[name]
            inner = self.project.below(file, name)
            return self.look(flow, inner, "", hops + 1) if inner else None
        if name in file.exports:
            local, target = file.exports[name]
            if target:
                found = self.project.locate(file, target)
                return found and self.look(flow, found, local, hops + 1)
            return top.get(local) if local else self.values_.get((number, name))
        if (number, name) in self.values_:
            return self.values_[number, name]
        if whole is not None:
            if name == "default":
                return whole
            return merged(*(self.field(flow, o, name) for o in options(whole)))
        for target in file.passed:
            found = self.project.locate(file, target)
            value = found and self.look(flow, found, name, hops + 1)
            if value is not None:
                return value
        if name == "default" and file.whole:
            return self.module(file.path)
        return None

    @staticmethod
    def field(flow, option, name):
        return None if isinstance(option, Module) else flow._field(option, name, None)

    def member(self, flow, base, name):
        file = self.project.by_path[base.path]
        if self.project.python and base.name:
            found, rest = self.project.split(file, f"{base.name}.{name}")
            if found:
                return None if rest else self.get(flow, found, "")
            deep = base.name.count(".") > MAX_HOPS
            return None if deep else self.module(base.path, f"{base.name}.{name}")
        if base.name == "module":
            return self.module(base.path, "exports") if name == "exports" else None
        return self.get(flow, file, name)

    def exported(self, flow, node, value):
        if node.value is not None:
            self.values_[self.file(node).number, node.name] = value

    def store(self, flow, base, name, value):
        file = self.project.by_path[base.path]
        if self.project.python or self.project.go:
            top = self.top(file)
            if top is not None:
                flow._put(top, name, joined([top.get(name), value]))
        elif base.name == "module" and name == "exports":
            self.whole_[file.number] = value
        else:
            self.values_[file.number, name] = value


def follow(project, file, names=frozenset()):
    """Return (Shown, what the file carries), or None if nothing belongs to it."""
    group = Group(project, file, names)
    start = [file.number * LINES + line for line in file.analysis.wanting]
    group.callers(start)
    result = None
    for _ in range(MAX_ROUNDS):
        if len(group.parts) < 2:
            return result
        flow = project.reader.follow(group)
        flow.apart = group.size < MAX_APART
        uses = flow.run([])
        if flow.problem == COMPLEX and result:
            # With fewer callers it could be followed.
            result[0].cut = True
            break
        shown = Shown(group, flow, uses)
        result = shown, flow.carried(group.tops[file.number])
        if flow.problem or not group.callers(flow.wanting):
            break
        group.kept = None
    return result


def shows(path, analysis, content):
    """What one file says that matters to others: (kind, value), or None.

    kind is SETTINGS, MODULES or a family of languages that can import each other.
    """
    if analysis is not None and analysis.outline is not None:
        name = analysis.language
        for use in analysis.uses:
            use.caller = None  # It would keep the whole tree of the file.
        name = "javascript" if name == "typescript" else name
        return name, File(path, analysis, content)
    if path.rpartition("/")[2] == "go.mod":
        return MODULES, name_of(content)
    if weakness_names.wants(path, b""):
        return SETTINGS, weakness_names.read(Source(path, content, None))
    return None


def connect(language, files, known, guarded, run, last=lambda path: False):
    """Follow the files of one family of languages together.

    known: {path: what each package.json and tsconfig.json says about names}, or for Go
    the name of the module in each go.mod. guarded: crypto_registry.guarded. run: what
    follows some files of the project, see one_by_one. last: whether a file can wait, if
    there is not enough time for all.
    Return the files whose analysis changed, and the paths of those that belong to more
    than can be followed.
    """
    for number, file in enumerate(files):
        file.number = number
    project, problem = guarded(lambda: _project(language, files, known))
    if problem:
        return [], [file.path for file in files]
    found, cut = _together(project, run(project), last)
    return _replace(project, found), sorted(cut)


def one_by_one(guarded, check):
    """For connect: follow the files in this process. Each one is asked for again if it
    gets more names from others. The answer is what examine gives, or None."""

    def begin(project):
        start = time.process_time()

        def run(todo):
            for number, names in todo:
                check()
                late = time.process_time() - start > MAX_SECONDS
                yield number, None if late else examine(project, guarded, number, names)

        return run

    return begin


def examine(project, guarded, number, names):
    """(Shown or None, what the file carries), or None if it takes too much."""
    file = project.files[number]
    result, problem = guarded(lambda: follow(project, file, names), SECONDS)
    project.forget()
    if problem or result and result[0].broken:
        return None
    shown, carried = result or (None, {})
    for use in (*shown.uses, *shown.others) if shown else ():
        use.caller = None
    return shown, carried


def name_of(content):
    """The name of the module in go.mod, as crypto_go_reader writes import paths."""
    found = MODULE.search(content)
    return found and found[1].decode("utf-8", "replace")


def _project(language, files, settings):
    kind = {"java": Packages, "go": Folders}.get(language, Project)
    return kind(language, files, settings)


def _together(project, run, last):
    """Follow each file that needs others. What they carry can matter to more files."""
    files, found, cut, seen = project.files, {}, set(), {}
    waiting = [file for file in files if file.analysis.wanting]
    names = defaultdict(set)  # what each file gets of a library through others
    for file in files:
        waiting += project.taking(file, file.analysis.carried, names)
    while waiting:
        todo = {
            f.number for f in waiting if seen.get(f.number, -1) < len(names[f.number])
        }
        order = sorted(todo, key=lambda n: (last(files[n].path), n))
        seen.update((number, len(names[number])) for number in order)
        waiting = []
        for number, result in run([(n, frozenset(names[n])) for n in order]):
            file = files[number]
            if result is None:
                cut.add(file.path)
                continue
            shown, carried = result
            if shown is not None:
                found[number] = shown
                if shown.cut:
                    cut.add(file.path)
                waiting += project.taking(file, carried, names)
    return found, cut


class Shown:
    """What is kept of a file that was followed with others.

    uses: those of calls in this file, wherever the algorithm is written. others: those
    of calls in other files, as this file makes them happen. used: hints of
    any file that say a name is not used, although it is.
    """

    def __init__(self, group, flow, uses):
        number, files = group.core.number, group.project.files
        self.cut, self.broken = group.cut, flow.problem == COMPLEX
        self.uses = [use for use in uses if number in use.sites]
        self.others = [use for use in uses if number not in use.sites]
        self.hints = [
            replace(hint, line=hint.line % LINES)
            for hint in flow.hints()
            if hint.line // LINES == number
        ]
        left = {(line, name) for name, line in flow.mentioned.values()}
        self.used = set()
        for other, chosen in group.parts.items():
            for hint in files[other].analysis.hints if chosen else ():
                line = other * LINES + hint.line
                if hint.kind == UNUSED and (line, hint.name) not in left:
                    places = files[other].at(hint.line)
                    if any(
                        n in (None, *chosen.get(i, ()))
                        for i, n in places
                        if i in chosen
                    ):
                        self.used.add((other, hint))


def _replace(project, found):
    """Put what was found together in the place of what each file showed alone."""
    uses, changed = defaultdict(dict), set(found)
    for file in project.files:
        shown = found.get(file.number)
        for use in file.analysis.uses:
            # A comment that is a setting does not take part in this.
            if use.sites and shown is not None and not shown.cut:
                continue
            uses[file.number][use.line, use.column, use.api, use.algorithm] = use
    for shown in found.values():
        for use in shown.uses:
            other, use.line = divmod(use.line, LINES)
            key = use.line, use.column, use.api, use.algorithm
            uses[other][key] = _weaker(uses[other].get(key), use)
            changed.add(other)
    for shown in found.values():
        for use in shown.others:
            _more(uses, changed, use)
    used = set().union(*(shown.used for shown in found.values()))
    changed.update(number for number, _ in used)
    for number in changed:
        analysis = project.files[number].analysis
        hints = found[number].hints if number in found else analysis.hints
        analysis.uses = list(uses[number].values())
        analysis.hints = [hint for hint in hints if (number, hint) not in used]
    return [project.files[number] for number in sorted(changed)]


def _more(uses, changed, use):
    """What a file says about a call in another one, if that knows less by itself."""
    other, line = divmod(use.line, LINES)
    known = uses[other].get((line, use.column, use.api, use.algorithm))
    if known is not None:
        changed.update((other,) if use.purposes - known.purposes else ())
        known.purposes |= use.purposes
    elif (line, use.column, use.api, UNKNOWN) in uses[other]:
        use.line = line
        uses[other][line, use.column, use.api, use.algorithm] = use
        changed.add(other)
    if known is not None and _weaker(known, use) is use:
        # Such as a caller that has the function under a name nobody could follow.
        known.parameters["key_bits"] = use.parameters["key_bits"]
        changed.add(other)


def _weaker(known, use):
    """The same use, seen from two files. The smaller key counts."""
    if known is None:
        return use
    sizes = [u.parameters.get("key_bits") for u in (known, use)]
    if sizes[1] is not None and sizes[1] < (sizes[0] or ENOUGH):
        return use
    return known
