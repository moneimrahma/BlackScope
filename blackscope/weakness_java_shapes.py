"""Java code that is a problem, or a question, by its own shape.

Two things are looked for within one method. Objects are made from what a caller hands
over, so that whoever sets it can run code. And a request is refused, but the method
goes on as if it was not.
"""

import re
from dataclasses import dataclass, field
from itertools import islice

from . import weakness_java
from .crypto_analysis import COMPLEX
from .crypto_flow import Assign, Attr, Block, Branch, Call, Const, Exit, Name, Return
from .weakness import CHECK, FOUND, Weakness
from .weakness_code import dotted, walk
from .weakness_java_code import Kind, Made, Method

NAME = "java-shapes"
MAX_BEHIND = 20_000  # statements looked at behind the refusals of one method
WANTED = re.compile(
    rb"readObject|readUnshared|forName|newTransformer|newTemplates|sendError|"
    rb"sendRedirect|UNAUTHORIZED|FORBIDDEN"
)
STREAM = "ObjectInputStream"
# Object streams of a library that refuse classes, as their names say.
REFUSING = re.compile(
    r"(?i)valid|safe|secur|filter|restrict|look|allow|white|trust|check"
)
LIMITING = frozenset("setObjectInputFilter setInternalObjectInputFilter accept".split())
OBJECTS = "Java objects are made from data that a caller hands over"
BYTES = (
    "Can somebody else set the data that is read here? It can run code of the program."
)
CLASSES = "The name of a class is cut out of a text, and an object of it is made"
NAMES = "Can somebody else set this text? It can then have an object of any class made."
SHEET = "A style sheet that a caller hands over is run, and it can call Java"
SHEETS = "Can somebody else set this style sheet? It can then run code of the program."
CUT = re.compile(
    r"split|substring\w*|\w*(?:Attribute|AttributeValue|NodeValue|TextContent)|"
    r"readUTF|readLine|nextToken"
)
KNOWING = re.compile(
    r"(?i)isAssignableFrom|asSubclass|startsWith|contains\w*|matches|\w*(?:allow|valid|"
    r"check|verify|permit|trust)\w*"
)
FROM_FILE = ("FileInputStream", "newInputStream", "RandomAccessFile", "FileReader")
FROM_FILE += ("getResourceAsStream", "getResource", "newBufferedReader")
REFUSED = "The request is refused, but the method goes on and does what was asked"
GOES_ON = "Does something after this keep the rest of the method from being done?"
NOT_SIGNED = re.compile(r"401|(?:\w+\.)*(?:SC_)?UNAUTHORIZED")
NOT_ALLOWED = re.compile(r"403|(?:\w+\.)*(?:SC_)?FORBIDDEN")
SIGN_IN = re.compile(r"(?i)log[io]n|sign-?in")
# What a method can still do after it has refused, without doing what was asked.
ENDING = re.compile(
    r"(?i)(?:log|logger|system)\b.*|.*\b(?:flush\w*|close|debug|info|warn|error|trace|"
    r"printStackTrace|setAttribute|setStatus|setHeader|addHeader|setContentType|"
    r"getWriter|getOutputStream|write|print|println|get\w*|is\w*|equals\w*|remove|clear)"
)

COMMON = re.compile(
    r"|req|request|res|resp|response|equals\w*|contains\w*|startsWith|\w*(?:Empty|Blank)|"
    r"get(?:Header|Parameter|Attribute|Session|Method)?|null|String\w*|Objects?"
)


@dataclass(slots=True)
class Facts:
    """spots: (rule, line, column, certainty, api, question, what, class of a stream or
    None). streams: {class made from an object stream: whether it refuses classes}."""

    spots: list = field(default_factory=list)
    streams: dict = field(default_factory=dict)
    cut: bool = False


def wants(path, head):
    return weakness_java.is_code(path)


def read(file):
    if not WANTED.search(file.content) and STREAM.encode() not in file.content:
        return None
    found = Facts()
    for node in walk(file.code().body):
        if isinstance(node, Kind):
            if any(base.name.endswith(STREAM) for base in node.supers):
                found.streams[(node.name or "").rpartition(".")[2]] = _refuses(node)
        elif isinstance(node, Method):
            Handed(node, found).run()
            _goes_on(node, found)
    return found if found.spots or found.streams or found.cut else None


def _refuses(kind):
    """Whether an object stream has a method that lets only some classes through."""
    for method in kind.body:
        if isinstance(method, Method) and method.name == "resolveClass":
            return any(type(n).__name__ == "Exit" for n in walk(method.body))
    return any(_called(node) in LIMITING for node in walk(kind.body))


def _called(node):
    return (getattr(node.func, "name", "") or "") if isinstance(node, Call) else ""


def _mentions(node, names):
    return any(isinstance(n, Name) and n.name in names for n in walk([node]))


class Handed:
    """Objects that are read or made from what a caller hands over. Who calls is not
    known here, so each is a question."""

    def __init__(self, method, found):
        self.method, self.found = method, found
        self.given = {name for name, kind in method.parameters if kind is not None}
        self.streams, self.cut = {}, set()

    def run(self):
        body = [*walk(self.method.body)]
        calls = [node for node in body if isinstance(node, Call)]
        names = {_called(node) for node in calls}
        wanted = {"readObject", "readUnshared", "newInstance"}
        wanted |= {"newTransformer", "newTemplates"}
        if not self.given or not names & wanted:
            return
        for _ in range(3):  # a loop can use what is set further down
            for node in body:
                if isinstance(node, Assign) and isinstance(node.target, Name):
                    self.assign(node.target.name, node.value)
        if not any(map(self.limits, calls)):
            self.objects(calls)
        if "newInstance" in names and not any(map(KNOWING.fullmatch, names)):
            self.classes(calls)
        if not names & {"setFeature", "setURIResolver"}:
            self.sheets(calls)

    def limits(self, call):
        """Whether a call says which classes may be read. Other things accept too."""
        base = getattr(call.func, "base", None)
        known = isinstance(base, Name) and base.name in self.streams
        return _called(call) in LIMITING and (_called(call) != "accept" or known)

    def assign(self, name, value):
        if value is None or not _mentions(value, self.given):
            return
        inner = [node for node in walk([value]) if isinstance(node, Call)]
        if any(_called(node).endswith(FROM_FILE) for node in inner):
            self.given.discard(name)  # only the name of the file is handed over
            return
        self.given.add(name)
        if stream := self.stream(value):
            self.streams[name] = stream
        if _mentions(value, self.cut) or any(CUT.fullmatch(_called(n)) for n in inner):
            self.cut.add(name)

    def stream(self, value):
        """The class of a new object stream that reads what was handed over."""
        for node in walk([value]):
            if isinstance(node, Made) and any(
                _mentions(a, self.given) for a in node.args
            ):
                name = node.func.name.rpartition(".")[2]
                if not name.startswith(("Buffered", "ByteArray", "Data", "GZIP")):
                    if not any(_called(n).endswith(FROM_FILE) for n in walk(node.args)):
                        return name
        return None

    def objects(self, calls):
        for node in calls:
            if _called(node) in ("readObject", "readUnshared"):
                base = getattr(node.func, "base", None)
                known = isinstance(base, Name) and self.streams.get(base.name)
                if stream := known or base is not None and self.stream(base):
                    row = "java.ObjectInputStream", BYTES, OBJECTS, stream
                    self.spot("unsafe-deserialization", node, *row)
                    return

    def classes(self, calls):
        for node in calls:
            if (dotted(node.func) or "").endswith("Class.forName") and len(
                node.args
            ) == 1:
                if _mentions(node.args[0], self.cut):
                    row = "java.Class.forName", NAMES, CLASSES
                    self.spot("code-injection", node, *row)
                    return

    def sheets(self, calls):
        for node in calls:
            if _called(node) in ("newTransformer", "newTemplates") and node.args:
                if _mentions(node.args[0], self.given):
                    row = "java.Transformer", SHEETS, SHEET
                    self.spot("code-injection", node, *row)
                    return

    def spot(self, rule, node, api, question, what, stream=None):
        line = node.line or self.method.line or 1
        row = rule, line, max(1, node.column or 1), CHECK, api, question, what, stream
        self.found.spots.append(row)


# A request is refused, and the method goes on


def _goes_on(method, found):
    left = MAX_BEHIND
    for list_, after in _lists(method.body, None):
        for number, node in enumerate(list_):
            if not isinstance(node, Branch) or len(node.paths) != 1 or node.complete:
                continue
            refusal = _refusal(node.paths[0])
            if refusal is None:
                continue
            call, rule, sure = refusal
            asked = _names(node.first) | {
                part.target.name
                for part in walk(node.paths[0])
                if isinstance(part, Assign) and isinstance(part.target, Name)
            }
            behind = [*islice(_after(list_, number, after), left)]
            left -= len(behind)
            if not left:
                found.cut = True
                return
            certainty = _does(behind, asked)
            if certainty is None:
                continue
            certainty = certainty if sure else CHECK
            row = rule, call.line or 1, max(1, call.column or 1), certainty
            question = GOES_ON if certainty == CHECK else None
            found.spots.append((*row, "servlet.sendError", question, REFUSED, None))


def _names(nodes):
    """What a condition asks, by the names in it."""
    nodes = [*walk(nodes)]
    found = {n.name for n in nodes if isinstance(n, Name)} | {*map(_called, nodes)}
    return {name for name in found if not COMMON.fullmatch(name)}


def _lists(body, after):
    """Every list of statements of a method, with where it goes on behind the list: a
    list, a place in it and the same for that list, or None."""
    body = [node for node in body if node is not None]
    yield body, after
    for number, node in enumerate(body):
        follows = body, number, after
        if isinstance(node, Block):
            yield from _lists(node.body, None if node.loop else follows)
        elif isinstance(node, Branch):
            for path in node.paths:
                yield from _lists(path, follows)
        elif type(node).__name__ == "Try":
            yield from _lists(node.body, None)


def _after(body, number, after):
    while True:
        yield from body[number + 1 :]
        if after is None:
            return
        body, number, after = after


def _refusal(path):
    """(call, rule, whether it is the call of a servlet) if this part of an if ends with
    a refusal and does not leave the method."""
    while len(path) == 1 and isinstance(path[0], Block):
        path = path[0].body
    path = [node for node in path if node is not None]
    if not path or not isinstance(path[-1], Call):
        return None
    if any(isinstance(node, (Return, Exit)) for node in walk(path)):
        return None
    for call in path[-1:]:
        name = _called(call)
        texts = [_text(item) for item in call.args]
        for wanted, rule in (
            (NOT_SIGNED, "missing-sign-in-check"),
            (NOT_ALLOWED, "missing-role-check"),
        ):
            if any(wanted.fullmatch(text) for text in texts):
                if name == "sendError":
                    return call, rule, True
                if re.match(r"(?i)(?:write|send)\w*(?:response|error|answer)", name):
                    return call, rule, False
        if name == "sendRedirect" and any(
            isinstance(n, Const) and SIGN_IN.search(str(n.value))
            for n in walk(call.args)
        ):
            return call, "missing-sign-in-check", True
    return None


def _text(node):
    if isinstance(node, Const):
        return str(node.value)
    return dotted(node) or ""


def _does(follows, asked):
    """FOUND if something is surely done that is not part of the answer, CHECK if that
    hangs on another condition, or None. asked: names in the condition of the refusal.
    What stands behind the same condition again is not reached after a refusal."""
    waiting, doubt = [*reversed(follows)], None
    while waiting:
        node = waiting.pop()
        if type(node).__name__ == "Try":
            waiting += [*reversed([*node.body, *node.last])]
        elif isinstance(node, Block) and not node.loop:
            waiting += reversed(node.body)
        elif isinstance(node, (Return, Exit)):
            return FOUND if any(map(_acts, walk([node]))) else doubt
        elif isinstance(node, (Block, Branch)):
            tests = _names(node.first) if isinstance(node, Branch) else set()
            if tests & asked or "isCommitted" in tests:
                if any(isinstance(n, (Return, Exit)) for n in walk([node])):
                    return doubt
            elif any(map(_acts, walk([node], functions=False))):
                doubt = CHECK
        elif node is not None and any(map(_acts, walk([node], functions=False))):
            return FOUND
    return doubt


def _acts(node):
    if not isinstance(node, Call) or isinstance(node, Made):
        return False
    base = getattr(node.func, "base", None)
    name = _called(node)
    while isinstance(base, Call) and isinstance(base.func, Attr):
        base = base.func.base
    front = getattr(base, "name", "") or ""
    if (
        re.fullmatch(r"(?i)res\w*|out|writer|log\w*|system", front)
        and name != "doFilter"
    ):
        return False
    return not ENDING.fullmatch(name)


def connect(project):
    from .weakness_java_sure import proven  # it needs the registry of detectors

    return proven(project, _found(project))


def _found(project):
    streams = {}
    facts = project.facts(NAME)
    for path, found in facts.items():
        if not project.is_test(path):
            streams.update(found.streams)
    for path, found in facts.items():
        if found.cut:
            project.partial(path, COMPLEX)
        for rule, line, column, certainty, api, question, what, stream in found.spots:
            if stream is not None:
                refuses = REFUSING.search(stream) or not stream.endswith(STREAM)
                if streams.get(stream, refuses):
                    continue
            yield Weakness(
                *(rule, path, line, certainty, what, api, column),
                question=question,
                cwe=502 if rule == "unsafe-deserialization" else None,
                key=f"{api} {what}",
            )


__all__ = ["NAME", "connect", "read", "wants"]
