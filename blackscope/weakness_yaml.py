"""Read YAML and JSON as nodes with places. Nothing is built from tags.

Only the forms that settings files use are read: block and flow collections, scalars of
every style, anchors and merge keys. Anything else makes the document broken, and what
was read before stays. An alias is the same node, never a copy.
"""

import re
from bisect import bisect_right

MAX_DEPTH = 80
MAX_MERGED = 100_000
HEADER = re.compile(r"([|>])([+-]?[1-9]?[+-]?)[ \t]*(?:#.*)?\Z")
PROPERTY = re.compile(r"(?:&([^\s,\[\]{}]+)|!\S*)(?=\s|\Z)")
ALIAS = re.compile(r"\*([^\s,\[\]{}]+)")
QUOTED = re.compile(r"\"(?:[^\"\\]|\\[\s\S])*+\"|'(?:[^']|'')*+'")
KEY_END = re.compile(r"[ \t]*:(?=\s|\Z)")
FLOW_PLAIN = re.compile(
    r"(?:[^\s,\[\]{}:#]|:(?![\s,\[\]{}]|\Z)|(?<!\s)#|[ \t]+(?=[^\s#]))+"
)
ESCAPES = {
    "n": "\n",
    "t": "\t",
    "r": "\r",
    "0": "\0",
    "/": "/",
    "e": "\x1b",
    "_": "\xa0",
}
ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|\n[ \t]*|([\s\S]))")
COMMENT = re.compile(
    r"\"(?:[^\"\\\n]|\\.)*+(?:\"|\\?(?=\n|\Z))"
    r"|(?P<comment>//[^\n]*|/\*(?:[^*]|\*(?!/))*+(?:\*/|\Z))"
)


class Broken(ValueError):
    """The text is not in a form that is read here."""


class Scalar:
    __slots__ = ("text", "line", "column", "plain", "block", "_ends")

    def __init__(self, text, line, column, plain=True, block=False, ends=None):
        self.text, self.line, self.column = text, line, column
        self.plain, self.block, self._ends = plain, block, ends

    def at(self, offset):
        """Line and column of a position in the text. Only a block has several."""
        if not self.block:
            return self.line, self.column
        if self._ends is None:
            self._ends = [m.end() for m in re.finditer("\n", self.text)]
        row = bisect_right(self._ends, offset)
        start = self._ends[row - 1] if row else 0
        return self.line + row, self.column + offset - start


class Map:
    __slots__ = ("items", "line", "column", "_found")

    def __init__(self, line, column):
        self.items, self.line, self.column, self._found = [], line, column, {}

    def add(self, key, value):
        self.items.append((key, value))
        self._found[key.text] = key, value

    def get(self, *names):
        """The node below these keys, or None."""
        node = self
        for name in names:
            if not isinstance(node, Map) or name not in node._found:
                return None
            node = node._found[name][1]
        return node

    def key(self, name):
        found = self._found.get(name)
        return found and found[0]


class Seq:
    __slots__ = ("items", "line", "column")

    def __init__(self, line, column):
        self.items, self.line, self.column = [], line, column


def text(node):
    """The text of a scalar, or an empty text."""
    return node.text if isinstance(node, Scalar) else ""


def pairs(node):
    return node.items if isinstance(node, Map) else []


def items(node):
    return node.items if isinstance(node, Seq) else []


def listed(node):
    """The entries of a list, or the one value that stands for a list of one."""
    return [node] if isinstance(node, Scalar) and node.text else items(node)


class _Reader:
    def __init__(self, source):
        self.source = source
        self.lines = source.split("\n")
        self.starts, offset = [], 0
        for line in self.lines:
            self.starts.append(offset)
            offset += len(line) + 1
        self.row, self.depth, self.merged = 0, 0, 0
        self.anchors = {}

    # Places

    def place(self, offset):
        row = bisect_right(self.starts, offset) - 1
        return row, offset - self.starts[row]

    def indent(self, row):
        line = self.lines[row]
        return len(line) - len(line.lstrip(" "))

    def skip(self):
        """Go to the next line with content. Return its indentation, or -1."""
        while self.row < len(self.lines):
            line = self.lines[self.row]
            short = line.strip()
            if short and not short.startswith("#"):
                if line.startswith(("---", "...")) and line[3:4] in ("", " "):
                    return -1
                if line.lstrip(" ").startswith("\t"):
                    raise Broken
                return self.indent(self.row)
            self.row += 1
        return -1

    # Documents

    def documents(self, found):
        while self.row < len(self.lines):
            line = self.lines[self.row]
            if line.startswith("%"):
                self.row += 1
                continue
            if line.startswith(("---", "...")) and line[3:4] in ("", " "):
                rest = line[3:].strip()
                if rest and not rest.startswith("#"):
                    # The first node stands on the line of the mark.
                    self.lines[self.row] = "   " + line[3:]
                else:
                    self.row += 1
                self.anchors = {}
                continue
            indent = self.skip()
            if indent < 0:
                continue
            before = self.row
            found.append(self.node(indent, -1, True))
            if self.skip() >= 0 or self.row == before:
                raise Broken

    # Nodes. The row is where the node starts, and behind its end afterwards.

    def node(self, column, parent, compact, same=False):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise Broken
        try:
            return self.inner(column, parent, compact, same)
        finally:
            self.depth -= 1

    def inner(self, column, parent, compact, same):
        line, names = self.lines[self.row], []
        while True:
            while line[column : column + 1] in (" ", "\t"):
                column += 1
            match = PROPERTY.match(line, column)
            if not match:
                break
            if match[1]:
                names.append(match[1])
            column = match.end()
        rest = line[column:]
        if not rest or rest.startswith("#"):
            result = self.below(column, parent, same)
        else:
            result = self.value(line, column, parent, compact)
        for name in names:
            self.anchors[name] = result
        return result

    def below(self, column, parent, same):
        """The value of a key or a dash that has nothing behind it."""
        row = self.row
        self.row += 1
        indent = self.skip()
        if indent > parent:
            return self.node(indent, parent, True)
        if same and indent == parent and self.dash(self.lines[self.row], indent):
            return self.node(indent, parent - 1, True)
        return Scalar("", row + 1, column + 1)

    @staticmethod
    def dash(line, column):
        return line.startswith("-", column) and line[column + 1 : column + 2] in (
            "",
            " ",
            "\t",
        )

    def value(self, line, column, parent, compact):
        first = line[column]
        if compact and self.dash(line, column):
            return self.sequence(column)
        if compact and line.startswith("? ", column):
            raise Broken
        if compact and self.key(line, column):
            return self.mapping(column)
        if first in "|>" and (header := HEADER.match(line, column)):
            return self.block(header, parent)
        if first in "\"'[{":
            offset = self.starts[self.row] + column
            if first in "\"'":
                result, end = self.quoted(offset)
            else:
                result, end = self.flow(offset)
            row, column = self.place(end)
            rest = self.lines[row][column:].strip()
            if rest and not rest.startswith("#"):
                raise Broken
            self.row = row + 1
            return result
        if first == "*" and (match := ALIAS.match(line, column)):
            self.row += 1
            if match[1] not in self.anchors:
                raise Broken
            return self.anchors[match[1]]
        return self.plain(line, column, parent)

    def key(self, line, column):
        """Return the key at this place and where its value starts, or None."""
        if line[column] in "\"'":
            match = QUOTED.match(line, column)
            end = match and KEY_END.match(line, match.end())
            if not end:
                return None
            name = self.unquote(match[0])
            return Scalar(name, self.row + 1, column + 1, False), end.end()
        if line[column] in "[{|>#%@`":
            return None
        position = column
        while (position := line.find(":", position)) >= 0:
            if line[position + 1 : position + 2] in ("", " ", "\t"):
                name = line[column:position]
                if " #" in name:
                    return None
                return Scalar(name.rstrip(), self.row + 1, column + 1), position + 1
            position += 1
        return None

    def sequence(self, column):
        result = Seq(self.row + 1, column + 1)
        while True:
            result.items.append(self.node(column + 1, column, True))
            if self.skip() != column or not self.dash(self.lines[self.row], column):
                break
        return result

    def mapping(self, column):
        result, merges = Map(self.row + 1, column + 1), []
        while True:
            line = self.lines[self.row]
            found = self.key(line, column)
            if not found:
                raise Broken
            key, start = found
            value = self.node(start, column, False, True)
            if key.text == "<<" and key.plain:
                merges += value.items if isinstance(value, Seq) else [value]
            else:
                result.add(key, value)
            if self.skip() != column or self.dash(self.lines[self.row], column):
                break
        for other in merges:
            for key, value in pairs(other):
                self.merged += 1
                if self.merged > MAX_MERGED:
                    raise Broken
                if key.text not in result._found:
                    result.add(key, value)
        return result

    def block(self, header, parent):
        digits = header[2].strip("+-")
        self.row += 1
        first, indent = self.row, max(parent, 0) + int(digits) if digits else None
        lines = []
        while self.row < len(self.lines):
            line = self.lines[self.row]
            if line.strip():
                here = self.indent(self.row)
                if indent is None:
                    indent = here
                    if indent <= parent:
                        indent = None
                        break
                if here < indent:
                    break
            lines.append(line[indent or 0 :] if line.strip() else "")
            self.row += 1
        whole, ends = "\n".join(lines), None
        if header[1] == ">":
            # A space takes the place of the line end, so all positions stay the same.
            ends = [match.end() for match in re.finditer("\n", whole)]
            whole = re.sub(r"(?m)(^[^\s][^\n]*)\n(?=\S)", r"\1 ", whole)
        return Scalar(whole, first + 1, (indent or 0) + 1, False, True, ends)

    def plain(self, line, column, parent):
        row, parts = self.row, []
        rest = line[column:]
        while True:
            end = rest.find(" #")
            parts.append((rest if end < 0 else rest[:end]).strip())
            self.row += 1
            if end >= 0 or self.row >= len(self.lines):
                break
            rest = self.lines[self.row]
            if rest.strip():
                if self.indent(self.row) <= parent or rest.lstrip().startswith("#"):
                    break
                if parent < 0 and rest.startswith(("---", "...")):
                    break
                if self.key(rest, self.indent(self.row)):
                    raise Broken
        return Scalar(" ".join(filter(None, parts)), row + 1, column + 1)

    # Quotes and flow collections use offsets, because they pass over line ends.

    @staticmethod
    def unquote(part):
        inside = part[1:-1]
        if part[0] == "'":
            return inside.replace("''", "'")

        def replace(match):
            code = match[1] or match[2]
            if code:
                return chr(int(code, 16))
            return ESCAPES.get(match[3], match[3]) if match[3] else ""

        return ESCAPE.sub(replace, inside) if "\\" in inside else inside

    def quoted(self, offset):
        match = QUOTED.match(self.source, offset)
        if not match:
            raise Broken
        row, column = self.place(offset)
        return Scalar(self.unquote(match[0]), row + 1, column + 1, False), match.end()

    def space(self, offset):
        source, size = self.source, len(self.source)
        while offset < size:
            if source[offset].isspace():
                offset += 1
            elif source[offset] == "#" and source[offset - 1].isspace():
                end = source.find("\n", offset)
                offset = size if end < 0 else end
            else:
                return offset
        raise Broken

    def flow(self, offset):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise Broken
        try:
            return self.inside(offset)
        finally:
            self.depth -= 1

    def inside(self, offset):
        source, first = self.source, self.source[offset]
        if first in "\"'":
            return self.quoted(offset)
        row, column = self.place(offset)
        if first == "*" and (match := ALIAS.match(source, offset)):
            if match[1] not in self.anchors:
                raise Broken
            return self.anchors[match[1]], match.end()
        if first not in "[{":
            match = FLOW_PLAIN.match(source, offset)
            if not match:
                raise Broken
            return Scalar(match[0].strip(), row + 1, column + 1), match.end()
        close = "]" if first == "[" else "}"
        result = (Seq if first == "[" else Map)(row + 1, column + 1)
        offset = self.space(offset + 1)
        while source[offset] != close:
            item, offset = self.flow(offset)
            offset = self.space(offset)
            value = None
            if source[offset] == ":":
                offset = self.space(offset + 1)
                if source[offset] in ",]}":
                    value = Scalar("", item.line, item.column)
                else:
                    value, offset = self.flow(offset)
                    offset = self.space(offset)
            if first == "{":
                if not isinstance(item, Scalar):
                    raise Broken
                result.add(item, value or Scalar("", item.line, item.column))
            elif value is None:
                result.items.append(item)
            else:
                single = Map(item.line, item.column)
                if isinstance(item, Scalar):
                    single.add(item, value)
                result.items.append(single)
            if source[offset] == ",":
                offset = self.space(offset + 1)
            elif source[offset] != close:
                raise Broken
        return result, offset + 1


def read(source):
    """Return (documents, whether all of it was read)."""
    found = []
    try:
        _Reader(source).documents(found)
    except (Broken, IndexError):
        return found, False
    return found, True


def read_json(source):
    """Return (node or None, whether all of it was read). Comments are allowed."""

    def blank(match):
        if not match["comment"]:
            return match[0]
        return re.sub(r"[^\n]", " ", match[0])

    source = COMMENT.sub(blank, source)
    reader = _Reader(source)
    try:
        start = reader.space(0)
        node, end = reader.flow(start)
        return node, not source[end:].strip()
    except (Broken, IndexError):
        return None, False
