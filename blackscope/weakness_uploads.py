"""Find uploads that keep their own name in a served folder, or that have no size limit.

A visitor chooses the name of a file, and with it what a browser does with it later: a
file that ends in .html runs its scripts on the site that serves it. A declared type such
as image/png is chosen by the visitor as well. weakness_fields calls look() for each call
of the project and finish() at the end.
"""

import re

from .weakness import CHECK, FOUND
from .weakness_meaning import (
    Fun,
    In,
    Kept,
    Lit,
    Many,
    Obj,
    Of,
    Res,
    Test,
    dotted,
    inside,
    within,
)

KEEPS = (
    "An uploaded file keeps the name or the ending that the visitor gave it, "
    "in a folder that is served"
)
KEEPS_CHECK = "An uploaded file keeps the name or the ending that the visitor gave it"
TYPE_ONLY = "Only the declared type of an upload is checked, but its name decides how it is served"
UNLIMITED = "An upload has no size limit"
KEEPS_QUESTION = (
    "Can a visitor open this file in a browser, and which endings are allowed?"
)
LATE = "The size of an upload is checked only after all of it was received"
LIMIT_QUESTION = "Does something in front of the app limit the size of this upload?"
NAMES = frozenset(
    ("name", "filename", "originalname", "originalFilename", "newFilename")
)
TYPES = frozenset(("type", "mimetype", "content_type", "contentType", "mime_type"))
SIZES = frozenset(("size", "file_size", "tell", "content_length"))
LENGTHS = frozenset(("length", "byteLength", "size"))
KINDS = (("name", NAMES), ("type", TYPES), ("size", SIZES))
SERVED = re.compile(
    r"(?i)(?:^|[/\\ ])(?:public|static|www|wwwroot|htdocs|media)(?:$|[/\\ ])"
)
MAX_SIZE = re.compile(r"\b(?:addMaxSizeValidator|MaxFileSizeValidator)\b")
WRITES = {
    # last names of the call: (position of the path, api)
    "writeFile": (0, "fs.writeFile"),
    "writeFileSync": (0, "fs.writeFile"),
    "createWriteStream": (0, "fs.createWriteStream"),
    "copyFile": (1, "fs.copyFile"),
    "copyFileSync": (1, "fs.copyFile"),
    "rename": (1, "fs.rename"),
    "renameSync": (1, "fs.rename"),
    "mv": (0, "express-fileupload.mv"),
    "save": (0, "file.save"),
    "open": (0, "open"),
    "write_bytes": (
        None,
        "pathlib.write_bytes",
    ),  # None: the path is what it is called on
    "write_text": (None, "pathlib.write_text"),
}


def is_file(sent):
    return isinstance(sent, In) and (sent.kind == "file" or sent.kind == "body")


def named(meaning):
    """The input that is the name of an uploaded file, if the value is made from it.

    Multer calls the name that it made itself filename.
    """
    for item in within(meaning):
        if is_file(item) and item.path and item.path[-1] in NAMES:
            if item.path[-1] == "filename" and not item.file.endswith(".py"):
                continue
            if item.kind == "file" or len(item.path) > 1:
                return item
    return None


class Uploads:
    def __init__(self, judge):
        self.judge = judge
        self.folders = set()  # served, as the last part of their path
        self.limited = self.any_limit = False
        self.waiting, self.seen = [], set()
        self.no_files = set()  # places of multer() that is used for text fields only
        for path, values in judge.values.items():
            if judge.project.is_test(path):
                continue
            for name in ("MAX_CONTENT_LENGTH", "DATA_UPLOAD_MAX_MEMORY_SIZE"):
                if name in values.names or any(
                    name in c.fields for c in values.classes.values()
                ):
                    self.limited = True
            for body in values.bodies:
                for does in body.does:
                    if does.kind == "set" and does.name in (
                        "MAX_CONTENT_LENGTH",
                        "max_content_length",
                    ):
                        self.limited = True

    # One call

    def look(self, call, what, text, guards, context):
        last = what.name if isinstance(what, Of) else text.rpartition(".")[2]
        if isinstance(what, In) and what.path:
            last = what.path[-1]  # file.save(...) and file.mv(...)
        if (
            last == "static"
            and call.args
            and "express" in text
            or last in ("serveStatic", "StaticFiles")
        ):
            self.serves(call)
        elif last == "none" and isinstance(what, Of) and isinstance(what.base, Res):
            self.no_files.add((what.base.file, what.base.line))
        elif text == "multer" or text.endswith("multer.default"):
            options = call.args[0] if call.args else Obj(())
            self.waiting.append((self.multer, call, options, context))
        elif last in (
            "FileInterceptor",
            "FilesInterceptor",
            "FileFieldsInterceptor",
            "AnyFilesInterceptor",
        ):
            options = next((a for a in call.args if isinstance(a, Obj)), None)
            if options is not None:
                self.waiting.append((self.multer, call, options, context))
        elif text in ("express-fileupload", "fileUpload"):
            options = call.args[0] if call.args else Obj(())
            if isinstance(options, Obj) and not self.has_limit(options):
                self.waiting.append(
                    (self.unlimited, call, "express-fileupload", context)
                )
        elif last in WRITES:
            self.writes(call, what, last, guards, context)

    def serves(self, call):
        for item in within(Many("list", (*call.args, *call.named.values()))):
            if isinstance(item, Lit) and isinstance(item.value, str):
                name = item.value.rstrip("/").rpartition("/")[2]
                if name and name not in (".", ".."):
                    self.folders.add(name.lower())

    def is_served(self, meaning):
        for item in within(meaning):
            if isinstance(item, Lit) and isinstance(item.value, str):
                parts = {p.lower() for p in re.split(r"[/\\]", item.value) if p}
                if parts & self.folders or SERVED.search(item.value):
                    return True
        return False

    # Multer

    @staticmethod
    def has_limit(options):
        """Whether a size is limited, or the options cannot be seen in full."""
        for key, value in options.pairs:
            if key is None or key == "*":
                return True
            if key == "limits":
                return not isinstance(value, Obj) or any(
                    k in (None, "fileSize") for k, _ in value.pairs
                )
        return False

    def multer(self, call, options, context):
        if (call.file, call.line) in self.no_files:
            return
        entries = (
            dict(p for p in options.pairs if p[0]) if isinstance(options, Obj) else None
        )
        if entries is None:
            return
        storage = entries.get("storage")
        text = dotted(storage) or ""
        disk = text.endswith("diskStorage")
        if storage is not None and not disk and not text.endswith("memoryStorage"):
            return  # Such a storage has limits of its own.
        kept = served = False
        place = call
        if (
            disk
            and isinstance(storage, Res)
            and storage.args
            and isinstance(storage.args[0], Obj)
        ):
            made = dict(p for p in storage.args[0].pairs if p[0])
            kept = self.keeps(made.get("filename"))
            if kept and isinstance(made["filename"], Fun):
                chooses = made["filename"]
                place = Res(None, (), {}, chooses.file, chooses.body.line)
            served = self.is_served(self.answers(made.get("destination")))
            if "destination" not in made:
                kept = False  # The folder for temporary files
        filtered = "fileFilter" in entries or any(k is None for k, _ in options.pairs)
        limited = self.has_limit(options)
        if kept and not filtered:
            certainty = FOUND if served else CHECK
            what = KEEPS if served else KEEPS_CHECK
            self.add(
                place,
                certainty,
                what,
                KEEPS_QUESTION,
                "multer",
                context,
                434,
                not limited,
            )
        elif kept and served and self.type_only(entries.get("fileFilter")):
            self.add(
                place,
                CHECK,
                TYPE_ONLY,
                KEEPS_QUESTION,
                "multer",
                context,
                434,
                not limited,
            )
        elif not limited and self.sized_later(call):
            self.add(call, CHECK, LATE, LIMIT_QUESTION, "multer.limits", context, 400)
        elif not limited:
            self.unlimited(call, "multer", context)

    def sized_later(self, call):
        """@UploadedFile(new ParseFilePipeBuilder().addMaxSizeValidator(...).build())"""
        bodies = [
            b
            for b in self.judge.values[call.file].bodies
            if b.marks and call.line <= b.line <= call.line + 30
        ]
        if not bodies:
            return False
        body = min(bodies, key=lambda b: b.line)
        marks = [mark for some in body.marks.values() for mark in some]
        return self.judge.mentioned(marks, MAX_SIZE)

    def called_back(self, function):
        """What a callback such as filename(req, file, cb) gives to cb or returns."""
        if not isinstance(function, Fun):
            return function
        reader = self.judge.reader
        sent = In("file", function.file, function.body.line)
        frame = reader.enter(function, (None, sent), {})
        found = []
        for does in function.body.does:
            if does.kind == "return":
                found.append(reader.read(does.value, frame))
            elif does.kind == "call" and does.value[1] and does.value[1][0] == "param":
                found += [reader.read(a, frame) for a in does.value[2]]
        return Many("list", tuple(found))

    def answers(self, value):
        return self.called_back(value)

    def keeps(self, function):
        """Whether the name of the stored file is made from the name that was sent."""
        return named(self.called_back(function)) is not None

    def type_only(self, function):
        """Whether a filter looks at the declared type and never at the name."""
        if not isinstance(function, Fun):
            return False
        reader = self.judge.reader
        sent = In("file", function.file, function.body.line)
        frame = reader.enter(function, (None, sent), {})
        seen = set()
        for does in function.body.does:
            values = [t for t, _ in does.guards] + [does.value]
            for value in values:
                for item in within(reader.read(value, frame)):
                    if isinstance(item, In):
                        seen.update(item.path)
                    elif (
                        isinstance(item, Of)
                        and isinstance(item.base, In)
                        and item.base.path
                    ):
                        seen.add(item.base.path[-1])
        return bool(seen & TYPES) and not seen & NAMES

    def unlimited(self, call, api, context):
        self.add(
            call,
            FOUND,
            UNLIMITED,
            None,
            f"{api}.limits" if "." not in api else api,
            context,
            400,
        )

    # Files that the code writes itself

    def writes(self, call, what, last, guards, context):
        position, api = WRITES[last]
        opened = last == "open" and isinstance(what, Of)  # (folder / name).open("wb")
        if position is None or opened:
            target = what.base if isinstance(what, Of) else None
        elif len(call.args) > position:
            target = call.args[position]
        else:
            return
        sent = named(target)
        if sent is None:
            return
        if last == "open":
            place = 0 if opened else 1
            given = call.args[place] if len(call.args) > place else None
            mode = given or call.named.get("mode")
            if (
                not isinstance(mode, Lit)
                or not isinstance(mode.value, str)
                or "r" in mode.value
            ):
                return
        if last == "save" and isinstance(what, Of) and isinstance(what.base, Kept):
            return
        root = sent.path[:-1]
        checked = self.checks(guards, root)
        no_limit = not self.limited and "size" not in checked
        if "all" in checked:
            return
        if "name" in checked:
            if no_limit:
                self.add(
                    call,
                    CHECK,
                    UNLIMITED,
                    LIMIT_QUESTION,
                    api,
                    context,
                    400,
                    sent=sent,
                )
            return
        served = self.is_served(target)
        if "type" in checked:
            if served:
                self.add(
                    call,
                    CHECK,
                    TYPE_ONLY,
                    KEEPS_QUESTION,
                    api,
                    context,
                    434,
                    no_limit,
                    sent,
                )
        elif served:
            self.add(call, FOUND, KEEPS, None, api, context, 434, no_limit, sent)
        else:
            self.add(
                call,
                CHECK,
                KEEPS_CHECK,
                KEEPS_QUESTION,
                api,
                context,
                434,
                no_limit,
                sent,
            )

    def checks(self, guards, root):
        """Which properties of the file were tested before: name, type, size or all."""
        found = set()
        for test, _ in guards:
            waiting = [test]
            while waiting:
                item = waiting.pop()
                if isinstance(item, Many):
                    waiting += item.items
                elif isinstance(item, Test):
                    if item.operator in ("not", "and", "or", "??"):
                        waiting += [i for i in item.items if not isinstance(i, In)]
                        continue
                    left, right = (*item.items, None)[:2]
                    if isinstance(right, Lit) and right.value in ("", None):
                        continue
                    if isinstance(left, Lit) and (
                        left.value == "." or isinstance(right, In)
                    ):
                        continue
                    found |= self.mentions(item, root)
                elif isinstance(item, Res):
                    some = self.mentions(item, root)
                    whole = any(isinstance(a, In) and a.path == root for a in item.args)
                    found |= {"all"} if whole else some
                elif (
                    isinstance(item, In)
                    and item.path[: len(root)] == root
                    and item.path[-1:]
                ):
                    if item.path[-1] in SIZES:
                        found.add("size")
        return found

    @staticmethod
    def mentions(meaning, root):
        found, waiting = set(), [meaning]
        for _ in range(300):
            if not waiting:
                break
            item = waiting.pop()
            measured = (
                item.args
                if isinstance(item, Res) and dotted(item.what) == "len"
                else (item.base,)
                if isinstance(item, Of) and item.name in LENGTHS
                else None
            )
            if measured is not None:
                # len(name) says nothing about the ending, len(content) is the size.
                some = [i for m in measured for i in within(m) if isinstance(i, In)]
                if any(i.path == root for i in some):
                    found.add("size")
            elif isinstance(item, In):
                if item.path[: len(root)] == root and len(item.path) > len(root):
                    name = item.path[len(root)]
                    for kind, names in KINDS:
                        if name in names:
                            found.add(kind)
            elif item is not None:
                waiting += inside(item)
        return found

    # Results

    def add(
        self,
        call,
        certainty,
        what,
        question,
        api,
        context,
        cwe,
        no_limit=False,
        sent=None,
    ):
        key = call.file, call.line
        if key in self.seen:
            return
        self.seen.add(key)
        self.judge.add(
            "unsafe-upload",
            call.file,
            call.line,
            certainty,
            what,
            api,
            context,
            origin=sent,
            end="Stored on the server",
            question=question if certainty == CHECK else None,
            note="No size limit was seen either." if no_limit else None,
            cwe=cwe,
        )

    def finish(self):
        for job, call, given, context in self.waiting:
            self.judge.share(call.file, job, call, given, context)
