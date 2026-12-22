import unittest

from blackscope import weakness_code, weakness_names
from blackscope.weakness import File
from blackscope.weakness_code import Compare, Decorated, Element, Logic, Tagged


def project(files):
    facts = {}
    for path, text in files.items():
        language = weakness_code.language(path)
        facts[path] = weakness_names.read(File(path, text.encode(), language))
    return weakness_names.Names(facts)


def target(found):
    return found and (found.path, found.name)


class Python(unittest.TestCase):
    def check(self, files, path, name, expected):
        self.assertEqual(target(project(files).resolve(path, name)), expected)

    def test_absolute_relative_and_renamed_imports(self):
        files = {
            "backend/app/db.py": "def run(q): pass\nclass Store:\n    def get(self): pass\n",
            "backend/app/__init__.py": "from .db import run as execute\n",
            "backend/app/main.py": (
                "import flask\nimport app.db\nimport app.db as d\nfrom app import db, execute\n"
                "from .db import Store\nfrom flask import request as r\n"
            ),
        }
        main = "backend/app/main.py"
        for name in ("app.db.run", "d.run", "db.run", "execute"):
            with self.subTest(name):
                self.check(files, main, name, ("backend/app/db.py", "run"))
        self.check(files, main, "Store.get", ("backend/app/db.py", "Store.get"))
        self.check(files, main, "r.args", (None, "flask.request.args"))
        self.check(files, main, "flask.request", (None, "flask.request"))
        self.check(files, main, "unknown", None)

    def test_star_imports_and_circles(self):
        files = {
            "a.py": "from b import *\n",
            "b.py": "from a import *\ndef f(): pass\n",
        }
        self.check(files, "a.py", "f", ("b.py", "f"))
        self.check(files, "a.py", "g", None)
        circle = {"a.py": "from b import x\n", "b.py": "from a import x\n"}
        self.check(circle, "a.py", "x", None)


class Script(unittest.TestCase):
    def check(self, files, path, name, expected):
        self.assertEqual(target(project(files).resolve(path, name)), expected)

    def test_modules(self):
        files = {
            "tsconfig.json": '{// x\n"compilerOptions": {"paths": {"@/*": ["./src/*"],}}}',
            "src/lib/db.server.ts": "export async function run(q: string) {}\nexport const pool = 1\nexport default class Db { get() {} }",
            "src/lib/index.ts": "export * from './db.server'\nexport { run as go } from './db.server'",
            "src/app/route.ts": (
                "import { run as r, go } from '@/lib'\nimport Db, { pool } from '../lib/db.server.js'\n"
                "import * as all from '@/lib/db.server'\nimport express from 'express'\nimport { readFile } from 'node:fs/promises'"
            ),
        }
        route, db = "src/app/route.ts", "src/lib/db.server.ts"
        for name in ("r", "go", "all.run"):
            with self.subTest(name):
                self.check(files, route, name, (db, "run"))
        self.check(files, route, "pool", (db, "pool"))
        self.check(files, route, "Db.get", (db, "Db.get"))
        self.check(files, route, "express.Router", (None, "express.Router"))
        self.check(files, route, "readFile", (None, "fs/promises.readFile"))

    def test_common_modules(self):
        files = {
            "db.js": "function run() {}\nmodule.exports = { run, other: () => 1 }",
            "one.js": "module.exports = function check() {}",
            "main.js": "const db = require('./db'); const { run: r } = require('./db'); const one = require('./one'); const fs = require('fs')",
        }
        self.check(files, "main.js", "db.run", ("db.js", "run"))
        self.check(files, "main.js", "db.other", ("db.js", "other"))
        self.check(files, "main.js", "r", ("db.js", "run"))
        self.check(files, "main.js", "one", ("one.js", "check"))
        self.check(files, "main.js", "fs.readFile", (None, "fs.readFile"))


class Reviewed(unittest.TestCase):
    def check(self, files, path, name, expected):
        self.assertEqual(target(project(files).resolve(path, name)), expected)

    def test_a_star_export_gives_exported_names_only(self):
        files = {
            "a.js": "function run() {}\nexport const x = 1",
            "b.js": "export function run() {}",
            "all.js": "export * from './a'\nexport * from './b'",
            "main.js": "import { run } from './all'",
        }
        self.check(files, "main.js", "run", ("b.js", "run"))

    def test_a_common_module_can_pass_on_another(self):
        files = {
            "leaf.cjs": "module.exports = function check() {}",
            "forward.cjs": "module.exports = require('./leaf.cjs')",
            "main.cjs": "const f = require('./forward.cjs')",
        }
        self.check(files, "main.cjs", "f", ("leaf.cjs", "check"))

    def test_a_comment_behind_the_last_comma(self):
        files = {
            "tsconfig.json": '{"compilerOptions": {"paths": {"@lib/*": ["src/lib/*"], /* x */ }}}',
            "src/lib/db.ts": "export const db = 1",
            "main.ts": "import { db } from '@lib/db'",
        }
        self.check(files, "main.ts", "db", ("src/lib/db.ts", "db"))


class Limits(unittest.TestCase):
    def test_files_that_export_each_other_end(self):
        names = [f"m{n}" for n in range(12)]
        files = {
            f"{name}.js": "".join(
                f"export * from './{other}'\n" for other in names if other != name
            )
            for name in names
        }
        files["main.js"] = "import { gone } from './m0'"
        self.assertIsNone(project(files).resolve("main.js", "gone"))
        stars = {
            f"{name}.py": "".join(
                f"from {other} import *\n" for other in names if other != name
            )
            for name in names
        }
        self.assertIsNone(project(stars).resolve("m0.py", "gone"))

    def test_a_long_dotted_name_is_refused(self):
        from blackscope import weakness_registry, weakness_scan

        content = b"import a" + b".a" * 300
        detectors = weakness_registry.choose("a.py", content)
        self.assertEqual(
            weakness_scan.examine("a.py", detectors, content)[1], "too-complex"
        )

    def test_nested_assignments_do_not_double(self):
        text = "x"
        for _ in range(40):
            text = f"x[{text} += 1]"
        code = File("a.js", text.encode(), "javascript").code()
        self.assertLess(len([*weakness_code.walk(code.body)]), 1000)

    def test_except_without_brackets(self):
        text = "try:\n    f()\nexcept A, b.C:\n    pass\ndef g(): pass\n"
        code = File("a.py", text.encode(), "python").code()
        self.assertIsNone(code.problem)


class Scan(unittest.TestCase):
    def test_a_detector_gets_files_and_connects_them(self):
        import tempfile
        from pathlib import Path
        from types import SimpleNamespace
        from unittest import mock

        from blackscope import weakness_registry, weakness_scan
        from blackscope.weakness import FOUND, Weakness

        def connect(project):
            yield Weakness(
                "ssrf", "a.py", project.resolve("a.py", "f").line, FOUND, "x"
            )

        fake = SimpleNamespace(
            NAME="fake",
            wants=lambda path, head: path == "Dockerfile",
            read=lambda file: len(file.content),
            connect=connect,
        )
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "a.py").write_text("from b import f\n")
            Path(folder, "b.py").write_text("\ndef f(): pass\n")
            Path(folder, "Dockerfile").write_text("FROM x\n")
            detectors = (*weakness_registry.DETECTORS, fake)
            with mock.patch.object(weakness_registry, "DETECTORS", detectors):
                result = weakness_scan.scan(folder)
        self.assertTrue(result["complete"])
        self.assertEqual(result["files"]["examined"], 3)
        self.assertEqual([e["line"] for e in result["entries"]], [2])

    def test_a_failing_detector_is_said(self):
        from types import SimpleNamespace
        from unittest import mock

        from blackscope import weakness_registry, weakness_scan

        broken = SimpleNamespace(NAME="broken", connect=lambda project: 1 / 0)
        with mock.patch.object(weakness_registry, "DETECTORS", (broken,)):
            found, failed = weakness_scan.judge(weakness_scan.Project({}, [], {}))
        self.assertEqual((found, failed), ([], ["broken"]))


class Tree(unittest.TestCase):
    def nodes(self, path, text):
        file = File(path, text.encode(), weakness_code.language(path))
        code = file.code()
        self.assertIsNone(code.problem)
        return code, [*weakness_code.walk(code.body)]

    def test_python(self):
        _, nodes = self.nodes(
            "a.py", "@app.get('/x')\ndef f(a):\n    if a not in OK and a: pass\n"
        )
        kinds = {type(node) for node in nodes}
        self.assertLessEqual({Decorated, Compare, Logic}, kinds)
        compare = next(n for n in nodes if isinstance(n, Compare))
        self.assertEqual(compare.operators, ["not in"])

    def test_script(self):
        code, nodes = self.nodes(
            "a.tsx",
            "class A { @Get('x') f(@Body() dto: B) { return a !== b } }\n"
            "const x = sql`select ${id}`;\n"
            "export default function P() { return <a href={x} dangerouslySetInnerHTML={{__html: y}}>{z}</a> }",
        )
        kinds = {type(node) for node in nodes}
        self.assertLessEqual({Decorated, Compare, Tagged, Element}, kinds)
        element = next(n for n in nodes if isinstance(n, Element))
        self.assertEqual(
            [name for name, _ in element.pairs],
            ["href", "dangerouslySetInnerHTML", None],
        )
        self.assertEqual([[*m] for m in code.marks.values()], [["dto"]])


if __name__ == "__main__":
    unittest.main()
