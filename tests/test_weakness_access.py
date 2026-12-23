import re
import time
import unittest

from blackscope import access, weakness_access, weakness_registry, weakness_scan
from blackscope.access import Facts, Operation, Place, judge
from blackscope.weakness import CHECK
from tests import access_cases

SHORT = {
    access.SIGN_IN: "S",
    access.OWNER: "O",
    access.ROLE: "R",
    access.UNVERIFIED: "T",
    access.ADDRESS: "A",
}


def project(files):
    facts = {}
    for path, text in files.items():
        content = text.encode()
        detectors = weakness_registry.choose(path, content[:4096])
        if detectors is None:
            continue
        found, problem = weakness_scan.examine(path, detectors, content)
        if problem:
            raise AssertionError(f"{path}: {problem}")
        for name, value in found.items():
            facts.setdefault(name, {})[path] = value
    return weakness_scan.Project(facts, files, {})


def mark(result):
    """+ stands for a question where other routes ask before they touch the same records."""
    if result.certainty != CHECK:
        return ""
    return "+" if "others-ask" in result.facts else "?"


def cases(text):
    for case in re.split("(?m)^##### ", text)[1:]:
        title, _, body = case.partition("\n")
        name, _, expected = title.partition("|")
        files = {}
        for part in re.split("(?m)^=== ", body)[1:]:
            path, _, content = part.partition("\n")
            files[path.strip()] = content
        yield name, sorted(expected.split()), files


class Apps(unittest.TestCase):
    def check(self, text):
        for name, expected, files in cases(text):
            with self.subTest(name):
                app = project(files)
                found = [*weakness_access.connect(app)]
                self.assertFalse(app.access.partly)
                marks = [SHORT[w.rule] + mark(w) for w in found]
                self.assertEqual(sorted(marks), expected)

    def test_javascript_and_typescript(self):
        self.check(access_cases.SCRIPT)

    def test_python(self):
        self.check(access_cases.PYTHON)

    def test_shapes_of_real_apps(self):
        self.check(access_cases.SHAPES)

    def test_tables_in_tables_take_no_time(self):
        start = (
            "const app = require('express')();\napp.post('/a', async (req, res) => {\n"
        )
        end = "  await prisma.note.update({ where: { id: 1 }, data: a });\n});\n"
        doubled = "".join(
            f"  a = {{ p{i}: a, q{i}: a, r{i}: a }};\n" for i in range(40)
        )
        circles = "".join(f"  a.x{i} = a; a.y{i} = {{ a, b: a }};\n" for i in range(60))
        for body in (
            f"  let a = req.body;\n{doubled}",
            f"  const a = {{}};\n{circles}",
        ):
            app = project({"a.js": start + body + end})
            began = time.process_time()
            self.assertEqual(len([*weakness_access.connect(app)]), 1)
            self.assertLess(time.process_time() - began, 5)

    def test_what_is_too_deep_is_said(self):
        for count, results, partly in ((12, 1, set()), (30, 0, {"a.js"})):
            steps = "".join(
                f"async function f{i}(a) {{ await f{i + 1}(a); }}\n"
                for i in range(count)
            )
            text = (
                f"const app = require('express')();\n{steps}async function f{count}(a) "
                "{ await prisma.note.delete({ where: { id: a } }); }\n"
                "app.delete('/n/:id', async (req, res) => { await f0(req.params.id); });\n"
            )
            app = project({"a.js": text})
            with self.subTest(count):
                self.assertEqual(len([*weakness_access.connect(app)]), results)
                self.assertEqual(app.access.partly, partly)

    def test_results_name_places_and_no_code(self):
        files = {
            "app/api/orders/[id]/route.ts": (
                "import { auth } from '@/auth'\n"
                "import { remove } from '@/lib/orders'\n"
                "export async function DELETE(req, { params }) {\n"
                "  const session = await auth()\n"
                "  if (!session) return new Response('', { status: 401 })\n"
                "  await remove(params.id)\n}\n"
            ),
            "lib/orders.ts": (
                "export const remove = (zebra) =>\n"
                "  prisma.order.delete({ where: { id: zebra } })\n"
            ),
        }
        (found,) = weakness_access.connect(project(files))
        self.assertEqual((found.path, found.line), ("lib/orders.ts", 2))
        steps = [(step.path, step.line) for step in found.steps]
        self.assertEqual(
            steps, [("app/api/orders/[id]/route.ts", 3), ("lib/orders.ts", 2)]
        )
        self.assertNotIn("zebra", repr(found))

    def test_routes_for_other_detectors(self):
        files = {
            "main.py": (
                "from fastapi import FastAPI\napp = FastAPI()\n"
                "@app.post('/notes/{id}')\ndef change(id: int, text: str):\n    return 1\n"
            )
        }
        (route,) = project(files).routes
        self.assertEqual(route.inputs, ())
        self.assertEqual(
            (route.name, route.line, route.method, route.address, route.framework),
            ("change", 4, "POST", "/notes/{id}", "FastAPI"),
        )

    def test_a_message_from_another_service_is_asked_about_its_signature(self):
        python = (
            "from flask import Flask, request\nfrom .models import Order, db\n"
            "app = Flask(__name__)\n@app.post('{}')\ndef take():\n"
            "    order = Order.query.get(request.json['id'])\n    {}\n"
            "    db.session.commit()\n    return ''\n"
        )
        script = (
            "import { Hono } from 'hono';\nexport const hooks = new Hono();\n"
            "hooks.post('/deposit', async (c) => {\n  const e = await c.req.json();\n"
            "  await prisma.order.update({ where: { id: e.id }, data: { state: 'done' } });\n"
            "  return c.json({});\n});\n"
        )
        for path, code, asked in (
            ("app.py", python.format("/payments/done", "order.paid = True"), True),
            ("app.py", python.format("/orders/callbacks", "order.done = True"), True),
            ("src/hooks.ts", script, True),
            ("app.py", python.format("/orders/done", "order.done = True"), False),
            ("app.py", python.format("/orders/<key>", "order.paid = True"), False),
        ):
            with self.subTest(path=path, code=code):
                (result,) = weakness_access.connect(project({path: code}))
                self.assertEqual(result.rule, "missing-sign-in-check")
                self.assertEqual(result.certainty, "check")
                self.assertEqual("signature" in result.question, asked)
                self.assertEqual("from-service" in result.facts, asked)

    def test_a_matcher_is_never_used_as_a_pattern(self):
        from blackscope.access_routes import fits

        self.assertFalse(fits("/((?!api|_next/static).*)", "/api/orders"))
        self.assertTrue(fits("/((?!api|_next/static).*)", "/orders"))
        self.assertTrue(fits("/dashboard/:path*", "/dashboard/a"))
        self.assertFalse(fits("/dashboard/:path*", "/api/a"))
        self.assertTrue(fits("/(a+)+" + "a" * 5000, "/" + "a" * 5000))


class Rules(unittest.TestCase):
    """The common form that every language fills in."""

    def facts(self, kind="delete", model="order", **more):
        place = Place("a.go", 3)
        operation = Operation(kind, model, Place("b.go", 9), by_request=True)
        return Facts("gin", "DELETE", place, "/x/:id", operations=[operation], **more)

    def rules(self, *facts, **more):
        return [(r.rule, r.certainty) for r in judge(facts, **more)]

    def strengths(self, *facts, **more):
        return [r.strength for r in judge(facts, **more)]

    def test_sign_in(self):
        asked = [(access.SIGN_IN, access.CHECK)]
        self.assertEqual(self.rules(self.facts(), has_sign_in=True), asked)
        self.assertEqual(self.rules(self.facts(), has_sign_in=False), asked)
        found = [(access.SIGN_IN, access.FOUND)]
        self.assertEqual(self.rules(self.facts(ignored=True), has_sign_in=True), found)
        other = self.facts(signed=True, owner=True)
        other.place = Place("c.go", 5)
        self.assertEqual(self.strengths(self.facts(), other), [2])
        self.assertEqual(self.strengths(self.facts(cut=True), other), [0])
        self.assertEqual(self.strengths(self.facts(), has_sign_in=True), [1])
        for name in ("role", "secret", "unsure", "verified"):
            with self.subTest(name):
                facts = self.facts(**{name: True})
                self.assertEqual(self.rules(facts, has_sign_in=True), [])

    def test_owner(self):
        asked = [(access.OWNER, access.CHECK)]
        self.assertEqual(self.rules(self.facts(signed=True)), asked)
        self.assertEqual(self.strengths(self.facts(signed=True)), [0])
        other = self.facts(signed=True)
        other.place, other.operations[0].tied = Place("c.go", 5), True
        self.assertEqual(self.rules(self.facts(signed=True), other), asked)
        self.assertEqual(self.strengths(self.facts(signed=True), other), [2])
        for doubt in ("loose", "cut", "partial", "distant"):
            with self.subTest(doubt):
                facts = self.facts(signed=True, **{doubt: True})
                self.assertEqual(self.rules(facts, other), asked)
                self.assertEqual(self.strengths(facts, other), [0])
        self.assertEqual(self.rules(self.facts(signed=True, owner=True)), [])
        self.assertEqual(self.rules(self.facts("read", "product", signed=True)), [])

    def test_an_error_costs_only_its_route(self):
        broken = self.facts()
        broken.operations, broken.place = [None], Place("broken.go")
        failed = set()
        found = judge([broken, self.facts()], (), True, failed)
        self.assertEqual((len(found), failed), (1, {"broken.go"}))

    def test_public_names_stay_silent(self):
        facts = self.facts("read", "user")
        facts.pattern = "/login"
        self.assertEqual(self.rules(facts, has_sign_in=True), [])


if __name__ == "__main__":
    unittest.main()
