import re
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
                marks = [SHORT[w.rule] + "?" * (w.certainty == CHECK) for w in found]
                self.assertEqual(sorted(marks), expected)

    def test_javascript_and_typescript(self):
        self.check(access_cases.SCRIPT)

    def test_python(self):
        self.check(access_cases.PYTHON)

    def test_shapes_of_real_apps(self):
        self.check(access_cases.SHAPES)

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

    def test_sign_in(self):
        found = [(access.SIGN_IN, access.FOUND)]
        self.assertEqual(self.rules(self.facts(), has_sign_in=True), found)
        asked = [(access.SIGN_IN, access.CHECK)]
        self.assertEqual(self.rules(self.facts(), has_sign_in=False), asked)
        for name in ("role", "secret", "unsure", "verified"):
            with self.subTest(name):
                facts = self.facts(**{name: True})
                self.assertEqual(self.rules(facts, has_sign_in=True), [])

    def test_owner(self):
        found = [(access.OWNER, access.FOUND)]
        self.assertEqual(self.rules(self.facts(signed=True)), found)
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
