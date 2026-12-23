import tempfile
import unittest
from pathlib import Path

from blackscope import weakness_scan
from tests.apart import setUpModule  # noqa: F401

SERVLET = """package shop;
import jakarta.servlet.http.*;
public class Export extends HttpServlet {
  private static final String TOKEN = System.getenv("TOKEN");
  protected void doPut(HttpServletRequest request, HttpServletResponse response) throws java.io.IOException {
    if (!TOKEN.equals(request.getHeader("X-Token"))) {
      REFUSE
    }
    REST
  }
}
"""
SIGN_IN = ("missing-sign-in-check", 7, "found")


class JavaShapes(unittest.TestCase):
    def check(self, text, *expected, more=None):
        with tempfile.TemporaryDirectory() as folder:
            for name, content in {"Main.java": text, **(more or {})}.items():
                Path(folder, name).write_text(content)
            result = weakness_scan.scan(folder)
        self.assertEqual(([], True), (result["failed"], result["complete"]))
        entries = [e for e in result["entries"] if e["class"] in self.WANTED]
        self.assertEqual(
            sorted(expected),
            sorted((e["class"], e["line"], e["certainty"]) for e in entries),
            text,
        )

    WANTED = (
        *("missing-sign-in-check", "missing-role-check", "code-injection"),
        "unsafe-deserialization",
    )

    def refused(self, refuse, rest, *expected):
        text = SERVLET.replace("REFUSE", refuse).replace("REST", rest)
        self.check(text, *expected)

    def test_a_refusal_that_does_not_end_the_method(self):
        work = 'new Store().save(request.getParameter("rows"));'
        for refuse in (
            "response.sendError(401);",
            "response.sendError(HttpServletResponse.SC_UNAUTHORIZED);",
            'response.sendRedirect("/login");',
        ):
            self.refused(refuse, work, SIGN_IN)
        role = "missing-role-check", 7, "found"
        self.refused("response.sendError(403);", work, role)
        unsure = "missing-sign-in-check", 7, "check"
        self.refused("writeResponse(response, UNAUTHORIZED);", work, unsure)

    def test_a_refusal_that_ends_the_method(self):
        work = 'new Store().save(request.getParameter("rows"));'
        for refuse in (
            "response.sendError(401); return;",
            'response.sendError(401); throw new IllegalStateException("no");',
            'response.sendRedirect("/start");',
            "response.sendError(404);",
            "response.setStatus(401);",
        ):
            self.refused(refuse, work)
        self.refused("response.sendError(401);", 'log.info("done");')
        self.refused("response.sendError(401);", "return;")
        self.refused("response.sendError(401);", "response.flushBuffer();")
        self.refused(f"response.sendError(401); }} else {{ {work}", 'log.info("done");')

    def test_very_many_refusals(self):
        many = "if (a) { response.sendError(401); }\n" * 20_000
        with tempfile.TemporaryDirectory() as folder:
            text = SERVLET.replace("REFUSE", "return;").replace("REST", many)
            Path(folder, "Main.java").write_text(text)
            result = weakness_scan.scan(folder)
        self.assertEqual(([], False), (result["failed"], result["complete"]))

    def test_what_hangs_on_another_condition(self):
        refuse = "response.sendError(401);"
        work = 'new Store().save(request.getParameter("rows"));'
        asked = "missing-sign-in-check", 7, "check"
        for rest, *expected in (
            (f'if (TOKEN.equals(request.getHeader("X-Token"))) {{ {work} }}',),
            (f"if (response.isCommitted()) {{ return; }} {work}",),
            (f"if (!TOKEN.equals(given)) return; {work}",),
            (f"if (full) {{ {work} }}", asked),
            (f"if (full) {{ log.info(rows); }} {work}", SIGN_IN),
            (f"try {{ {work} }} catch (Exception e) {{ }}", SIGN_IN),
        ):
            self.refused(refuse, rest, *expected)
        self.refused(f"ok = false; {refuse}", f"if (ok) {{ {work} }}")

    def objects(self, name, body=""):
        return f"""package shop; import java.io.*;
class Main {{
  static Object read(byte[] data) throws Exception {{
    return new {name}(new ByteArrayInputStream(data)).readObject();
  }}
  static class Own extends ObjectInputStream {{
    Own(InputStream in) throws IOException {{ super(in); }}
    {body}
  }}
}}
"""

    def test_objects_from_bytes_that_are_handed_over(self):
        asked = "unsafe-deserialization", 4, "check"
        self.check(self.objects("ObjectInputStream"), asked)
        self.check(self.objects("Own"), asked)
        name = (
            "protected Class<?> resolveClass(ObjectStreamClass kind) throws IOException"
        )
        self.check(
            self.objects(
                "Own",
                name
                + ' { if (!NAMES.contains(kind.getName())) throw new IOException("no");'
                " return super.resolveClass(kind); }",
            )
        )
        other = "return Class.forName(kind.getName(), false, loader);"
        self.check(self.objects("Own", f"{name} {{ {other} }}"), asked)
        self.check(self.objects("ValidatingObjectInputStream"))
        self.check(self.objects("ObjectMapperReader"))
        named = """import java.io.*; class Main {
  static void read(byte[] data, java.util.function.Consumer<Object> use) throws Exception {
    ObjectInputStream in = new KIND(new ByteArrayInputStream(data));
    WHO.accept(OBJECT); use.accept(in.readObject()); } }
"""
        name = named.replace("KIND", "ObjectInputStream")
        self.check(name.replace("WHO", "use").replace("OBJECT", "data"), asked)
        self.check(name.replace("WHO", "in").replace("OBJECT", "Order.class"))
        file = "return new ObjectInputStream(new FileInputStream(name)).readObject();"
        self.check(
            "import java.io.*; class Main { static Object read(String name)"
            f" throws Exception {{ {file} }} }}"
        )

    def test_a_class_by_a_name_cut_out_of_a_text(self):
        text = """class Main {
  static Object make(String text) throws Exception {
    String[] parts = text.split("#");
    CHECK
    Class<?> kind = Class.forName(parts[0]);
    return kind.getConstructor(String.class).newInstance(parts[1]);
  }
}
"""
        self.check(text.replace("CHECK", ""), ("code-injection", 5, "check"))
        self.check(text.replace("CHECK", "if (!isAllowed(parts[0])) return null;"))
        self.check(text.replace("CHECK", "").replace("text.split", "NAMES.split"))

    def test_a_style_sheet_that_is_handed_over(self):
        text = """import javax.xml.transform.*; import javax.xml.transform.stream.*;
class Main {
  static void page(java.io.Reader sheet, Source page, Result out) throws Exception {
    TransformerFactory factory = TransformerFactory.newInstance();
    LIMIT
    factory.newTransformer(new StreamSource(sheet)).transform(page, out);
  }
}
"""
        self.check(text.replace("LIMIT", ""), ("code-injection", 6, "check"))
        limit = "factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);"
        self.check(text.replace("LIMIT", limit))
        self.check(text.replace("LIMIT", "").replace("(sheet)", "(OWN_SHEET)"))


if __name__ == "__main__":
    unittest.main()
