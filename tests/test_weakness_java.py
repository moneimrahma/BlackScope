import unittest
from unittest import mock

from blackscope import weakness_flow, weakness_java_flow
from tests.apart import setUpModule  # noqa: F401
from tests.test_weakness_flow import found

WEB = "package shop.web;\nimport org.springframework.web.bind.annotation.*;\n"


class Java(unittest.TestCase):
    def check(self, files, *expected):
        if isinstance(files, str):
            files = {"A.java": files}
        entries = found(files)
        self.assertEqual(
            sorted((e["class"], e["path"], e["line"], e["certainty"]) for e in entries),
            sorted((*row, "found")[:4] for row in expected),
            [e["steps"] for e in entries],
        )
        return entries

    def route(self, body, *expected, given="@RequestParam String q", more=""):
        """Lines of the body are counted from 1."""
        text = (
            "import java.io.*; import java.net.*; import java.nio.file.*; import java.util.*;"
            " import org.springframework.web.bind.annotation.*; import javax.servlet.http.*;"
            " import org.springframework.web.multipart.MultipartFile;"
            " @RestController class A { "
            + more
            + ' @GetMapping("/x/{id}") Object x('
            + given
            + ", HttpServletResponse response) throws Exception {\n"
            + body
            + "\n} }"
        )
        return self.check(
            text, *((rule, "A.java", 1 + line, *rest) for rule, line, *rest in expected)
        )

    def test_getters_that_were_checked(self):
        """What order.getFile() was tested for holds when it is called again."""
        more = "static class Order { private String file; public String getFile() { return file; }"
        more += " public void setFile(String f) { file = f; } }"
        given = "@RequestBody Order o, @RequestParam String q"
        self.route(
            """if (o.getFile().contains("..")) { throw new IllegalArgumentException(); }
return new FileInputStream("/data/" + o.getFile());""",
            given=given,
            more=more,
        )
        self.route(
            """if (q.isEmpty()) { if (o.getFile().contains("..")) { throw new IllegalArgumentException(); } }
return new FileInputStream("/data/" + o.getFile());""",
            ("path-traversal", 2),
            given=given,
            more=more,
        )
        self.route(
            """if (o.getFile().contains("..")) { throw new IllegalArgumentException(); }
o.setFile(q);
return new FileInputStream("/data/" + o.getFile());""",
            ("path-traversal", 3),
            given=given,
            more=more,
        )

    def test_what_was_looked_up(self):
        """That nothing was found under a name does not make the name harmless."""
        more = "static Map<String, Object> all = new HashMap<>(); static Object look(String n) { return all.get(n.substring(1)); }"
        read = 'return new FileInputStream("/data/" + q);'
        for body, *expected in (
            (f"if (look(q) != null) {{ return 1; }} {read}", ("path-traversal", 1)),
            (f"if (look(q) == null) {{ {read} }} return 1;", ("path-traversal", 1)),
            (f"if (all.get(q) == null) {{ {read} }} return 1;", ("path-traversal", 1)),
            (f"if (all.get(q) == null) {{ return 1; }} {read}",),
            (f"if (q == null) {{ return 1; }} {read}", ("path-traversal", 1)),
        ):
            with self.subTest(body):
                self.route(body, *expected, more=more)

    def test_last_part_of_a_name(self):
        more = """static String last(String name) {
  int one = name.lastIndexOf('/'); int two = name.lastIndexOf('\\\\');
  int at = (two > one ? two : one);
  if (at != -1) { name = name.substring(at + 1); }
  name = name.replace("=", "").replaceAll("\\\\s", "");
  return name; }"""
        text = '%s; return new FileInputStream("/data/" + q);'
        self.route(text % "q = last(q)", more=more.replace("\n", " "))
        self.route(text % 'q = q.substring(q.lastIndexOf("/") + 1, q.length())')
        self.route(
            text % 'if (q.indexOf("/") > 3) { q = q.trim(); }', ("path-traversal", 1)
        )

    def test_part_of_the_address(self):
        """It has no slash in it, but it can still be SQL."""
        body = """new FileInputStream("/data/" + id);
java.sql.DriverManager.getConnection("x").createStatement().execute("select " + id);
return null;"""
        self.route(body, ("sql-injection", 2), given="@PathVariable String id")

    def test_through_interfaces_and_files(self):
        files = {
            "src/shop/web/NoteController.java": WEB
            + "import shop.store.NoteStore;\n@RestController\npublic class NoteController {\n"
            "  private final NoteStore store;\n"
            "  public NoteController(NoteStore store) { this.store = store; }\n"
            '  @GetMapping("/notes")\n'
            "  public Object list(@RequestParam String order, @RequestParam int page) {\n"
            "    return store.list(order, page);\n  }\n"
            '  @GetMapping("/fixed")\n  public Object fixed() { return store.list("name", 1); }\n}\n',
            "src/shop/store/NoteStore.java": "package shop.store;\npublic interface NoteStore {\n"
            "  Object list(String order, int page);\n}\n",
            "src/shop/store/SqlNoteStore.java": "package shop.store;\n"
            "import org.springframework.jdbc.core.JdbcTemplate;\n"
            "class SqlNoteStore implements NoteStore {\n  private JdbcTemplate jdbc;\n"
            "  public Object list(String order, int page) {\n"
            '    String sql = "select * from note limit " + page;\n    jdbc.queryForList(sql);\n'
            '    return jdbc.queryForList("select * from note order by " + order);\n  }\n}\n',
        }
        (entry,) = self.check(
            files, ("sql-injection", "src/shop/store/SqlNoteStore.java", 8)
        )
        steps = [(s["path"].rpartition("/")[2], s["line"]) for s in entry["steps"]]
        self.assertEqual(
            steps,
            [
                ("NoteController.java", 9),
                ("NoteController.java", 10),
                ("SqlNoteStore.java", 8),
            ],
        )

    def test_values_in_objects(self):
        files = {
            "Order.java": "package shop;\nimport lombok.Data;\n@Data\npublic class Order {\n"
            "  private Long id;\n  private String file;\n  private Kind kind;\n}\n",
            "Kind.java": "package shop;\npublic enum Kind { A, B }\n",
            "Web.java": "package shop;\nimport org.springframework.web.bind.annotation.*;\n"
            "import java.io.FileInputStream;\n@RestController\nclass Web {\n"
            '  @PostMapping("/a") void a(@RequestBody Order order) throws Exception {\n'
            '    new FileInputStream("f/" + order.getId());\n'
            '    new FileInputStream("f/" + order.getKind());\n'
            '    new FileInputStream("f/" + order.getFile());\n  }\n'
            '  @PostMapping("/b") void b(@RequestParam String name) throws Exception {\n'
            "    Order order = new Order();\n    order.setFile(name);\n    open(order);\n"
            '    Order other = new Order();\n    other.setFile("x");\n    open(other);\n  }\n'
            "  private void open(Order order) throws Exception {\n"
            "    new FileInputStream(order.getFile());\n  }\n}\n",
        }
        self.check(
            files, ("path-traversal", "Web.java", 9), ("path-traversal", "Web.java", 20)
        )

    def test_two_callers_do_not_mix(self):
        self.route(
            'Runtime.getRuntime().exec(same("ls"));\nRuntime.getRuntime().exec(same(q));',
            ("command-injection", 2),
            more="String same(String v) { return v; }",
        )

    def test_texts_and_parameters(self):
        self.route(
            "java.sql.Connection c = null;\n"
            'c.prepareStatement("select * from t where n = ?").setString(1, q);\n'
            'StringBuilder b = new StringBuilder("select * from t where 1 = 1");\n'
            'if (q != null) b.append(" and n = ?");\nc.prepareStatement(b.toString());\n'
            'b.append(" and n = \'").append(q);\nc.prepareStatement(b.toString());\n'
            'c.createStatement().executeQuery(String.format("select %s", q));',
            ("sql-injection", 7),
            ("sql-injection", 8),
        )

    def test_commands(self):
        self.route(
            'new ProcessBuilder("sh", "-c", "ping " + q);', ("command-injection", 1)
        )
        self.route('new ProcessBuilder("ping", q);')
        self.route("new ProcessBuilder(q);", ("command-injection", 1))
        self.route(
            'Runtime.getRuntime().exec("ping " + q);', ("command-injection", 1, "check")
        )
        self.route(
            'List<String> l = new ArrayList<>();\nl.add("ping");\nl.add(q);\nnew ProcessBuilder(l);'
        )
        self.route(
            'List<String> l = new ArrayList<>();\nl.add("bash");\nl.add(q);\nnew ProcessBuilder(l);',
            ("command-injection", 4),
        )

    def test_paths(self):
        self.route('Files.readString(Paths.get("files", q));', ("path-traversal", 1))
        self.route(
            'Path root = Paths.get("files");\nPath p = root.resolve(q).normalize();\n'
            "if (!p.startsWith(root)) throw new IOException();\nFiles.readString(p);"
        )
        self.route(
            'File dir = new File("files");\nFile f = new File(dir, q);\n'
            "if (!f.getCanonicalPath().startsWith(dir.getCanonicalPath() + File.separator)) {\n"
            "  return null;\n}\nnew FileInputStream(f);"
        )
        # The beginning of a path that is not made plain says nothing.
        self.route(
            'String p = "/files/" + q;\nif (!p.startsWith("/files/")) return null;\n'
            "new FileInputStream(p);",
            ("path-traversal", 3),
        )
        self.route('if (q.contains("..")) return null;\nnew FileInputStream(q);')
        self.route(
            'for (String part : q.split("/")) {\n'
            '  if (part.equals("..")) throw new IOException();\n}\nnew FileInputStream(q);'
        )
        self.route(
            'if (!q.matches("[a-z]+")) return null;\nnew FileInputStream("f/" + q);'
        )

    def test_uploads(self):
        given = "MultipartFile file"
        self.route(
            'file.transferTo(new File("up/" + file.getOriginalFilename()));',
            ("path-traversal", 1),
            given=given,
        )
        self.route(
            "String n = file.getOriginalFilename();\n"
            'String end = n.substring(n.lastIndexOf("."));\n'
            'File f = new File("up/" + UUID.randomUUID() + end);\nfile.transferTo(f);\n'
            'Files.copy(file.getInputStream(), Paths.get("up", "fixed"));',
            given=given,
        )

    def test_archives(self):
        text = (
            "import java.io.*; import java.util.zip.*;\nclass A { void x(ZipInputStream in, File dir) throws Exception {\n"
            "ZipEntry e = in.getNextEntry();\nFile f = new File(dir, e.getName());\n%s\nnew FileOutputStream(f);\n}\n"
            "public static void main(String[] a) throws Exception { new A().x(null, null); } }"
        )
        self.check(text % "", ("path-traversal", "A.java", 6))
        self.check(
            text
            % "if (!f.toPath().normalize().startsWith(dir.toPath())) throw new IOException();"
        )

    def test_addresses(self):
        self.route("new URL(q).openStream();", ("ssrf", 1, "check"))
        self.route('new URL("https://api.example/" + q).openStream();')
        self.route('new URL("https://" + q + "/a").openStream();', ("ssrf", 1, "check"))
        self.route(
            'URL u = new URL(q);\nif (!"api.example".equals(u.getHost())) return null;\nu.openStream();'
        )
        self.route("response.sendRedirect(q);", ("open-redirect", 1))
        self.route('response.sendRedirect("/user/" + q);')

    def test_a_place_in_an_address_that_is_filled(self):
        for text, *expected in (
            ('"http://HOST/a".replace("HOST", q)', ("ssrf", 1, "check")),
            ('"http://shop.example/HOST".replace("HOST", q)',),
            ('Settings.address().replace("{id}", q)',),
        ):
            with self.subTest(text):
                self.route(f"return new URL({text}).openStream();", *expected)

    def test_input_that_is_put_into_a_text(self):
        text = (
            WEB
            + """import java.sql.*;
@RestController class A {
  private final Connection db;
  A(Connection db) { this.db = db; }
  @GetMapping("/rooms") ResultSet rooms(@RequestParam String name) throws Exception {
    String text = "SELECT id FROM rooms WHERE name = '{name}'".replace("{name}", name);
    return db.createStatement().executeQuery(text);
  }
}
"""
        )
        self.check(text, ("sql-injection", "A.java", 9, "check"))

    def test_answers(self):
        head = "import org.springframework.web.bind.annotation.*;\n"
        method = (
            '@GetMapping("/x") String x(@RequestParam String q) {\n return %s;\n} }'
        )
        self.check(
            head + "@RestController class A { " + method % '"<b>" + q',
            ("xss", "A.java", 3),
        )
        self.check(
            head
            + "import org.springframework.web.util.HtmlUtils; @RestController class A { "
            + method % '"<b>" + HtmlUtils.htmlEscape(q)'
        )
        page = head + "@org.springframework.stereotype.Controller class A { "
        self.check(page + method % '"redirect:" + q', ("open-redirect", "A.java", 3))
        self.check(page + method % '"redirect:/list?q=" + q')
        self.check(page + method % '"list"')

    def test_servlets_and_jaxrs(self):
        self.check(
            "import javax.servlet.http.*;\nclass A extends HttpServlet {\n"
            "void doGet(HttpServletRequest r, HttpServletResponse s) throws Exception {\n"
            's.getWriter().println("Hello " + r.getParameter("n"));\n} }\n'
            "class B extends HttpServlet {\n"
            "void doGet(HttpServletRequest r, HttpServletResponse s) throws Exception {\n"
            's.setContentType("application/json");\ns.getWriter().println(r.getParameter("n"));\n} }',
            ("xss", "A.java", 4),
        )
        rest = (
            "import jakarta.ws.rs.*; import jakarta.persistence.EntityManager;\n"
            '@Path("/n") class A {\n EntityManager em;\n@GET Object x(@QueryParam("q") %s q) {\n'
            'return em.createQuery("from N where n = " + q);\n} }'
        )
        self.check(rest % "String", ("sql-injection", "A.java", 5))
        self.check(rest % "Long")

    def test_loaders(self):
        given = "@RequestBody byte[] q"
        self.route(
            "new ObjectInputStream(new ByteArrayInputStream(q)).readObject();",
            ("unsafe-deserialization", 1),
            given=given,
        )
        self.route(
            "new org.yaml.snakeyaml.Yaml(new org.yaml.snakeyaml.constructor.SafeConstructor()).load(q);"
        )

    def test_a_test_of_one_field_says_nothing_about_another(self):
        self.route(
            'if (q.name().equals("a")) new FileInputStream(q.file());',
            ("path-traversal", 1),
            given="@RequestBody P q",
            more="record P(String name, String file) {}",
        )

    def test_overloads(self):
        self.route(
            'size(new File("a"));\nsize(q);',
            more="long size(File f) throws Exception { new FileInputStream(f); return 1; }"
            " long size(String text) { return text.length(); }",
        )

    def test_a_folder_that_only_begins_the_same(self):
        for test, count in (
            ("f.getCanonicalPath().startsWith(base.getCanonicalPath())", 1),
            ("f.getCanonicalPath().startsWith(base.getCanonicalPath() + '/')", 0),
            ("f.toPath().normalize().startsWith(base.toPath().normalize())", 0),
        ):
            with self.subTest(test=test):
                self.route(
                    'File base = new File("/data/files"); File f = new File(base, q);\n'
                    f"if (!{test}) throw new IOException();\nnew FileInputStream(f);",
                    *[("path-traversal", 3, "check")] * count,
                )

    def test_a_helper_that_only_asks_whether_there_is_something(self):
        for name, certainty in (("isNotBlank", "found"), ("isNotAllowed", "check")):
            with self.subTest(name=name):
                self.route(
                    f"if (Texts.{name}(q)) {{ new FileInputStream(q); }}",
                    ("path-traversal", 1, certainty),
                )

    def test_every_dangerous_call_is_told(self):
        entries = found(
            {
                "A.java": """import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
@RestController class A { JdbcTemplate jdbc;
  @GetMapping("/a") void a(@RequestParam String q) {
    if (q.length() > 3) {
      jdbc.queryForList("select * from notes where city = '" + q + "'");
      jdbc.queryForList("select * from people where city = '" + q + "'");
    } else {
      jdbc.execute("delete from notes where city = '" + q + "'");
    }
  } }
"""
            }
        )
        self.assertEqual([e["line"] for e in entries], [6, 7, 9])

    def test_a_static_field_by_its_short_name(self):
        code = """import java.sql.*; import org.springframework.web.bind.annotation.*;
@RestController class A { static Connection db;
  @GetMapping("/a") void a(@RequestParam String q) throws SQLException {
    db.createStatement().executeQuery("select * from notes where id = '" + q + "'");
  } }
"""
        self.assertEqual([e["line"] for e in found({"A.java": code})], [4])

    def test_answers_that_send_a_visitor_on(self):
        code = """import java.net.URI; import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
@RestController class A {
  @GetMapping("/a") ResponseEntity<Void> a(@RequestParam String q) {
    return ANSWER;
  } }
"""
        for answer, count in (
            ("ResponseEntity.status(302).location(URI.create(q)).build()", 1),
            ('ResponseEntity.status(302).header("Location", q).build()', 1),
            ('ResponseEntity.status(302).header("X-Name", q).build()', 0),
            ("ResponseEntity.status(201).location(URI.create(q)).build()", 0),
            (
                "ResponseEntity.status(HttpStatus.CREATED).location(URI.create(q)).build()",
                0,
            ),
            (
                'ResponseEntity.status(302).location(URI.create("/notes/" + q)).build()',
                0,
            ),
        ):
            entries = found({"A.java": code.replace("ANSWER", answer)})
            self.assertEqual(
                [e["class"] for e in entries], ["open-redirect"] * count, answer
            )

    def test_a_client_that_refuses_addresses(self):
        code = """import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.bind.annotation.*;
@RestController class A { private WebClient client;
  A() { client = WebClient.builder().clientConnector(new Connector(Clients.NAME())).build(); }
  @GetMapping("/a") Object a(@RequestParam String q) {
    return Mono.just(q).flatMap(address -> client.get().uri(address)); } }
class Clients { static HttpClient NAME() { return HttpClient.create(); } }
"""
        for name, question in (
            ("secureClient", weakness_java_flow.CLIENT_QUESTION),
            ("newClient", weakness_java_flow.ANY_ADDRESS),
        ):
            entries = found({"A.java": code.replace("NAME", name)})
            self.assertEqual([e["question"] for e in entries], [question], name)

    def test_overloads_by_the_type_of_a_variable(self):
        code = """import java.nio.file.*; import org.springframework.web.bind.annotation.*;
@RestController class A {
  @GetMapping("/a") void a(@RequestParam java.util.Map<String, String> all) throws Exception {
    KIND name = all.get("name"); Reader.read(name);
  } }
class Reader {
  static void read(String text) { }
  static void read(Path file) throws Exception { Files.readAllBytes(file); }
}
"""
        for kind, count in (("String", 0), ("Path", 1)):
            entries = found({"A.java": code.replace("KIND", kind)})
            self.assertEqual(len(entries), count, kind)

    def test_overloads_for_files(self):
        entries = found(
            {
                "A.java": """import java.io.*; import java.util.*;
import org.springframework.web.multipart.MultipartFile; import org.springframework.web.bind.annotation.*;
@RestController class A {
  @PostMapping("/a") void a(@RequestParam List<MultipartFile> files) {
    files.forEach(file -> { Store.save(file); });
  } }
class Store {
  static void save(MultipartFile file) { }
  static void save(File file) throws IOException { new FileInputStream(file); }
}
"""
            }
        )
        self.assertEqual(entries, [])

    def test_application_code_with_names_like_tests(self):
        web = """package shop; import org.springframework.web.bind.annotation.*; import java.io.*;
@RestController class TestPlanController { TestPlanStore store;
  @GetMapping("/a") Object a(@RequestParam String q) throws Exception { return store.read(q); } }
"""
        store = """package shop; import java.io.*;
class TestPlanStore { Object read(String name) throws Exception {
  return new FileInputStream("/data/" + name); } }
"""
        names = "TestPlanController.java", "TestPlanStore.java"
        for folder, count in (
            ("src/main/java/shop/", 1),
            ("app/src/main/java/shop/test/", 1),
            ("src/test/java/shop/", 0),
            ("tests/app/src/main/java/shop/", 0),
        ):
            files = {folder + n: t for n, t in zip(names, (web, store), strict=True)}
            entries = [e for e in found(files) if not e["test_code"]]
            self.assertEqual(len(entries), count, folder)

    def test_broken_and_odd_code_is_read(self):
        for text in (
            "class A { void x() { a.b(",
            "@interface X { int v() default 1; }",
            "/** x */ @A package a.b;",
            "class A { List<@Size(max = 3) String> a; int[] b = {1, 2}, c[]; }",
            'class A { Object x = switch (1) { case 1 -> "a"; default -> { yield 2; } }; }',
            "class A { { b.c(d -> { return e; }); } static { f(G::new); } }",
            'class A { void f(String x) { switch (x) { case "a": break; default: } } }',
        ):
            with self.subTest(text):
                try:
                    self.assertEqual(found({"A.java": text}), [])
                except AssertionError as error:
                    self.assertIn("broken-syntax", str(error))


class JavaLargeProjects(unittest.TestCase):
    def test_a_way_through_other_classes_is_kept(self):
        files = {
            "A.java": """import org.springframework.web.bind.annotation.*;
@RestController class A { Middle middle;
  @GetMapping("/a") void a(@RequestParam String name) throws Exception { middle.pass(name); } }
""",
            "Middle.java": "interface Middle { void pass(String text); }\n",
            "Impl.java": "class Impl implements Middle { Last last;\n"
            "  public void pass(String text) { last.run(text); } }\n",
            "Last.java": "class Last {\n"
            '  void run(String text) throws Exception { Runtime.getRuntime().exec("ls " + text); } }\n',
        }
        small = found(files)
        with mock.patch.object(weakness_flow, "MANY", 0):
            large = found(files)
        self.assertEqual([e["class"] for e in small], ["command-injection"])
        self.assertEqual(small, large)


if __name__ == "__main__":
    unittest.main()
