"""Which results of the Java flow are found, and which are only a question."""

import time
import unittest
from types import SimpleNamespace
from unittest import mock

from blackscope import (
    weakness_flow,
    weakness_java,
    weakness_java_flow,
    weakness_java_sure,
)
from blackscope.weakness import Step, Weakness
from tests.test_weakness_flow import found

HEAD = """import org.springframework.web.bind.annotation.*; import java.io.*; import java.util.*;
import javax.servlet.http.*; import org.springframework.web.client.RestTemplate;
"""


def told(text):
    """(class, certainty, question) of each result. Lines are not looked at."""
    entries = found({"A.java": HEAD + text})
    return [(e["class"], e["certainty"], e["question"]) for e in entries]


class Sure(unittest.TestCase):
    def route(self, body, more=""):
        return told(
            "@RestController class A { Settings settings; Guard guard;\n"
            '@GetMapping("/x") Object x(@RequestParam String q, HttpServletResponse r)'
            " throws Exception {\n" + body + "\n}\n" + more + "\n}"
        )

    def test_nothing_on_the_way(self):
        self.assertEqual(
            self.route("return new FileInputStream(q);"),
            [("path-traversal", "found", None)],
        )

    def test_a_helper_on_the_way(self):
        for call, question in (
            ("guard.checkAccess(q.length());", weakness_java_sure.HELPED),
            ("ensureMember(r);", weakness_java_sure.HELPED),
            ("Objects.requireNonNull(q);", None),
            ("guard.isEmpty(r);", None),
        ):
            with self.subTest(call=call):
                got = self.route(
                    call + "\nreturn new FileInputStream(q);",
                    "void ensureMember(Object o) {}",
                )
                certainty = "check" if question else "found"
                self.assertEqual(got, [("path-traversal", certainty, question)])

    def test_a_helper_behind_the_place(self):
        got = self.route("Object o = new FileInputStream(q);\nguard.checkAccess(o);")
        self.assertEqual(got, [("path-traversal", "found", None)])

    def test_a_secret_that_a_partner_has(self):
        got = self.route(
            "if (!settings.token.equals(r.getHeader(q))) { return null; }\n"
            "return new FileInputStream(q);"
        )
        self.assertEqual([row[:2] for row in got], [("path-traversal", "check")])

    def test_a_long_way(self):
        for middle, count, question in (
            ("", 4, None),
            ("guard.checkAccess(settings);", 4, weakness_java_sure.HELPED),
            ("", 12, weakness_java_sure.FAR),
        ):
            steps = "".join(
                f"Object s{n}(String t) throws Exception "
                f"{{ {middle if n == 1 else ''} return s{n + 1}(t); }}\n"
                for n in range(count)
            )
            last = f"Object s{count}(String t) throws Exception "
            last += "{ return new FileInputStream(t); }"
            with self.subTest(middle=middle, count=count):
                got = self.route("return s0(q);", steps + last)
                self.assertEqual([row[2] for row in got], [question])

    def test_a_part_is_replaced(self):
        for call, certainty in (
            (r'replace("..", "")', "check"),
            (r'replaceAll("[/;]", "")', "check"),
            (r'replaceAll("[^a-z0-9_-]", "")', None),
            (r'replaceAll("[^a-z./]+", "")', "check"),
            (r'replaceAll(settings.pattern, "")', "check"),
            (r'replace(" ", "_")', "found"),
            (r'replace("\\", "/")', "found"),
            ('replaceFirst("[^a-z0-9]", "")', "found"),
            ('replaceAll("[^a-z0-9]", "/")', "check"),
            (r'replaceAll("[^\\D]", "")', "found"),
            ('replaceAll("[^a-z.]", "")', "check"),
            ('replaceAll("[^z-a]", "")', "check"),
            (r'replaceAll("[^\\w-]+", "_")', None),
        ):
            with self.subTest(call=call):
                got = self.route(f'return new FileInputStream("/data/" + q.{call});')
                expected = [certainty] if certainty else []
                self.assertEqual([row[1] for row in got], expected)

    def test_a_file_that_was_not_read_in_full(self):
        one = Weakness(
            *("path-traversal", "A.java", 3, "found", "What", "java.io"),
            steps=(Step("B.java", 1, "Input"), Step("A.java", 3, "What")),
        )
        flow = SimpleNamespace(units={}, calls=SimpleNamespace(inner={}))
        for parts, question in (
            ({}, None),
            ({"C.java": "too-complex"}, None),
            ({"B.java": "too-complex"}, weakness_java_sure.UNREAD),
        ):
            project = SimpleNamespace(parts=parts)
            [got] = weakness_java_sure.settle(project, flow, [one])
            self.assertEqual(got.question, question)
            self.assertEqual(got.certainty, "check" if question else "found")

    def test_dashes_that_stay(self):
        """Two of them hide the rest of a command in SQL."""
        for letters, expected in (("0-9-", ["check"]), ("0-9", [])):
            got = self.route(
                f'String id = q.replaceAll("[^{letters}]", "");\n'
                "return connection.createStatement().executeQuery("
                '"SELECT * FROM notes WHERE id = " + id + " AND owner = 7");',
                "java.sql.Connection connection;",
            )
            self.assertEqual([row[1] for row in got], expected)

    def test_a_name_with_a_fixed_front(self):
        got = self.route('return new FileInputStream("/data/copy_" + q);')
        self.assertEqual(
            got, [("path-traversal", "check", weakness_java_flow.FRONT_QUESTION)]
        )

    def test_a_helper_that_was_not_read(self):
        """Nobody has read it, so its name proves nothing."""
        for name, certainty in (
            ("isSafeSql", "check"),
            ("isTrusted", "check"),
            ("checkPathTraversal", "check"),
            ("isNotSafePath", "check"),
            ("isWithin", "check"),
            ("allowedHost", "check"),
        ):
            with self.subTest(name=name):
                got = self.route(
                    f"if (!com.other.Checks.{name}(q)) return null;\n"
                    "return new FileInputStream(q);"
                )
                self.assertEqual([row[1] for row in got], [certainty])

    def test_many_results_in_one_method(self):
        """Its calls are looked through once, and not again for each result."""
        reads = "new FileInputStream(q); Texts.look(r);\n" * 150
        with mock.patch.object(
            weakness_java_sure.Ways,
            "first",
            autospec=True,
            side_effect=weakness_java_sure.Ways.first,
        ) as first:
            result = self.route(reads + "return null;")
        self.assertEqual(len(result), 150)
        self.assertLess(first.call_count, 5)

    def test_a_large_project(self):
        """Its methods are worked on in another order, with the same results."""
        body = "this.kept = q; return load();"
        more = "String kept; Object load() throws Exception { return load(1); }\n"
        more += "void alone() {} void alone(int n) {}\n"  # nothing calls these
        more += (
            "Object load(int n) throws Exception { return new FileInputStream(kept); }"
        )
        small = self.route(body, more)
        self.assertEqual([row[0] for row in small], ["path-traversal"])
        with mock.patch.object(weakness_flow, "MANY", 0):
            self.assertEqual(self.route(body, more), small)

    def test_the_time_of_the_preparation_counts(self):
        """The scan stops a detector after a time and keeps nothing of it then."""
        prepared, begun = [], []

        def handlers(space):
            prepared.append(time.process_time())
            return ()

        with (
            mock.patch.object(weakness_java, "handlers", handlers),
            mock.patch.object(
                weakness_java_flow.Flow,
                "run",
                lambda flow: begun.append(flow.start) or [],
            ),
        ):
            self.route("return null;")
        self.assertTrue(begun)
        self.assertLessEqual(begun[0], prepared[0])

    def test_who_gets_there(self):
        """What only administrators, examples or unused methods reach is a question."""
        start = "@RestController MARK class A { Users users; PasswordEncoder encoder;\n"
        start += (
            '@GetMapping("/x") Object x(@RequestParam String q) throws Exception {\n'
        )
        read = start + "return new FileInputStream(q); } }"
        make = """ void MADE(User u) { String s = ""; Random r = new Random();
for (int i = 0; i < 9; i++) s += r.nextInt(10); u.setPassword(encoder.encode(s)); } }"""
        made = start + "make(new User()); return null; }\n" + make
        rights, unused = weakness_java_sure.RIGHTS, weakness_java_sure.UNUSED
        admin, user = (
            "@PreAuthorize(\"hasRole('%s')\")" % "ADMIN",
            '@RolesAllowed("user")',
        )
        for text, mark, question in (
            (read, "", None),
            (read, user, None),
            (read, admin, rights),
            (made.replace("MADE", "make"), "", None),
            (made.replace("MADE", "make"), admin, rights),
            (made.replace("MADE", "other"), "", unused),
        ):
            with self.subTest(text=text[-60:], mark=mark):
                got = [row[1:] for row in told(text.replace("MARK", mark))]
                self.assertEqual(got, [("check" if question else "found", question)])
        entries = found({"examples/A.java": HEAD + read.replace("MARK", "")})
        self.assertEqual(entries[0]["question"], weakness_java_sure.SAMPLE)

    def test_every_role_that_gets_there(self):
        """Only if all of them are administrators, others have no way in."""
        text = """@RestController class A { @Operation(summary = "for a member") %s @GetMapping("/x")
  Object x(@RequestParam String q) throws Exception { return new FileInputStream(q); } }"""
        for mark, certainty in (
            ("@PreAuthorize(\"hasAnyRole('MEMBER','ADMIN')\")", "found"),
            ("@PreAuthorize(\"hasAnyRole('ADMIN', 'SUPERUSER')\")", "check"),
            ("@PreAuthorize(\"hasRole('ADMIN') or hasRole('MEMBER')\")", "found"),
            ("@PreAuthorize(\"hasRole('ADMIN') or #q == 'a'\")", "found"),
            ("@PreAuthorize(\"hasRole('ADMIN') and #q != null\")", "check"),
            ("@PreAuthorize(\"!hasRole('ADMIN')\")", "found"),
            ("@PreAuthorize(\"hasAuthority('ROLE_ADMIN')\")", "check"),
            ('@Secured({"ROLE_USER", "ROLE_ADMIN"})', "found"),
            ('@Secured("ROLE_ADMIN")', "check"),
            ('@RolesAllowed({"member", "admin"})', "found"),
            ("@AdminOnly", "check"),
        ):
            with self.subTest(mark=mark):
                self.assertEqual([row[1] for row in told(text % mark)], [certainty])

    def test_the_rights_that_a_setting_asks_for(self):
        chain = """class Security { SecurityFilterChain chain(HttpSecurity http) throws Exception {
  http.authorizeHttpRequests(a -> a.requestMatchers("/admin/**").hasRole("ADMIN")
    .requestMatchers("/files/**").hasRole("USER")
    .requestMatchers("/both/**").hasAnyRole("USER", "ADMIN")
    .requestMatchers("/said/**").access("hasRole('ADMIN')")
    .anyRequest().authenticated()); return http.build(); } }"""
        text = """@RestController class A { @GetMapping("%s") Object x(@RequestParam String q)
  throws Exception { return new FileInputStream(q); } }
"""
        for address, certainty in (
            ("/admin/x", "check"),
            ("/files/x", "found"),
            ("/both/x", "found"),
            ("/said/x", "check"),
            ("/x", "found"),
        ):
            got = told(text % address + chain)
            self.assertEqual([row[1] for row in got], [certainty], address)

    def test_code_behind_a_condition_is_always_read(self):
        """Another branch, or another class, can hold a condition that is false."""
        read = "return new FileInputStream(q);"
        for text, more in (
            (f"if (enabled) {{ {read} }} else if (false) {{ return null; }}", ""),
            (
                f"if (off) {{ {read} }}",
                "static class B { static final boolean off = false; }",
            ),
        ):
            with self.subTest(text=text):
                got = self.route(
                    f"{text} return null;", f"boolean enabled, off; {more}"
                )
                self.assertEqual(len(got), 1)

    def test_methods_with_the_name_of_a_view(self):
        """In Python these answer a request. In Java they are methods like others."""
        for name in ("get", "post", "put", "patch", "delete"):
            with self.subTest(name=name):
                got = self.route(
                    f"return new FileInputStream({name}(q));",
                    f"String {name}(String a) {{ return a; }}",
                )
                self.assertEqual(got, [("path-traversal", "found", None)])

    def test_a_library_that_is_not_known(self):
        for call, certainty in (
            ("com.other.Text.make(q)", "check"),
            ("org.apache.commons.lang3.StringUtils.lowerCase(q)", "found"),
            ("com.other.Text.trim(q)", "found"),
        ):
            with self.subTest(call=call):
                got = self.route(f"return new FileInputStream({call});")
                self.assertEqual([row[1] for row in got], [certainty])

    def test_an_answer_of_a_model_is_no_echo(self):
        got = self.route(
            "String t = org.springframework.ai.chat.client.ChatClient.create(m)"
            ".prompt(q).call().content();\nr.getWriter().write(t); return null;"
        )
        self.assertEqual(got, [])


class Pages(unittest.TestCase):
    def test_another_method_says_what_the_answer_is(self):
        text = """@RestController class A extends B {
@GetMapping("/a") void a(@RequestParam String q, HttpServletResponse r) throws Exception {
  %s send(r, q); } }
class B { void send(HttpServletResponse r, String t) throws Exception { r.getWriter().write(t); } }"""
        for said, expected in (
            ("", ["found"]),
            ("r.setContentType(MediaType.APPLICATION_JSON_VALUE);", []),
            ('r.setHeader("Content-Type", "text/plain");', []),
            ("r.setContentType(Kinds.of(r));", ["check"]),
        ):
            with self.subTest(said=said):
                self.assertEqual([row[1] for row in told(text % said)], expected)
        # What is said last counts.
        page = text.replace("{ r.getW", '{ r.setContentType("text/html"); r.getW')
        json = page % 'r.setContentType("application/json");'
        self.assertEqual([row[1] for row in told(json)], ["found"])

    def test_the_caller_changes_the_kind_afterwards(self):
        text = """@RestController class A {
@GetMapping("/a") void a(@RequestParam String q, HttpServletResponse r) throws Exception {
  String t = B.pass(q, r); r.setContentType("text/html");
  r.getWriter().write(t); } }
class B { static String pass(String t, HttpServletResponse r) {
  r.setContentType("application/json"); return t; } }"""
        self.assertEqual([row[1] for row in told(text)], ["found"])

    def test_what_another_site_cannot_send(self):
        text = """@RestController class A {
@GetMapping("/a") String a(@RequestHeader("X-Name") String q) { return "Hello " + q; } }"""
        self.assertEqual(told(text), [])


class Hosts(unittest.TestCase):
    def test_a_fixed_host_with_many_types(self):
        """What a value was made from does not name the method that is called on it."""
        text = """@RestController class A { RestTemplate rest; Settings settings;
@GetMapping("/a") Object a(@RequestParam String path) throws Exception {
  String base = base();
  var b = org.springframework.web.util.UriComponentsBuilder.fromUriString(base).path(path);
  return rest.exchange(b.build(false).toUri(), null, null, byte[].class); }
String base() { return Optional.ofNullable(settings.find()).map(this::tidy).orElseThrow(); }
String tidy(String t) { return t.trim(); } }
interface Settings { String find(); }"""
        for many in (0, 1, 40):
            with mock.patch.object(weakness_java_flow, "MANY", many):
                self.assertEqual(told(text), [])


class Randoms(unittest.TestCase):
    USER = """class Setup { PasswordEncoder encoder; Users users;
  void run() { String first = %s; users.save(new User("admin", encoder.encode(first))); }
  public static void main(String[] a) { new Setup().run(); } }
"""
    MAKER = """class %s { static String %s() { Random r = new Random(); String b = "";
  for (int i = 0; i < 9; i++) b += r.nextInt(10); return b; } }"""

    def test_a_first_password(self):
        for home, name in (("Texts", "some"), ("Passwords", "random")):
            with self.subTest(home=home):
                got = told(self.USER % f"{home}.{name}()" + self.MAKER % (home, name))
                self.assertEqual(got, [("weak-random", "found", None)])

    def test_a_maker_that_nobody_uses_for_a_password(self):
        got = told(self.MAKER % ("Passwords", "random"))
        self.assertEqual([row[:2] for row in got], [("weak-random", "check")])
        self.assertEqual(told(self.MAKER % ("Texts", "some")), [])

    def test_another_encoder(self):
        user = self.USER.replace("PasswordEncoder encoder", "Encoder encoder")
        got = told(user % "Texts.some()" + self.MAKER % ("Texts", "some"))
        self.assertEqual(got, [])


if __name__ == "__main__":
    unittest.main()
