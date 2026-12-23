import unittest

from tests.apart import setUpModule  # noqa: F401
from tests.test_weakness_flow import found

WEB = "import org.springframework.web.bind.annotation.*;\n"


class JavaMappers(unittest.TestCase):
    MAPPER = """package shop; public interface OrderMapper {
  List<Order> list(@Param("sort") String sort, @Param("name") String name);
  List<Order> byId(@Param("id") Long id);
}
"""
    WEB = (
        "package shop;\n"
        + WEB
        + """@RestController class A { private OrderMapper mapper;
  @GetMapping("/a") Object a(@RequestParam String q) { return mapper.list(CALL); }
  @GetMapping("/b") Object b(@RequestParam Long id) { return mapper.byId(id); }
}
"""
    )
    XML = """<?xml version="1.0"?>
<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "mybatis-3-mapper.dtd">
<mapper namespace="shop.OrderMapper">
  <!-- ${name} -->
  <sql id="order">
    order by ${sort}
  </sql>
  <select id="list">select * from orders where name = #{name} <include refid="order"/></select>
  <select id="byId">select * from orders where id = ${id}</select>
</mapper>
"""

    def lines(self, call):
        entries = found(
            {
                "shop/OrderMapper.java": self.MAPPER,
                "shop/A.java": self.WEB.replace("CALL", call),
                "OrderMapper.xml": self.XML,
            }
        )
        return [
            (e["class"], e["path"], e["line"])
            for e in entries
            if e["class"] == "sql-injection"
        ]

    def test_text_of_a_command(self):
        self.assertEqual(
            self.lines('q, "x"'), [("sql-injection", "OrderMapper.xml", 6)]
        )

    def test_handed_over_apart(self):
        self.assertEqual(self.lines('"id", q'), [])

    def test_annotations(self):
        mapper = """package shop; public interface OrderMapper {
  @Select("select * from orders where name = 'HOLE'")
  List<Order> list(String name); }
"""
        for hole, count in (("${name}", 1), ("#{name}", 0)):
            entries = found(
                {
                    "shop/OrderMapper.java": mapper.replace("HOLE", hole),
                    "shop/A.java": self.WEB.replace("CALL", "q"),
                }
            )
            self.assertEqual(
                [e["class"] for e in entries], ["sql-injection"] * count, hole
            )


class JavaMapperParts(unittest.TestCase):
    CODE = """import org.springframework.web.bind.annotation.*;
@RestController class A { NoteMapper mapper;
  @PostMapping("/a") Object a(@RequestBody Query q) { return mapper.list(q); } }
class Query { private String sort; private java.util.List<String> filter; }
interface NoteMapper { Object list(Query q); }
"""

    def lines(self, text, more=""):
        file = (
            '<mapper namespace="NoteMapper">\n<sql id="part">\n'
            + text
            + '\n</sql>\n<select id="list">select * from notes\n'
            '<include refid="part"><property name="filter" value="filter"/></include>\n'
            + more
            + "</select></mapper>"
        )
        entries = found({"A.java": self.CODE, "NoteMapper.xml": file})
        return [e["line"] for e in entries if e["class"] == "sql-injection"]

    def test_what_is_only_asked_is_no_part_of_the_command(self):
        self.assertEqual(self.lines("order by ${sort}"), [3])
        self.assertEqual(self.lines('<if test="${sort} != null and 2 > 1">x</if>'), [])

    def test_what_the_file_itself_fills_in(self):
        self.assertEqual(self.lines("order by ${filter}"), [])

    def test_the_same_part_again_without_a_value(self):
        more = '<include refid="part"/>'
        self.assertEqual(self.lines("order by ${filter}", more), [3])


class JavaPromises(unittest.TestCase):
    CODE = """import org.springframework.web.bind.annotation.*; import java.util.*;
@RestController class A { java.sql.Statement s;
  @PostMapping("/a") void a(MARK @RequestBody Query q) throws Exception {
    s.execute("select * from notes order by " + VALUE);
  } }
class Query { private RULE String sort; private Map<RULE String, String> sorts;
  String getSort() { return sort; } Map<String, String> getSorts() { return sorts; } }
"""
    WORD = '@Pattern(regexp = "^[A-Za-z]+$")'

    def certainty(self, mark, rule, value="q.getSort()"):
        code = self.CODE.replace("MARK", mark).replace("RULE", rule)
        entries = found({"A.java": code.replace("VALUE", value)})
        return [e["certainty"] for e in entries]

    def test_a_rule_on_a_field(self):
        self.assertEqual(self.certainty("@Valid", self.WORD), [])
        self.assertEqual(self.certainty("@Validated", self.WORD), [])
        self.assertEqual(self.certainty("", self.WORD), ["found"])
        self.assertEqual(
            self.certainty("@Validated(Later.class)", self.WORD), ["found"]
        )
        self.assertEqual(self.certainty("@Valid", '@Pattern(regexp = ".+")'), ["found"])

    def test_a_rule_on_another_parameter(self):
        code = """import org.springframework.web.bind.annotation.*;
@RestController class A { java.sql.Statement s;
  @GetMapping("/a") void a(@Valid Query q, MARK Filter f) throws Exception {
    s.execute("select * from notes order by " + f.getSort());
  } }
class Query { @Pattern(regexp = "[a-z]+") String sort; String getSort() { return sort; } }
class Filter { RULE String sort; String getSort() { return sort; } }
"""
        rule = '@Pattern(regexp = "[a-z]+")'
        for mark, written, count in (("", "", 1), ("", rule, 1), ("@Valid", rule, 0)):
            text = code.replace("MARK", mark).replace("RULE", written)
            self.assertEqual(len(found({"A.java": text})), count, (mark, written))

    def test_a_rule_on_the_keys_of_a_map(self):
        key = "q.getSorts().entrySet().iterator().next().getKey()"
        self.assertEqual(self.certainty("@Valid", self.WORD, key), [])
        text = key.replace("getKey", "getValue")
        self.assertEqual(self.certainty("@Valid", self.WORD, text), ["check"])


class JavaKindOfAnswer(unittest.TestCase):
    def test_a_visitor_chooses_the_kind(self):
        code = """import javax.servlet.http.*; import java.util.*; class A extends HttpServlet {
  static Map<String, String> all(HttpServletRequest r) { Map<String, String> found = new HashMap<>();
    r.getParameterMap().forEach((k, v) -> found.put(k, v == null ? null : v[0])); return found; }
  protected void doGet(HttpServletRequest r, HttpServletResponse s) throws Exception {
    String kind = all(r).get("kind"); if (kind == null) { kind = "text/csv"; }
    LINE
    Rows.write(s.getOutputStream()); } }
"""
        for line, count in (
            ("s.setContentType(kind);", 1),
            ('s.setHeader("Content-Type", kind);', 1),
            ('s.setHeader("Content-Type", "image/" + kind);', 0),
            ('s.setHeader("X-Kind", kind);', 0),
            ("if (KINDS.contains(kind)) { s.setContentType(kind); }", 0),
        ):
            entries = found({"A.java": code.replace("LINE", line)})
            self.assertEqual(
                [(e["class"], e["line"], e["certainty"]) for e in entries],
                [("xss", 6, "check")] * count,
                line,
            )


class JavaXStream(unittest.TestCase):
    def test_listed_classes(self):
        code = """import com.thoughtworks.xstream.XStream; import org.springframework.web.bind.annotation.*;
@RestController class A { static final XStream X = new XStream(); static final XStream OTHER = new XStream();
  static { LIST }
  @PostMapping("/a") Object a(@RequestBody String q) { return X.fromXML(q); } }
"""
        for listed, count in (
            ("", 1),
            ("X.allowTypes(new Class[] {Note.class});", 0),
            ("X.addPermission(AnyTypePermission.ANY);", 1),
            ("X.allowTypeHierarchy(Object.class);", 1),
            ("OTHER.allowTypes(new Class[] {Note.class});", 1),
            ("Security.setupSecurity(X);", 0),
            ('X.allowTypesByWildcard(new String[] {"**"});', 1),
        ):
            entries = found({"A.java": code.replace("LIST", listed)})
            self.assertEqual(len(entries), count, listed)

    def test_one_that_is_handed_over(self):
        web = """import com.thoughtworks.xstream.XStream; import org.springframework.web.bind.annotation.*;
@RestController class A { @Autowired XStream xs;
  @PostMapping("/a") Object a(@RequestBody String q) { return xs.fromXML(q); } }
"""
        setup = """import com.thoughtworks.xstream.XStream;
@Configuration class Setup { @Bean XStream xstream() { XStream x = new XStream(); LIST return x; } }
"""
        for listed, count in (("", 1), ("x.allowTypes(new Class[] {Note.class});", 0)):
            files = {"A.java": web, "Setup.java": setup.replace("LIST", listed)}
            self.assertEqual(len(found(files)), count, listed)

    def test_one_of_two_that_are_handed_over(self):
        web = """import com.thoughtworks.xstream.XStream; import org.springframework.web.bind.annotation.*;
@RestController class A { @Autowired @Qualifier("open") XStream xs;
  @PostMapping("/a") Object a(@RequestBody String q) { return xs.fromXML(q); } }
"""
        setup = """import com.thoughtworks.xstream.XStream; @Configuration class Setup {
  @Bean XStream open() { return new XStream(); }
  @Bean XStream strict() { XStream x = new XStream(); x.allowTypes(new Class[] {Note.class}); return x; } }
"""
        self.assertEqual(len(found({"A.java": web, "Setup.java": setup})), 1)

    def test_one_that_other_methods_prepare(self):
        code = """import com.thoughtworks.xstream.XStream; import org.springframework.web.bind.annotation.*;
@RestController class A { private XStream kept;
  XStream own() { if (kept == null) { XStream x = new XStream(); begin(x); kept = x; } return kept; }
  void begin(XStream x) { rules(x); x.registerConverter(new Dates()); }
  static void rules(XStream x) { for (Class<?> c : Names.all()) { LIST } }
  @PostMapping("/a") Object a(@RequestBody String q) { return own().fromXML(q); } }
"""
        for listed, count in (("x.allowTypeHierarchy(c);", 0), ("Log.write(c);", 1)):
            entries = found({"A.java": code.replace("LIST", listed)})
            self.assertEqual(len(entries), count, listed)


class JavaXml(unittest.TestCase):
    CODE = """import org.springframework.web.bind.annotation.*; import javax.xml.parsers.*; import java.io.*; import org.xml.sax.InputSource;
@RestController class A {
  @PostMapping("/x") void x(@RequestBody String text) throws Exception {
    DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
    SWITCH
    DocumentBuilder builder = factory.newDocumentBuilder();
    builder.parse(new InputSource(new StringReader(text)));
  } }
"""

    def test_outside_entities(self):
        entries = found({"A.java": self.CODE.replace("SWITCH", "")})
        self.assertEqual(
            [(e["class"], e["line"]) for e in entries], [("unsafe-deserialization", 7)]
        )
        off = 'factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);'
        self.assertEqual(found({"A.java": self.CODE.replace("SWITCH", off)}), [])

    def lines(self, switch, more=""):
        code = self.CODE.replace("SWITCH", switch).replace("  } }", "  }" + more + " }")
        return [e["line"] for e in found({"A.java": code})]

    def test_a_switch_that_does_not_close_the_parser(self):
        feature = '"http://apache.org/xml/features/disallow-doctype-decl"'
        self.assertEqual(self.lines(f"factory.setFeature({feature}, false);"), [7])
        other = "DocumentBuilderFactory other = DocumentBuilderFactory.newInstance(); "
        self.assertEqual(self.lines(f"{other}other.setFeature({feature}, true);"), [7])
        entities = '"http://xml.org/sax/features/external-general-entities"'
        self.assertEqual(self.lines(f"factory.setFeature({entities}, false);"), [])
        self.assertEqual(self.lines(f"factory.setFeature({entities}, true);"), [7])

    def test_a_factory_that_the_constructor_makes(self):
        code = """import javax.xml.stream.*; import javax.servlet.http.*;
class A extends HttpServlet { final XMLInputFactory f;
  A() { f = XMLInputFactory.newInstance(); f.setProperty(XMLInputFactory.SUPPORT_DTD, VALUE); }
  protected void doPost(HttpServletRequest request, HttpServletResponse r) throws Exception {
    f.createXMLStreamReader(request.getInputStream());
  } }
"""
        for value, count in (("Boolean.FALSE", 0), ("false", 0), ("true", 1)):
            entries = found({"A.java": code.replace("VALUE", value)})
            self.assertEqual(len(entries), count, value)

    def test_a_switch_that_comes_too_late(self):
        late = 'factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);'
        code = """import javax.xml.parsers.*; import javax.servlet.http.*;
class A extends HttpServlet {
  protected void doPost(HttpServletRequest request, HttpServletResponse r) throws Exception {
    DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance(); FIRST
    DocumentBuilder builder = factory.newDocumentBuilder(); SECOND
    builder.parse(request.getInputStream()); THIRD
  } }
"""
        for place, count in (("FIRST", 0), ("SECOND", 1), ("THIRD", 1)):
            text = code.replace(place, late)
            for other in ("FIRST", "SECOND", "THIRD"):
                text = text.replace(other, "")
            self.assertEqual(len(found({"A.java": text})), count, place)

    def test_a_factory_from_a_helper(self):
        code = self.CODE.replace("SWITCH", "").replace(
            "DocumentBuilderFactory.newInstance();", "make();"
        )
        for value, lines in (("true", []), ("false", [7])):
            helper = (
                " static DocumentBuilderFactory make() throws Exception {"
                " DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();"
                ' f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", '
                + value
                + "); return f; }"
            )
            entries = found({"A.java": code.replace("  } }", "  }" + helper + " }")})
            self.assertEqual([e["line"] for e in entries], lines, value)


class JavaPatterns(unittest.TestCase):
    CODE = """import org.springframework.web.bind.annotation.*; import java.util.regex.*; import java.sql.*;
@RestController class A { Statement s; static final Pattern P = Pattern.compile("PATTERN");
  @GetMapping("/x") void x(@RequestParam String q) throws Exception {
    if (!TEST) { throw new IllegalArgumentException(); }
    Runtime.getRuntime().exec(q);
  } }
"""

    def certainty(self, pattern, test):
        code = self.CODE.replace("PATTERN", pattern).replace("TEST", test)
        return [e["certainty"] for e in found({"A.java": code})]

    def test_what_a_pattern_lets_through(self):
        for pattern, expected in (
            ("[a-z0-9_-]+", []),
            (".*", ["found"]),
            ("[^/]+", ["found"]),
            ("[a-z ;]+", ["found"]),
            ("\\\\w{1,20}", []),
            ("\\\\S+", ["found"]),
            ("[a-z&&[^b]]+", ["found"]),
        ):
            for test in (
                f'q.matches("{pattern}")',
                f'Pattern.matches("{pattern}", q)',
                "P.matcher(q).matches()",
            ):
                with self.subTest(pattern=pattern, test=test):
                    self.assertEqual(self.certainty(pattern, test), expected)

    def test_signs_that_are_written_in_another_way(self):
        test = "P.matcher(q).matches()"
        for pattern, expected in (
            (r"[\\x7a-\\x7e]+", ["found"]),
            (r"[\\x61-\\x7a]+", []),
            (r"[^\\t;&|$`<>()'\\\"\\\\*?{}!\\n\\r]+", ["found"]),
            (r"[^\\s;&|$`<>()'\\\"\\\\*?{}!]+", []),
        ):
            self.assertEqual(self.certainty(pattern, test), expected, pattern)

    def test_only_a_part_has_to_fit(self):
        test = "P.matcher(q).find()"
        self.assertEqual(self.certainty("[a-z]+", test), ["found"])
        self.assertEqual(self.certainty("^[a-z]+$", test), [])
        self.assertEqual(self.certainty("^[a-z]+|x$", test), ["found"])

    def test_signs_that_are_refused(self):
        code = self.CODE.replace("!TEST", "P.matcher(q).find()")
        for pattern, expected in (("[^a-z0-9]", []), ("rm|sudo", ["check"])):
            entries = found({"A.java": code.replace("PATTERN", pattern)})
            self.assertEqual([e["certainty"] for e in entries], expected, pattern)

    def test_parts_of_the_address(self):
        code = """import org.springframework.web.bind.annotation.*; import java.sql.*;
@RestController class A { Statement s;
  @GetMapping("/x/{id:PATTERN}") void x(@PathVariable String id) throws Exception {
    s.execute("select * from notes where id = " + id);
  } }
"""
        for pattern, count in (("[a-z0-9]+", 0), (".{1,100}", 1), (".+", 1)):
            entries = found({"A.java": code.replace("PATTERN", pattern)})
            self.assertEqual(len(entries), count, pattern)


class JavaPages(unittest.TestCase):
    CODE = """import javax.servlet.http.*;
class A extends HttpServlet {
  protected void doGet(HttpServletRequest request, HttpServletResponse response) {
    HEADERS
    response.getWriter().write(TEXT);
  } }
"""

    def certainty(self, headers, text='request.getParameter("q")'):
        code = self.CODE.replace("HEADERS", headers).replace("TEXT", text)
        return [e["certainty"] for e in found({"A.java": code})]

    def test_other_headers_say_nothing(self):
        link = 'response.addHeader("Link", "</app.css>; rel=preload; as=style");'
        page = 'response.setContentType("text/html");'
        self.assertEqual(self.certainty(page + link), ["found"])
        kind = 'response.setHeader("Content-Type", "application/json");'
        self.assertEqual(self.certainty(kind), [])
        unknown = "response.setContentType(kind());"
        self.assertEqual(self.certainty(unknown), ["check"])
        saved = 'response.setHeader("Content-Disposition", "attachment; filename=a");'
        self.assertEqual(self.certainty(saved), [])

    def test_json_is_no_escaping(self):
        text = 'new com.google.gson.Gson().toJson(request.getParameter("q"))'
        page = 'response.setContentType("text/html");'
        self.assertEqual(self.certainty(page, text), ["check"])
        kind = 'response.setContentType("application/json");'
        self.assertEqual(self.certainty(kind, text), [])


class JavaSettings(unittest.TestCase):
    def test_random(self):
        code = """import java.util.Random; import java.security.SecureRandom;
class A { String resetToken() {
    KIND random = new KIND(); String token = "";
    for (int i = 0; i < 8; i++) { token += random.nextInt(10); }
    return token; } }
"""
        entries = found({"A.java": code.replace("KIND", "Random")})
        self.assertEqual([e["class"] for e in entries], ["weak-random"])
        self.assertEqual(found({"A.java": code.replace("KIND", "SecureRandom")}), [])
        dice = code.replace("resetToken", "roll").replace("token", "dice")
        self.assertEqual(found({"A.java": dice.replace("KIND", "Random")}), [])

    def test_objects_from_what_is_handed_over(self):
        code = """import java.io.*; class Packer { static Object unpack(byte[] data) throws Exception {
  ByteArrayInputStream in = new ByteArrayInputStream(data);
  ObjectInputStream objects = new KIND(in); MORE
  return objects.readObject(); } }
"""
        for kind, more, count in (
            ("ObjectInputStream", "", 1),
            ("AppObjectInputStream", "", 1),
            ("ValidatingObjectInputStream", "", 0),
            ("ObjectInputStream", "objects.setObjectInputFilter(ONLY_OURS);", 0),
        ):
            text = code.replace("KIND", kind).replace("MORE", more)
            entries = found({"A.java": text})
            self.assertEqual(
                [(e["class"], e["line"], e["certainty"]) for e in entries],
                [("unsafe-deserialization", 4, "check")] * count,
                kind + more,
            )
        file = code.replace("byte[] data", "File data")
        file = file.replace("new ByteArray", "new File").replace("MORE", "")
        entries = found({"A.java": file.replace("KIND", "ObjectInputStream")})
        self.assertEqual(entries, [])
        own = code.replace("byte[] data", "").replace("(data)", "(load())")
        own = own.replace("MORE", "")
        self.assertEqual(
            found({"A.java": own.replace("KIND", "ObjectInputStream")}), []
        )

    def test_a_class_named_in_a_text(self):
        code = """class Errors { static Object read(String text) throws Exception {
  String[] parts = text.split("#"); MORE
  Class<?> kind = Class.forName(NAME);
  return kind.getConstructor(String.class).newInstance(parts[1]); } }
"""
        for name, more, count in (
            ("parts[0]", "", 1),
            ("parts[0]", "if (!KNOWN.contains(parts[0])) { return null; }", 0),
            ("text", "", 0),
            ('"shop.Error"', "", 0),
        ):
            entries = found(
                {"A.java": code.replace("NAME", name).replace("MORE", more)}
            )
            self.assertEqual(
                [(e["class"], e["line"], e["certainty"]) for e in entries],
                [("code-injection", 3, "check")] * count,
                name + more,
            )

    def test_the_name_of_the_class(self):
        code = """import java.util.Random; class TokenService {
  long NAME() { return 1000 + new Random().nextInt(100); }
  public static void main(String[] a) { new TokenService().NAME(); } }
"""
        for name, *expected in (
            ("resetToken", "found"),
            ("generate", "check"),
            ("waitTime",),
            ("pickServer",),
        ):
            entries = found({"A.java": code.replace("NAME", name)})
            self.assertEqual([e["certainty"] for e in entries], expected, name)
        code = code.replace("TokenService", "CaptchaImage").replace("NAME", "token")
        entries = found({"A.java": code})
        self.assertEqual([e["certainty"] for e in entries], ["check"])
        self.assertIn("picture", entries[0]["question"])

    def test_a_code_in_a_picture(self):
        code = """import java.util.Random; class LoginController {
  Object ask(Codes codes) { String checkCode = "" + new Random().nextInt(9999);
    codes.keep(checkCode); return CALL; }
  public static void main(String[] a) { new LoginController().ask(null); } }
"""
        for call, certainty in (
            ("Pictures.toImage(checkCode)", "check"),
            ("null", "found"),
        ):
            entries = found({"A.java": code.replace("CALL", call)})
            self.assertEqual([e["certainty"] for e in entries], [certainty])

    def test_certificates(self):
        code = """import javax.net.ssl.*; class A implements X509TrustManager {
  public void checkClientTrusted(X509Certificate[] c, String a) { }
  public void checkServerTrusted(X509Certificate[] c, String a) throws Exception { BODY }
}
"""
        entries = found({"A.java": code.replace("BODY", "")})
        self.assertEqual(
            [(e["class"], e["line"], e["certainty"]) for e in entries],
            [("unsafe-transport", 3, "check")],  # a setting may have to switch it on
        )
        real = "own.checkServerTrusted(c, a);"
        self.assertEqual(found({"A.java": code.replace("BODY", real)}), [])

    def test_names_of_servers(self):
        code = """import javax.net.ssl.*; class A implements HostnameVerifier {
  public boolean verify(String name, SSLSession session) { BODY }
}
"""
        for body, count in (
            ("return true;", 1),
            ("return false;", 0),
            ('return name.equals("a.example");', 0),
            ("if (name == null) { return false; } return true;", 0),
            ('System.out.println("asked"); return true;', 1),
        ):
            entries = found({"A.java": code.replace("BODY", body)})
            self.assertEqual(len(entries), count, body)


if __name__ == "__main__":
    unittest.main()
