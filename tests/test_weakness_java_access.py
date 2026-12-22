import tempfile
import unittest
from pathlib import Path

from blackscope import weakness_scan
from tests.test_weakness_flow import found


def missing(files):
    with tempfile.TemporaryDirectory() as folder:
        for name, text in files.items():
            path = Path(folder, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        result = weakness_scan.scan(folder)
    assert not result["failed"], result["failed"]
    assert result["complete"], result["skipped"]
    return result["entries"]


WEB = "import org.springframework.web.bind.annotation.*;\n"
NOTE = """package shop; import javax.persistence.*;
@Entity public class Note { private Long id; private Long userId; private String text; }
"""
NOTES = """package shop; import org.springframework.data.jpa.repository.JpaRepository;
public interface NoteRepository extends JpaRepository<Note, Long> { }
"""
CHAIN = """package shop; import org.springframework.security.config.annotation.web.builders.HttpSecurity;
@Configuration class Security {
  @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(a -> a.requestMatchers("/open/**").permitAll()
        .requestMatchers("/admin/**").hasRole("ADMIN")
        RULE);
    return http.build();
  }
}
"""
SIGNED = CHAIN.replace("RULE", ".anyRequest().authenticated()")


class JavaAccess(unittest.TestCase):
    def check(self, files, *expected):
        entries = missing(files)
        self.assertEqual(
            sorted((e["class"], e["line"], e["certainty"]) for e in entries),
            sorted(expected),
            [(e["path"], e["steps"]) for e in entries],
        )

    def notes(self, body, *expected, chain=SIGNED, front="/notes", more=""):
        """Lines of the body begin with 5."""
        files = {
            "shop/Note.java": NOTE,
            "shop/NoteRepository.java": NOTES,
            "shop/NoteController.java": "package shop;\n"
            + WEB
            + f'@RestController @RequestMapping("{front}") class NoteController {{\n'
            + "  private NoteRepository notes;\n"
            + body
            + "\n}\n",
        }
        if chain:
            files["shop/Security.java"] = chain
        if more:
            files["shop/More.java"] = more
        self.check(files, *expected)

    DELETE = '  @DeleteMapping("/{id}") void delete(@PathVariable Long id) {\n    notes.deleteById(id); }'

    def test_record_of_others(self):
        self.notes(self.DELETE, ("missing-owner-check", 6, "found"))

    def test_the_user_is_asked_for(self):
        self.notes(
            """  @DeleteMapping("/{id}") void delete(@PathVariable Long id, Principal principal) {
    Note note = notes.findById(id).get();
    if (!note.getOwner().equals(principal.getName())) { throw new Refused(); }
    notes.deleteById(id); }"""
        )

    def test_roles(self):
        self.notes(self.DELETE, front="/admin/notes")
        self.notes("  @PreAuthorize(\"hasRole('ADMIN')\")\n" + self.DELETE)

    def test_open_on_purpose(self):
        self.notes(
            self.DELETE, ("missing-sign-in-check", 5, "check"), front="/open/notes"
        )

    def test_nothing_in_front(self):
        chain = CHAIN.replace("RULE", '.requestMatchers("/account/**").authenticated()')
        self.notes(self.DELETE, ("missing-sign-in-check", 5, "found"), chain=chain)

    def test_interceptors(self):
        guard = """package shop;
public class LoginInterceptor implements HandlerInterceptor {
  public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object o) {
    if (request.getSession().getAttribute("user") == null) { response.sendRedirect("/login"); return false; }
    return true; } }
"""
        config = """package shop;
@Configuration class Web implements WebMvcConfigurer {
  @Autowired private LoginInterceptor loginInterceptor;
  public void addInterceptors(InterceptorRegistry registry) {
    registry.addInterceptor(loginInterceptor).addPathPatterns("PATH"); } }
"""
        self.notes(
            self.DELETE,
            ("missing-sign-in-check", 5, "found"),
            chain=config.replace("PATH", "/orders/**"),
            more=guard,
        )
        self.notes(
            self.DELETE,
            ("missing-owner-check", 6, "found"),
            chain=config.replace("PATH", "/**"),
            more=guard,
        )

    def test_a_manager_that_is_not_known_says_nothing(self):
        chain = CHAIN.replace(
            "RULE",
            ".anyRequest().access(own == null ? Managers.authenticated() : own)",
        )
        self.notes(self.DELETE, chain=chain)

    def test_neighbours_need_a_role(self):
        guard = '  @RequiresPermissions("note:edit") '
        body = "\n".join(
            f'{guard}@PostMapping("/{n}") void {n}(@RequestParam Long id) {{ notes.deleteById(id); }}'
            for n in ("one", "two", "three")
        )
        self.notes(
            body
            + '\n  @PostMapping("/four") void four(@RequestParam Long id) {\n    notes.deleteById(id); }',
            ("missing-role-check", 8, "found"),
        )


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

    def test_certificates(self):
        code = """import javax.net.ssl.*; class A implements X509TrustManager {
  public void checkClientTrusted(X509Certificate[] c, String a) { }
  public void checkServerTrusted(X509Certificate[] c, String a) throws Exception { BODY }
}
"""
        entries = found({"A.java": code.replace("BODY", "")})
        self.assertEqual(
            [(e["class"], e["line"]) for e in entries], [("unsafe-transport", 3)]
        )
        real = "own.checkServerTrusted(c, a);"
        self.assertEqual(found({"A.java": code.replace("BODY", real)}), [])


if __name__ == "__main__":
    unittest.main()
