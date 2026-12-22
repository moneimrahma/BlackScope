import unittest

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
