"""The code scan on fictional Java files."""

import textwrap
import time
import unittest

from blackscope import crypto_scan

EXCHANGE = "key-exchange-or-encryption"
JCA = "import java.security.*; import java.security.spec.*; import javax.crypto.*;\n"
BC = "org.bouncycastle"


def scan(code, path="src/main/java/App.java"):
    if isinstance(code, str):
        code = textwrap.dedent(code).encode()
    return crypto_scan.examine(path, code)


def inside(statements, imports=JCA):
    """The statements in a method, always from line 3 on."""
    return f"{imports}class App {{ void run(String input) throws Exception {{\n{statements}\n}} }}\n"


class Case(unittest.TestCase):
    def found(self, code):
        """(line, algorithm, purpose) of what is no inventory, for valid code."""
        entries, _, problem = scan(code)
        self.assertIsNone(problem)
        return [
            (e["line"], e["algorithm"], e["purpose"]) for e in entries if e["classes"]
        ]

    def one(self, statement, imports=JCA):
        """The only entry of one statement."""
        entries, _, problem = scan(inside(statement, imports))
        self.assertIsNone(problem, statement)
        self.assertEqual(len(entries), 1, (statement, entries))
        return entries[0]

    def nothing(self, code):
        entries, _, problem = scan(code)
        self.assertEqual((entries, problem), ([], None), code)


class Names(Case):
    """Algorithm names of the JDK, and what they stand for."""

    def test_names_that_need_a_change(self):
        for call, algorithm, purpose, classes in (
            ('Cipher.getInstance("RSA/ECB/PKCS1Padding")', "RSA", EXCHANGE, "q"),
            ('Cipher.getInstance("DES/CBC/PKCS5Padding")', "DES", EXCHANGE, "o"),
            ('Cipher.getInstance("DESede")', "3DES", EXCHANGE, "o"),
            ('Cipher.getInstance("ARCFOUR")', "RC4", EXCHANGE, "o"),
            ('Cipher.getInstance("Blowfish")', "Blowfish", EXCHANGE, "o"),
            ('Cipher.getInstance("PBEWithMD5AndDES")', "DES", EXCHANGE, "o"),
            ('Cipher.getInstance("ECIES")', "ECDH", EXCHANGE, "q"),
            ('Signature.getInstance("SHA256withRSA")', "RSA", "signature", "q"),
            ('Signature.getInstance("SHA1withRSA")', "RSA", "signature", "qo"),
            ('Signature.getInstance("SHA256withDSA")', "DSA", "signature", "q"),
            ('Signature.getInstance("RSASSA-PSS")', "RSA", "signature", "q"),
            ('Signature.getInstance("DSA")', "DSA", "signature", "qo"),
            ('Signature.getInstance("ECDSA")', "ECDSA", "signature", "qo"),
            ('Signature.getInstance("SHA512withECDSA")', "ECDSA", "signature", "q"),
            ('Signature.getInstance("Ed25519")', "Ed25519", "signature", "q"),
            (
                'Signature.getInstance("1.2.840.113549.1.1.5")',
                "RSA",
                "signature",
                "qo",
            ),
            ('KeyPairGenerator.getInstance("RSA")', "RSA", "unknown", "q"),
            ('KeyPairGenerator.getInstance("DiffieHellman")', "DH", EXCHANGE, "q"),
            ('KeyPairGenerator.getInstance("X25519")', "X25519", EXCHANGE, "q"),
            ('KeyAgreement.getInstance("ECDH")', "ECDH", EXCHANGE, "q"),
            ('KeyAgreement.getInstance("X448")', "X448", EXCHANGE, "q"),
            ('KeyFactory.getInstance("DSA")', "DSA", "signature", "q"),
            ('MessageDigest.getInstance("MD5")', "MD5", "unknown", "o"),
            ('MessageDigest.getInstance("SHA")', "SHA-1", "unknown", "o"),
            ('SecretKeyFactory.getInstance("DES")', "DES", EXCHANGE, "o"),
            ('KeyGenerator.getInstance("RC2")', "RC2", EXCHANGE, "o"),
        ):
            entry = self.one(call + ";")
            expected = {"q": "quantum-vulnerable", "o": "outdated"}
            self.assertEqual(
                (entry["algorithm"], entry["purpose"], entry["classes"], entry["line"]),
                (algorithm, purpose, [expected[c] for c in classes], 3),
                call,
            )

    def test_names_that_need_none(self):
        for call, algorithm, classes in (
            ('Cipher.getInstance("AES/GCM/NoPadding")', "AES", []),
            ('Cipher.getInstance("AES_256/CBC/PKCS5Padding")', "AES", []),
            ('Cipher.getInstance("ChaCha20-Poly1305")', "ChaCha20", []),
            ('MessageDigest.getInstance("SHA-256")', "SHA-2", []),
            ('MessageDigest.getInstance("SHA3-512")', "SHA-3", []),
            ('MessageDigest.getInstance("SHA-512/256")', "SHA-2", []),
            ('Mac.getInstance("HmacSHA256")', "HMAC", []),
            ('SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")', "PBKDF2", []),
            ('KeyGenerator.getInstance("AES")', "AES", []),
            ('KEM.getInstance("ML-KEM")', "ML-KEM", ["post-quantum"]),
            ('KeyPairGenerator.getInstance("ML-KEM-768")', "ML-KEM", ["post-quantum"]),
            ('Signature.getInstance("ML-DSA-65")', "ML-DSA", ["post-quantum"]),
            (
                'KeyFactory.getInstance("SLH-DSA-SHA2-128S")',
                "SLH-DSA",
                ["post-quantum"],
            ),
            ('Signature.getInstance("LMS", "BC")', "LMS", ["post-quantum"]),
            ('KeyPairGenerator.getInstance("XMSS")', "XMSS", ["post-quantum"]),
            (
                'KeyPairGenerator.getInstance("Dilithium", "BCPQC")',
                "Dilithium",
                ["post-quantum"],
            ),
        ):
            entry = self.one(call + ";")
            self.assertEqual(
                (entry["algorithm"], entry["classes"]), (algorithm, classes), call
            )

    def test_a_name_from_elsewhere_is_unknown(self):
        for call in (
            "Cipher.getInstance(input)",
            'Signature.getInstance(System.getProperty("sig.alg"))',
            'MessageDigest.getInstance(settings.getProperty("hash", "MD5"))',
            "KeyPairGenerator.getInstance(Settings.KEY_TYPE)",
            'Signature.getInstance(input + "withRSA")',
            'KeyAgreement.getInstance("Fictional")',
            'KeyPairGenerator.getInstance("Falcon", "BCPQC")',
        ):
            entry = self.one(call + ";")
            self.assertEqual(entry["classes"], ["unknown"], call)
            reason = "not one that this scan knows" if "Fict" in call else "not"
            self.assertIn(reason, entry["note"], call)

    def test_sizes_and_curves(self):
        for name, setting, parameters, classes in (
            ("RSA", "1024", {"key_bits": 1024}, 2),
            ("RSA", "3072", {"key_bits": 3072}, 1),
            (
                "RSA",
                "new RSAKeyGenParameterSpec(1024, RSAKeyGenParameterSpec.F4)",
                {"key_bits": 1024},
                2,
            ),
            ("DH", "1024", {"key_bits": 1024}, 2),
            ("EC", "256", {"curve": "P-256"}, 1),
            ("EC", 'new ECGenParameterSpec("secp384r1")', {"curve": "P-384"}, 1),
            ("EC", 'new ECGenParameterSpec("secp192r1")', {"curve": "P-192"}, 2),
            ("ML-DSA", "NamedParameterSpec.ML_DSA_87", {"set": "ML-DSA-87"}, 1),
        ):
            entry = self.one(
                f'KeyPairGenerator g = KeyPairGenerator.getInstance("{name}");'
                f" g.initialize({setting});"
            )
            self.assertEqual(entry["parameters"], parameters, setting)
            self.assertEqual(len(entry["classes"]), classes, setting)


class Reading(Case):
    """The language: where a name comes from, and what is no code at all."""

    def test_ways_to_write_the_same_call(self):
        for code in (
            'import java.security.MessageDigest;\nclass A { Object a() throws Exception {\nreturn MessageDigest.getInstance("MD5"); } }',
            'import java.security.*;\nclass A { Object a() throws Exception {\nreturn MessageDigest.getInstance("MD5"); } }',
            'class A {\nObject a() throws Exception {\nreturn java.security.MessageDigest.getInstance("MD5"); } }',
            'import static java.security.MessageDigest.getInstance;\nclass A { Object a() throws Exception {\nreturn getInstance("MD5"); } }',
            'import static java.security.MessageDigest.*;\nclass A { Object a() throws Exception {\nreturn getInstance("MD5"); } }',
            'import java.security.*;\nclass A { Object a() throws Exception {\nreturn MessageDigest.getInstance("\\u004dD5"); } }',
            'import java.security.*;\nclass A { Object a() throws Exception {\nreturn MessageDigest.getInstance("""\n  MD5"""); } }',
            'import java.security.*;\nclass A { Object a() throws Exception {\nreturn (MessageDigest) MessageDigest /* x */ . getInstance("M" + "D5"); } }',
            'import java.security.*;\nclass A { Object a() throws Exception {\nreturn MessageDigest.getInstance("md5".toUpperCase(Locale.ROOT)); } }',
            'import java.security.*;\nclass A { Object a() throws Exception {\nreturn MessageDigest.getInstance(String.format("%s%d", "MD", 5)); } }',
        ):
            self.assertEqual(self.found(code), [(3, "MD5", "unknown")], code)

    def test_constants_fields_and_choices(self):
        for code, expected in (
            (
                'class A { static final String ALG = "RSA", PAD = "/ECB/PKCS1Padding";\n'
                "Object a() throws Exception { return Cipher.getInstance(ALG + PAD); } }",
                [(3, "RSA")],
            ),
            (
                'class A { interface Names { String OLD = "DES"; }\n'
                "Object a() throws Exception { return Cipher.getInstance(Names.OLD); } }",
                [(3, "DES")],
            ),
            (
                "class A { private Signature s; A() throws Exception {\n"
                's = Signature.getInstance("SHA256withECDSA"); }\n'
                "void a(PrivateKey k) throws Exception { this.s.initSign(k); } }",
                [(3, "ECDSA")],
            ),
            (
                "class A { Object a(boolean old) throws Exception {\n"
                'return MessageDigest.getInstance(old ? "MD5" : "SHA-256"); } }',
                [(3, "MD5")],
            ),
            (
                "class A { Object a(int n) throws Exception {\n"
                'String s = switch (n) { case 1 -> "MD5"; default -> { yield "SHA-1"; } };\n'
                "return MessageDigest.getInstance(s); } }",
                [(4, "MD5"), (4, "SHA-1")],
            ),
            (
                "record Setup(String name, int size) { KeyPair make() throws Exception {\n"
                "var g = KeyPairGenerator.getInstance(name); g.initialize(size); return g.generateKeyPair(); }\n"
                'static KeyPair old() throws Exception { return new Setup("RSA", 1024).make(); } }',
                [(4, "RSA")],
            ),
            (
                "class A { Object a() throws Exception {\n"
                "Supplier<List<Map<String, int[]>>> x = () -> null; try (var in = open()) {\n"
                'return MessageDigest.getInstance("MD5"); } catch (IOException | Error e) { throw e; } } }',
                [(4, "MD5")],
            ),
        ):
            found = [entry[:2] for entry in self.found(JCA + code)]
            self.assertEqual(found, expected, code)

    def test_names_of_a_block_end_with_it(self):
        for block in (
            '{ String MessageDigest = "", ALG = "SHA-256"; }',
            'try { String MessageDigest = "", ALG = "SHA-256"; } finally { }',
            'try { } finally { String MessageDigest = "", ALG = "SHA-256"; }',
            'synchronized (this) { String MessageDigest = "", ALG = "SHA-256"; }',
        ):
            code = (
                'import java.security.*;\nclass A { static final String ALG = "MD5";\n'
                f"void a() throws Exception {{ {block}\nMessageDigest.getInstance(ALG); }} }}"
            )
            self.assertEqual(self.found(code), [(4, "MD5", "unknown")], block)

    def test_a_block_that_always_runs_replaces_a_value(self):
        for block in ("{ %s }", "try { %s } finally { }", "try { { %s } } finally { }"):
            change = 'name = "SHA-256"; String own = "MD5"; own = "SHA-512"; use(own);'
            code = inside(
                'String name = "MD5"; '
                + block % change
                + " MessageDigest.getInstance(name);"
            )
            entries, _, problem = scan(code)
            self.assertIsNone(problem)
            self.assertEqual([e["algorithm"] for e in entries], ["SHA-2"], block)

    def test_members_of_a_class_above(self):
        base = 'class Base { static final String ALG = "MD5"; }\n'
        middle = "class Middle extends Base { }\n"
        own = (
            "class Own extends Middle {\nObject a() throws Exception {"
            " return MessageDigest.getInstance(ALG); } }\n"
        )
        for order in ((base, middle, own), (own, middle, base), (middle, own, base)):
            found = self.found("import java.security.*;\n" + "".join(order))
            self.assertEqual([e[1:] for e in found], [("MD5", "unknown")], order)

    def test_text_comments_and_annotations_are_no_calls(self):
        self.nothing(
            """
            import java.security.MessageDigest;
            /** {@code MessageDigest.getInstance("MD5")} was used before. */
            @Deprecated(since = "MessageDigest.getInstance(\\"MD5\\")")
            class A {
              // Cipher.getInstance("DES");
              static final String HELP = "MessageDigest.getInstance(\\"MD5\\")";
              static final char QUOTE = '"'; /* MessageDigest.getInstance("MD5") */
              static final String PAGE = \"""
                  "MessageDigest.getInstance("MD5")" \\\"""
                  \""";
            }
            """
        )

    def test_names_that_only_look_alike(self):
        for code in (
            # Other classes with the same name
            'import org.example.Cipher; class A { Object a() { return Cipher.getInstance("DES"); } }',
            'class A { Object a() { return MessageDigest.getInstance("MD5"); } }',
            'import java.security.*; class MessageDigest { static Object getInstance(String s) { return s; } }\nclass A { Object a() { return MessageDigest.getInstance("MD5"); } }',
            'import java.security.SecureRandom; class A { Object a() throws Exception { return SecureRandom.getInstance("SHA1PRNG"); } }',
            # Words in names and in plain text
            'class A { int rsa = 1; String des = "description"; void md5() { log("RSA key"); md5(); } void log(String s) {} }',
            'class DESede { void sign(String md5) { System.out.println("SHA1withRSA"); } }',
            'import java.security.*; class A { boolean a(String s) { return s.equals("MD5") || "SHA-1".equalsIgnoreCase(s); } }',
            "enum Dsa { RSA, DES, MD5; }",
            # Stores and certificates without a use
            'import java.security.*; class A { Object a() throws Exception { return KeyStore.getInstance("PKCS12"); } }',
            'import java.util.*; class A { Object a() { return Map.of("alg", "RS256"); } }',
            "import io.example.Jwts; class A { Object a(Object k) { return Jwts.builder().signWith(k); } }",
        ):
            with self.subTest(code):
                self.assertEqual(scan(code)[0], [])
                self.assertIsNone(scan(code)[2])

    def test_a_class_further_down_hides_the_library(self):
        self.nothing(
            """
            import javax.crypto.*;
            class A { static final Object C = Cipher.getInstance("DES"); }
            class Cipher { static Object getInstance(String s) { return s; } }
            """
        )

    def test_a_local_name_hides_the_library(self):
        self.nothing(
            """
            import javax.crypto.*;
            class A {
              static class Cipher { static Object getInstance(String s) { return s; } }
              Object a() { return Cipher.getInstance("DES"); }
            }
            """
        )

    def test_the_place_is_the_call(self):
        code = (
            "import java.security.*;\r\nclass A {\r\n"
            '\tObject a() throws Exception { String \u00e9 = "\\u0041"; return Signature\r\n'
            '      .getInstance("SHA1withRSA"); } }\r\n'
        )
        entry = scan(code.encode())[0][0]
        self.assertEqual((entry["line"], entry["column"]), (3, 60))

    def test_newer_syntax_is_read(self):
        self.assertEqual(
            self.found(
                """
                package org.example.fictional;
                import module java.base;
                sealed interface Shape permits Dot {}
                record Dot(@NonNull int... at) implements Shape { Dot { check(at); } }
                non-sealed class Line<T extends Comparable<? super T>> {
                  <U> int[] a(Object o, final U... all) throws Exception {
                    int x = 1_000 >>> 2, y = a < b ? c : d;
                    if (o instanceof Dot(int[] at) && at.length > 0) { x++; }
                    label: for (int i = 0, j = 1; i < j; i++, j--) continue label;
                    return switch (o) { case Dot d when d.at() != null -> new int[] {1}; case null, default -> {
                      yield Line.<U>make(int[]::new, String[].class); } };
                  }
                  @interface Mark { String value() default "MD5"; }
                  static { try { MessageDigest.getInstance("MD5"); } finally { } }
                }
                """
            ),
            [(15, "MD5", "unknown")],
        )


class Libraries(Case):
    """Bouncy Castle, tokens and other libraries beside the JDK."""

    def entries(self, imports, statements):
        """(algorithm, purpose, classes), each with the first letter of its class."""
        head = " ".join(f"import {name};" for name in imports) + "\n"
        entries, _, problem = scan(inside(statements, head))
        self.assertIsNone(problem)
        return [
            (e["algorithm"], e["purpose"], "".join(c[0] for c in e["classes"]))
            for e in entries
        ]

    def test_bouncy_castle_without_the_provider(self):
        self.assertEqual(
            self.entries(
                [
                    f"{BC}.crypto.{part}.*"
                    for part in (
                        *("engines", "signers", "digests", "generators", "agreement"),
                        *("encodings", "modes", "macs", "params"),
                    )
                ],
                """
                new CBCBlockCipher(new DESedeEngine());
                new GCMBlockCipher(new AESEngine());
                new OAEPEncoding(new RSAEngine(), new SHA256Digest());
                new PSSSigner(new RSAEngine(), new SHA1Digest(), 20);
                new DSADigestSigner(new ECDSASigner(), new SHA256Digest());
                new X25519Agreement();
                new HMac(new SHA256Digest());
                new HMac(new MD5Digest());
                new SHA1Digest();
                var g = new RSAKeyPairGenerator();
                g.init(new RSAKeyGenerationParameters(e, random, 1024, 80));
                """,
            ),
            [
                ("3DES", EXCHANGE, "o"),
                ("AES", EXCHANGE, ""),
                ("RSA", EXCHANGE, "q"),
                ("RSA", "signature", "qo"),
                ("ECDSA", "signature", "q"),
                ("X25519", EXCHANGE, "q"),
                ("HMAC", "unknown", ""),
                ("HMAC", "unknown", ""),
                ("SHA-1", "unknown", "o"),
                ("RSA", "unknown", "qo"),
            ],
        )

    def test_bouncy_castle_after_the_move(self):
        self.assertEqual(
            self.entries(
                [
                    f"{BC}.crypto.signers.*",
                    f"{BC}.crypto.kems.*",
                    f"{BC}.pqc.crypto.mlkem.*",
                    f"{BC}.pqc.crypto.crystals.kyber.*",
                    f"{BC}.pqc.crypto.lms.*",
                ],
                """
                new MLDSASigner(); new SLHDSASigner(); new MLKEMGenerator(random);
                new MLKEMExtractor(key); new LMSSigner(); new KyberKEMGenerator(random);
                """,
            ),
            [
                ("ML-DSA", "signature", "p"),
                ("SLH-DSA", "signature", "p"),
                ("ML-KEM", EXCHANGE, "p"),
                ("ML-KEM", EXCHANGE, "p"),
                ("LMS", "signature", "p"),
                ("Kyber", EXCHANGE, "p"),
            ],
        )

    def test_tokens(self):
        for imports, statement, expected in (
            (
                ["io.jsonwebtoken.*"],
                "Jwts.builder().signWith(SignatureAlgorithm.RS256, key).compact();",
                [("RSA", "signature", "q")],
            ),
            (
                ["io.jsonwebtoken.*"],
                "Jwts.builder().signWith(key, Jwts.SIG.HS256).compact();",
                [("HMAC", "unknown", "")],
            ),
            (
                ["io.jsonwebtoken.*", "io.jsonwebtoken.security.Keys"],
                "KeyPair k = Keys.keyPairFor(SignatureAlgorithm.ES384);"
                " Jwts.builder().signWith(k.getPrivate()).compact();",
                [("ECDSA", "signature", "q")],
            ),
            (
                ["com.auth0.jwt.JWT", "com.auth0.jwt.algorithms.Algorithm"],
                "JWT.create().sign(Algorithm.ECDSA256(null, key));",
                [("ECDSA", "signature", "q")],
            ),
            (
                ["com.auth0.jwt.JWT", "com.auth0.jwt.algorithms.Algorithm"],
                "JWT.require(Algorithm.HMAC256(input)).build();",
                [("HMAC", "unknown", "")],
            ),
            (
                ["com.nimbusds.jose.*", "com.nimbusds.jose.crypto.*"],
                "JWSObject o = new JWSObject(new JWSHeader(JWSAlgorithm.ES256), body);"
                " o.sign(new ECDSASigner(key));",
                [("ECDSA", "signature", "q")],
            ),
            (
                ["com.nimbusds.jose.*"],
                "new JWEHeader.Builder(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM).build();",
                [("RSA", EXCHANGE, "q"), ("AES", EXCHANGE, "")],
            ),
            (
                ["org.jose4j.jws.*"],
                "var j = new JsonWebSignature();"
                " j.setAlgorithmHeaderValue(AlgorithmIdentifiers.RSA_USING_SHA256);",
                [("RSA", "signature", "q")],
            ),
            (
                ["io.fusionauth.jwt.ec.ECSigner"],
                "ECSigner.newSHA256Signer(input);",
                [("ECDSA", "signature", "q")],
            ),
            (
                ["com.nimbusds.jose.JWSAlgorithm"],
                "if (JWSAlgorithm.RS256.equals(alg)) { run(null); }",
                [],
            ),
        ):
            with self.subTest(statement):
                self.assertEqual(self.entries(imports, statement), expected)

    def test_other_libraries(self):
        self.assertEqual(
            self.entries(
                [
                    "org.apache.commons.codec.digest.*",
                    "com.google.common.hash.Hashing",
                    "com.google.crypto.tink.KeyTemplates",
                    "javax.xml.crypto.dsig.*",
                    f"{BC}.cms.CMSAlgorithm",
                    f"{BC}.cms.jcajce.*",
                    "org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder",
                ],
                """
                DigestUtils.md5Hex(input);
                DigestUtils.sha256Hex(input);
                names.stream().map(DigestUtils::sha1Hex);
                Hashing.sha256();
                KeyTemplates.get("ECIES_P256_HKDF_HMAC_SHA256_AES128_GCM");
                KeyTemplates.get("AES256_GCM");
                XMLSignatureFactory.getInstance("DOM").newSignatureMethod(SignatureMethod.RSA_SHA1, null);
                new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES256_GCM).build();
                new JceKeyTransRecipientInfoGenerator(certificate);
                new BCryptPasswordEncoder();
                """,
            ),
            [
                ("MD5", "unknown", "o"),
                ("SHA-2", "unknown", ""),
                ("SHA-1", "unknown", "o"),
                ("SHA-2", "unknown", ""),
                ("ECDH", EXCHANGE, "q"),
                ("AES", EXCHANGE, ""),
                ("RSA", "signature", "qo"),
                ("AES", EXCHANGE, ""),
                ("unknown", EXCHANGE, "u"),
                ("bcrypt", "unknown", ""),
            ],
        )


class Rulings(Case):
    """Contract 1.4, one case for each ruling that Java can show."""

    def test_1_hmac_is_no_finding_with_any_hash(self):
        for name, noted in (
            ("HmacMD5", True),
            ("HmacSHA1", True),
            ("HmacSHA256", False),
            ("HmacSHA3-256", False),
        ):
            entry = self.one(f'Mac.getInstance("{name}");')
            self.assertEqual((entry["algorithm"], entry["classes"]), ("HMAC", []))
            self.assertEqual("SHA-2" in (entry["note"] or ""), noted, name)

    def test_2_a_name_or_comment_does_not_mark_a_hash(self):
        entry = self.one(
            'Object cacheKey = MessageDigest.getInstance("MD5"); // not for security'
        )
        self.assertEqual(entry["classes"], ["outdated"])
        self.assertIn("may not mean", entry["note"])

    def test_3_a_fallback_is_its_own_item(self):
        entries, _, _ = scan(
            inside(
                'socket.setNamedGroups(new String[] {"X25519MLKEM768", "x25519"});',
                "import javax.net.ssl.SSLParameters;",
            ).replace("String input", "SSLParameters socket")
        )
        self.assertEqual(
            {e["algorithm"]: e["classes"] for e in entries},
            {"X25519MLKEM768": ["post-quantum"], "X25519": ["quantum-vulnerable"]},
        )
        notes = {e["algorithm"]: e["note"] for e in entries}
        self.assertIn("fallback", notes["X25519"])

    def test_4_parts_combined_by_hand_say_so(self):
        entries, _, _ = scan(
            inside('KeyAgreement.getInstance("X25519"); KEM.getInstance("ML-KEM");')
        )
        self.assertEqual([e["algorithm"] for e in entries], ["X25519", "ML-KEM"])
        self.assertIn("ML-KEM", entries[0]["note"])

    def test_6_a_default_is_a_hint(self):
        tls = "import javax.net.ssl.*;"
        for name in ("TLS", "TLSv1.2", "TLSv1.3"):
            entries, hints, _ = scan(inside(f'SSLContext.getInstance("{name}");', tls))
            self.assertEqual(entries, [])
            self.assertEqual([h["kind"] for h in hints], ["library-default"], name)
        for name, algorithm in (("TLSv1", "TLS 1.0"), ("SSLv3", "SSL 3.0")):
            entry = self.one(f'SSLContext.getInstance("{name}");', tls)
            self.assertEqual(
                (entry["algorithm"], entry["classes"]), (algorithm, ["outdated"])
            )

    def test_7_named_suites_are_resolved(self):
        for suite, expected in (
            ("TLS_RSA_WITH_AES_256_GCM_SHA384", [("RSA", EXCHANGE)]),
            (
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                [("ECDH", EXCHANGE), ("RSA", "signature")],
            ),
            ("TLS_AES_256_GCM_SHA384", []),
        ):
            code = inside(
                f'input.setCipherSuites(new String[] {{"{suite}"}});',
                "import javax.net.ssl.SSLParameters;\n",
            ).replace("String input", "SSLParameters input")
            self.assertEqual([e[1:] for e in self.found(code)], expected, suite)

    def test_8_a_loaded_key_is_a_hint_until_it_is_used(self):
        load = 'Key key = KeyStore.getInstance("JKS").getKey("rsa", null);'
        entries, hints, _ = scan(inside(load))
        self.assertEqual(entries, [])
        self.assertEqual([h["kind"] for h in hints], ["loaded-key"])
        code = inside(
            load + "\nJwts.builder().signWith(key).compact();",
            JCA.strip() + " import io.jsonwebtoken.Jwts;\n",
        )
        self.assertEqual(self.found(code), [(4, "unknown", "signature")])

    def test_9_one_item_where_the_algorithm_is_decided(self):
        make = (
            'KeyPairGenerator g = KeyPairGenerator.getInstance("EC");'
            " KeyPair k = g.generateKeyPair();\n"
        )
        for use, algorithm in (
            (
                "Signature s = Signature.getInstance(input); s.initSign(k.getPrivate());",
                "ECDSA",
            ),
            (
                "KeyAgreement a = KeyAgreement.getInstance(input); a.init(k.getPrivate());",
                "ECDH",
            ),
        ):
            self.assertEqual(
                [entry[:2] for entry in self.found(inside(make + use))],
                [(3, algorithm), (4, "unknown")],
            )

    def test_9_a_wrapper_is_reported_at_the_call_that_names(self):
        self.assertEqual(
            self.found(
                """
                import java.security.*;
                class Hashes {
                  private final String name;
                  Hashes(String name) { this.name = name; }
                  byte[] hash(byte[] d) throws Exception { return MessageDigest.getInstance(name).digest(d); }
                  static byte[] outer(String name) throws Exception { return any(name, null); }
                  static byte[] any(String name, byte[] d) throws Exception { return MessageDigest.getInstance(name).digest(d); }
                  static byte[] fixed() throws Exception { return MessageDigest.getInstance("MD5").digest(); }
                  static void run() throws Exception {
                    new Hashes("SHA-1");
                    any("MD5", null);
                    outer("SHA-1");
                    any("SHA-256", null);
                    fixed();
                    fixed();
                  }
                }
                """
            ),
            [
                (9, "MD5", "unknown"),
                (11, "SHA-1", "unknown"),
                (12, "MD5", "unknown"),
                (13, "SHA-1", "unknown"),
            ],
        )

    def test_10_a_table_gives_one_unknown_item(self):
        table = (
            'static final Map<String, String> T = Map.of("a", "MD5", "b", "SHA-256");'
        )
        head = "import java.util.*; import java.security.*;\nclass A { " + table + "\n"
        code = (
            head
            + "Object a(String k) throws Exception { return MessageDigest.getInstance(%s); } }"
        )
        entries, hints, _ = scan(code % "T.get(k)")
        self.assertEqual(
            [(e["line"], e["classes"]) for e in entries], [(3, ["unknown"])]
        )
        self.assertIn("MD5, SHA-2", entries[0]["note"])
        self.assertEqual(hints, [])
        self.assertEqual(self.found(code % 'T.get("a")'), [(3, "MD5", "unknown")])
        entries, _, _ = scan(code % '" " + T.get(k)')
        self.assertEqual([e["classes"] for e in entries], [["unknown"]])
        self.assertEqual(self.found(code % 'T.get("b")'), [])
        entries, hints, _ = scan(code % '"SHA-512"')
        self.assertEqual([e["algorithm"] for e in entries], ["SHA-2"])
        self.assertEqual(
            [(h["name"], h["kind"]) for h in hints], [("MD5", "unused-name")]
        )

    def test_10_an_enum_is_a_table(self):
        code = """
            import java.security.*;
            enum Scheme {
              OLD("SHA1withRSA"), NEW("ML-DSA-65");
              private final String id;
              Scheme(String id) { this.id = id; }
              String id() { return id; }
            }
            class A { Object a(Scheme s) throws Exception {
              return Signature.getInstance(%s.id()); } }
            """
        entries, _, _ = scan(code % "s")
        self.assertEqual([e["classes"] for e in entries], [["unknown"]])
        self.assertIn("RSA, ML-DSA", entries[0]["note"])
        for name, algorithm in (("OLD", "RSA"), ("NEW", "ML-DSA")):
            self.assertEqual(
                self.found(code % f"Scheme.{name}"), [(10, algorithm, "signature")]
            )

    def test_10_a_list_is_a_table_too(self):
        code = (
            "import java.security.*; import java.util.*;\n"
            'class A { static final List<String> KNOWN = List.of("MD5", "SHA-256");\n'
            "void a(int i) throws Exception { List<String> own = new ArrayList<>(); "
            'own.add("SHA-1"); own.add("SHA-512");\n'
            "MessageDigest.getInstance(%s); } }"
        )
        for pick, expected in (
            ("KNOWN.get(i)", "MD5, SHA-2"),
            ("own.get(i)", "SHA-1, SHA-2"),
        ):
            entries, _, _ = scan(code % pick)
            self.assertEqual([e["classes"] for e in entries], [["unknown"]], pick)
            self.assertIn(expected, entries[0]["note"])
        self.assertEqual(self.found(code % "KNOWN.get(0)"), [(4, "MD5", "unknown")])
        self.assertEqual(self.found(code % "KNOWN.get(1)"), [])

    def test_15_a_setting_on_an_object_that_is_not_visible(self):
        for statement, expected in (
            ('x.setEnabledProtocols(new String[] {"TLSv1", "TLSv1.2"});', ["TLS 1.0"]),
            (
                'x.setCipherSuites(new String[] {"TLS_RSA_WITH_AES_128_CBC_SHA"});',
                ["RSA"],
            ),
            ('x.setNamedGroups(new String[] {"secp256r1"});', ["ECDH"]),
            ('x.setProtocols("http/1.1"); x.setProtocols(input);', []),
            ('x.setNamedGroups(input); x.setNamedGroups("admins");', []),
            ('x.setCipherSuites("words", "HIGH"); x.setCipherSuites(input);', []),
        ):
            found = [a for _, a, _ in self.found(inside(statement))]
            self.assertEqual(found, expected, statement)

    def test_15_a_declared_type_is_enough(self):
        self.assertEqual(
            self.found(
                """
                import java.security.*; import javax.net.ssl.*; import org.jose4j.jws.*;
                class A {
                  @Inject private SSLContext context; private KeyPairGenerator maker;
                  void a(SSLEngine e, JsonWebSignature s) throws Exception {
                    e.setEnabledProtocols(new String[] {"TLSv1.1"});
                    this.context.createSSLEngine().setEnabledProtocols(new String[] {"SSLv3"});
                    s.setAlgorithmHeaderValue(AlgorithmIdentifiers.RSA_USING_SHA256);
                  }
                }
                """
            ),
            [
                (6, "TLS 1.1", EXCHANGE),
                (7, "SSL 3.0", EXCHANGE),
                (8, "RSA", "signature"),
            ],
        )

    def test_15_a_written_return_type_is_enough(self):
        self.assertEqual(
            self.found(
                """
                import java.security.interfaces.*; import io.jsonwebtoken.Jwts;
                abstract class A {
                  abstract RSAPrivateKey key();
                  abstract Object other();
                  String a() { return Jwts.builder().signWith(key()).compact(); }
                  String b() { return Jwts.builder().signWith(other()).compact(); }
                }
                """
            ),
            [(6, "RSA", "signature"), (7, "unknown", "signature")],
        )

    def test_15_objects_that_a_context_hands_out(self):
        for statement, api in (
            ("c.createSSLEngine().setEnabledProtocols(old);", "SSLEngine"),
            ("c.getDefaultSSLParameters().setProtocols(old);", "SSLParameters"),
        ):
            head = "import javax.net.ssl.*;\n"
            start = 'String[] old = {"TLSv1"}; SSLContext c = SSLContext.getDefault(); '
            entry = self.one(start + statement, head)
            self.assertTrue(entry["api"].startswith(f"javax.net.ssl.{api}."), api)

    def test_tls_settings_say_that_they_are_tls(self):
        for statement, api in (
            ('x.setProtocols("TLSv1");', "javax.net.ssl.*.setProtocols"),
            ('System.setProperty("https.protocols", "TLSv1");', "https.protocols"),
            (
                'System.setProperty("jdk.tls.namedGroups", "secp256r1");',
                "jdk.tls.namedGroups",
            ),
        ):
            self.assertEqual(self.one(statement)["api"], api)

    def test_16_comparing_is_no_use(self):
        for statement in (
            'if (input.equals("TLSv1") || "SSLv3".equalsIgnoreCase(input)) { run(null); }',
            'boolean old = Set.of("MD5", "SHA-1").contains(input);',
            "if (header.getAlgorithm() == JWSAlgorithm.RS256) { run(null); }",
            "boolean b = JWSAlgorithm.RS256.equals(x) || Objects.equals(x, JWSAlgorithm.RS256);",
            "assertEquals(JWSAlgorithm.RS256, x); assertThat(x).isEqualTo(JWSAlgorithm.ES256);",
            'switch (input) { case "MD5": run(null); break; default: }',
        ):
            head = "import java.util.*; import com.nimbusds.jose.JWSAlgorithm;\n"
            entries, _, problem = scan(inside(statement, head))
            self.assertEqual((entries, problem), ([], None), statement)

    def test_17_a_key_that_signs_and_encrypts(self):
        entries, _, _ = scan(
            inside(
                'KeyPair k = KeyPairGenerator.getInstance("RSA").generateKeyPair();\n'
                "Signature s = Signature.getInstance(input); s.initSign(k.getPrivate());\n"
                "Cipher c = Cipher.getInstance(input); c.init(1, k.getPublic());"
            )
        )
        self.assertEqual((entries[0]["line"], entries[0]["purpose"]), (3, EXCHANGE))
        self.assertIn("also signs", entries[0]["note"])

    def test_9_wrappers_in_any_order(self):
        wrappers = [
            "Object first(String a) throws Exception { return second(a); }",
            "Object second(String b) throws Exception { return third(b); }",
            "Object third(String c) throws Exception { return MessageDigest.getInstance(c); }",
        ]
        for order in (wrappers, wrappers[::-1]):
            code = "import java.security.*; class A {\n" + "\n".join(order)
            code += '\nvoid run() throws Exception { first("SHA-1"); } }'
            self.assertEqual(self.found(code), [(5, "SHA-1", "unknown")])

    def test_19_a_hybrid_has_the_name_in_the_code(self):
        for statement, name in (
            ('KeyPairGenerator.getInstance("X-Wing");', "X-Wing"),
            ('KeyPairGenerator.getInstance("MLKEM768-X25519");', "MLKEM768-X25519"),
            (
                'x.setNamedGroups(new String[] {"SecP256r1MLKEM768"});',
                "SecP256r1MLKEM768",
            ),
        ):
            entry = self.one(statement)
            self.assertEqual(
                (entry["algorithm"], entry["classes"]), (name, ["post-quantum"])
            )

    def test_20_a_value_that_is_set_again(self):
        """Which hashes and key sizes are possible, and never one that no path uses."""
        use = "MessageDigest.getInstance(n);"
        for body, expected in (
            ('if (b) { n = "SHA-256"; %s }', ["SHA-2"]),
            ('if (b) { n = "SHA-256"; } %s', ["SHA-1", "SHA-2"]),
            ('if (b) n = "SHA-256"; else n = "SHA3-256"; %s', ["SHA-2", "SHA-3"]),
            ('if (b) { n = "SHA-256"; } else { %s }', ["SHA-1"]),
            ('if (b) { n = "MD5"; return; } n = "SHA-256"; %s', ["SHA-2"]),
            ('if (b) { n = "MD5"; throw new Error(); } %s', ["SHA-1"]),
            ('if (b) { } else if (c) { n = "MD5"; } %s', ["MD5", "SHA-1"]),
            (
                'if (b) { n = "MD5"; } else if (c) { %s } else { n = "SHA-256"; }',
                ["SHA-1"],
            ),
            ('for (int i = 0; i < 9; i++) { n = "SHA-256"; %s }', ["SHA-2"]),
            ('for (var i : all) { %s n = "SHA-256"; }', ["SHA-1", "SHA-2"]),
            ('while (b) { n = "SHA-256"; } %s', ["SHA-1", "SHA-2"]),
            ('do { n = "SHA-256"; } while (b); %s', ["SHA-2"]),
            ('while (b) { if (c) { n = "MD5"; break; } } %s', ["MD5", "SHA-1"]),
            ('try { n = "SHA-256"; %s } finally { }', ["SHA-2"]),
            (
                'try { n = "SHA-256"; } catch (Exception e) { n = "SHA3-256"; } %s',
                ["SHA-2", "SHA-3"],
            ),
            ('try { n = "SHA-256"; } catch (Exception e) { %s }', ["SHA-1", "SHA-2"]),
            ('switch (k) { case 1: n = "SHA-256"; %s break; default: }', ["SHA-2"]),
            ('switch (k) { case 1: n = "SHA-256"; case 2: %s }', ["SHA-1", "SHA-2"]),
            (
                'switch (k) { case 1: n = "MD5"; break; case 2: { %s break; } }',
                ["SHA-1"],
            ),
            (
                'switch (k) { case 1 -> n = "SHA-256"; default -> n = "SHA3-256"; } %s',
                ["SHA-2", "SHA-3"],
            ),
            (
                'switch (k) { case 1: if (b) { n = "MD5"; break; } n = "SHA-256"; '
                'break; default: n = "SHA3-256"; } %s',
                ["MD5", "SHA-2", "SHA-3"],
            ),
            ('synchronized (this) { n = "SHA-256"; } %s', ["SHA-2"]),
        ):
            entries, _, problem = scan(
                inside('String n = "SHA-1"; ' + body.replace("%s", use))
            )
            self.assertIsNone(problem, body)
            self.assertEqual(sorted(e["algorithm"] for e in entries), expected, body)

    def test_20_key_sizes_in_branches(self):
        for body, bits in (
            ("int s = 1024; if (b) { s = 3072; g.initialize(s); }", 3072),
            ("int s = 1024; if (b) s = 2048; else s = 4096; g.initialize(s);", 2048),
            ("if (b) g.initialize(1024); else g.initialize(4096);", 1024),
        ):
            entry = self.one('var g = KeyPairGenerator.getInstance("RSA"); ' + body)
            self.assertEqual(entry["parameters"], {"key_bits": bits}, body)

    def test_later_key_setting_replaces_earlier(self):
        made = "g.generateKeyPair(); "
        for body, bits in (
            ("g.initialize(1024); g.initialize(4096);", 4096),
            ("g.initialize(4096); g.initialize(1024);", 1024),
            ("if (b) g.initialize(1024); g.initialize(4096);", 4096),
            ("g.initialize(1024); if (b) g.initialize(4096);", 1024),
            (
                "if (b) g.initialize(1024); else g.initialize(2048); "
                "g.initialize(4096);",
                4096,
            ),
            (
                "if (b) { g.initialize(1024); return g.generateKeyPair(); } "
                "g.initialize(4096);",
                1024,
            ),
            (f"g.initialize(1024); {made} g.initialize(4096); {made}", 1024),
            (f"g.initialize(1024); g.initialize(4096); {made}", 4096),
            ("g.initialize(1024); g.initialize(size());", None),
            (
                "try { g.initialize(1024); } catch (Exception e) { } "
                "g.initialize(4096);",
                4096,
            ),
        ):
            entry = self.one('var g = KeyPairGenerator.getInstance("RSA"); ' + body)
            expected = {"key_bits": bits} if bits else {}
            self.assertEqual(entry["parameters"], expected, body)
        for first, second in (("256", "521"), ("521", "256")):
            entry = self.one(
                'var g = KeyPairGenerator.getInstance("EC"); '
                f'g.initialize(new ECGenParameterSpec("secp{first}r1")); '
                f'g.initialize(new ECGenParameterSpec("secp{second}r1"));'
            )
            self.assertEqual(entry["parameters"], {"curve": f"P-{second}"})

    def test_key_settings_in_two_methods(self):
        code = (
            "import java.security.*;\nclass A {\n"
            'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n'
            "void a() { g.initialize(1024); }\nvoid b() { g.initialize(4096); }\n}"
        )
        entries, _, _ = scan(code)
        self.assertEqual([e["parameters"] for e in entries], [{"key_bits": 1024}])

    def test_endless_loops(self):
        for loop, bits in (
            ("while (true) { s = 4096; break; }", 4096),
            ("while (true) { if (b) { s = 4096; break; } }", 4096),
            ("for (;;) { if (b) { s = 4096; break; } }", 4096),
            ("for (int i = 0; true; i++) { if (b) { s = 4096; break; } }", 4096),
            ("do { if (b) { s = 4096; break; } } while (true);", 4096),
            ("while (true) { s = 2048; if (b) break; s = 4096; }", 2048),
            ("while (b) { s = 4096; }", 1024),
            ("for (int i = 0; i < 3; i++) { s = 4096; }", 1024),
            ("for (int i : list) { s = 4096; }", 1024),
            # A jump to a label leaves a loop at a place that is not followed.
            ("o: while (true) { while (true) { s = 512; break o; } }", 512),
            ("o: while (b) { while (true) { s = 512; continue o; } }", 512),
        ):
            use = 'KeyPairGenerator.getInstance("RSA").initialize(s);'
            entry = self.one(f"int s = 1024; {loop} {use}")
            self.assertEqual(entry["parameters"], {"key_bits": bits}, loop)

    def test_finally_sees_every_way_out(self):
        use = "MessageDigest.getInstance(n);"
        for body, expected in (
            (
                'try { n = "MD5"; if (b) return; n = "SHA3-256"; } finally { %s }',
                ["MD5", "SHA-2", "SHA-3"],
            ),
            (
                'try { n = "MD5"; throw new Exception(); } finally { %s }',
                ["MD5", "SHA-2"],
            ),
            (
                'try { load(); } catch (Exception e) { n = "MD5"; return; } '
                "finally { %s }",
                ["MD5", "SHA-2"],
            ),
            ('try { if (b) return; } finally { n = "SHA3-256"; } %s', ["SHA-3"]),
            (
                'try { n = "MD5"; if (b) return; n = "SHA3-256"; } '
                "finally { k = 1; } %s",
                ["SHA-3"],
            ),
        ):
            entries, _, problem = scan(
                inside('String n = "SHA-256"; ' + body.replace("%s", use))
            )
            self.assertIsNone(problem, body)
            self.assertEqual(sorted(e["algorithm"] for e in entries), expected, body)

    def test_key_setting_on_a_path_that_returned(self):
        made = 'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); '
        end = " g.initialize(4096); return g.generateKeyPair();"
        for body, bits in (
            (made + "if (b) { g.initialize(1024); return null; }", 4096),
            (made + "if (b) { g.initialize(1024); throw new Error(); }", 4096),
            (made + "if (b) { g.initialize(1024); return g; }", 1024),
            (made + "if (b) { g.initialize(1024); x.use(g); return null; }", 1024),
            (made + "this.h = g; if (b) { g.initialize(1024); return null; }", 1024),
            ("if (b) { h.initialize(1024); return null; } var g = h;", 1024),
            (
                made + "while (b) { if (c) { g.initialize(1024); break; } "
                "g.initialize(4096); } if (b) return g.generateKeyPair();",
                1024,
            ),
        ):
            code = (
                "import java.security.*;\nclass A {\nKeyPairGenerator h"
                + ("" if made in body else ' = KeyPairGenerator.getInstance("RSA")')
                + f";\nObject f(boolean b, boolean c) {{ {body}{end} }}\n}}"
            )
            entries, _, problem = scan(code)
            self.assertIsNone(problem, body)
            self.assertEqual(
                [e["parameters"] for e in entries], [{"key_bits": bits}], body
            )

    def test_record_made_after_its_accessors(self):
        code = (
            "import java.security.*;\nclass A {\n"
            "record Plan(int bits, String hash) {}\nvoid f() throws Exception {\n"
            'Plan p = new Plan(3072, "SHA-384");\n'
            "MessageDigest.getInstance(p.hash());\n}\n}"
        )
        entries, _, _ = scan(code)
        self.assertEqual([e["algorithm"] for e in entries], ["SHA-2"])

    def test_objects_keep_their_own_fields(self):
        two = "Plan old = new Plan(1024), now = new Plan(3072); "
        make = 'KeyPairGenerator.getInstance("RSA").initialize(%s);'
        plain = "int bits; Plan(int b) { bits = b; } int bits() { return bits; } "
        base = "static class Base { int bits; Base(int b) { this.bits = b; } "
        for members, body, size, bits in (
            (f"class Plan {{ {plain} }}", two, "now.bits", 3072),
            (f"class Plan {{ {plain} }}", two, "now.bits()", 3072),
            (f"class Plan {{ {plain} }}", two, "old.bits()", 1024),
            (f"class Plan {{ {plain} }}", two + "old.bits = 512;", "now.bits", 3072),
            (
                f"class Plan {{ {plain} void set(int n) {{ bits = n; }} }}",
                two + "old.set(512); now.set(4096);",
                "now.bits",
                4096,
            ),
            # Either object is possible.
            (
                f"class Plan {{ {plain} }}",
                "Plan now = b ? new Plan(1024) : new Plan(3072);",
                "now.bits",
                1024,
            ),
            (
                f"class Plan {{ {plain} }} void use(Plan p) {{ {make % 'p.bits()'} }}",
                two + "use(now);",
                None,
                3072,
            ),
            (
                f"class Plan {{ {plain} }} void use(Plan p) {{ {make % 'p.bits()'} }}",
                two + "use(now); use(old);",
                None,
                1024,
            ),
            (
                f"class Plan {{ {plain} }} Plan of(int n) {{ return new Plan(n); }}",
                "Plan old = of(1024), now = of(3072);",
                "now.bits",
                3072,
            ),
            ("record Plan(int bits) {}", two, "now.bits()", 3072),
            (
                "record Plan(int bits, String hash) "
                '{ Plan(int bits) { this(bits, "SHA-384"); } }',
                two,
                "now.bits()",
                3072,
            ),
            (
                "class Plan { int bits; Plan() { this(1024); } "
                "Plan(int b) { bits = b; } }",
                "Plan old = new Plan(), now = new Plan(3072);",
                "now.bits",
                3072,
            ),
            # Two constructors with one argument each.
            (
                "class Plan { String name; int bits; Plan(String n) { name = n; } "
                "Plan(int b) { if (b > 0) bits = b; else bits = 4096; } }",
                two,
                "now.bits",
                3072,
            ),
            (
                f"{base} int bits() {{ return bits; }} }} "
                "static class Plan extends Base { Plan(int b) { super(b); } }",
                two,
                "now.bits()",
                3072,
            ),
            (
                "class Plan { int bits = 1024; }",
                "Plan old = new Plan(), now = new Plan(); now.bits = 3072;",
                "now.bits",
                3072,
            ),
            (
                f"class Plan {{ {plain} }} "
                "Plan old = new Plan(1024), now = new Plan(3072);",
                "",
                "now.bits",
                3072,
            ),
            (
                "enum Plan { OLD(1024), NOW(3072); final int bits; "
                "Plan(int b) { bits = b; } Plan(String s) { this(512); } }",
                "",
                "Plan.NOW.bits",
                3072,
            ),
        ):
            use = make % size if size else ""
            code = (
                f"import java.security.*;\nclass A {{\n{members}\n"
                f"void f(boolean b) throws Exception {{ {body} {use} }}\n}}"
            )
            entries, _, problem = scan(code)
            self.assertIsNone(problem, code)
            self.assertEqual(
                [e["parameters"] for e in entries], [{"key_bits": bits}], code
            )

    def test_constructor_with_any_number_of_arguments(self):
        code = (
            "import java.security.*;\nclass A {\n"
            "class Plan { String[] names; Plan(String... n) { names = n; } }\n"
            "void f() throws Exception {\n"
            'Plan p = new Plan("SHA-384", "SHA-512");\n'
            "MessageDigest.getInstance(p.names[0]);\n}\n}"
        )
        entries, _, _ = scan(code)
        self.assertEqual([e["algorithm"] for e in entries], ["SHA-2"])

    def test_growing_texts_come_to_an_end(self):
        for body in (
            'String a(String s) { while (b) { s = s + "_"; } return s; } '
            "String b(String s) { return a(b(s)); }",
            'void a(String s, String t) { a((s == null ? "" : s + ".") + t, t); }',
            'void a(String s) { a(s + "    "); }',
            "void a(int n) { a(n + 1); }",
        ):
            code = (
                f"import java.security.*;\nclass A {{ {body}\n"
                'void f() throws Exception { a(""); a(1); '
                'MessageDigest.getInstance("SHA-" + "1"); } }'
            )
            entries, _, problem = scan(code)
            self.assertIsNone(problem, body)
            self.assertEqual([e["algorithm"] for e in entries], ["SHA-1"], body)

    def test_builder_says_that_the_object_is_not_known(self):
        code = (
            "import java.security.*;\nimport java.security.spec.*;\n"
            "import com.nimbusds.jose.jwk.gen.*;\nclass A {\n"
            "static class Plan { int bits; Plan(Builder x) { bits = x.bits; }\n"
            "static class Builder { int bits; "
            "Builder bits(int b) { bits = b; return this; } "
            "Plan build() { return new Plan(this); } } }\n"
            "void f() throws Exception {\n"
            "Plan old = new Plan.Builder().bits(%s).build();\n"
            "Plan now = new Plan.Builder().bits(%s).build();\n"
            'var g = KeyPairGenerator.getInstance("%s");\n%s}\n}'
        )
        rsa, use = (1024, 3072, "RSA"), "g.initialize(now.bits);"
        rsa_spec = "g.initialize(new RSAKeyGenParameterSpec(now.bits, e));"
        curves = '"secp256r1"', '"secp521r1"', "EC"
        ec_spec = "g.initialize(new ECGenParameterSpec(now.bits));"
        for values, body, expected, noted in (
            (rsa, use, {"key_bits": 1024}, True),
            (rsa, rsa_spec, {"key_bits": 1024}, True),
            (rsa, "new RSAKeyGenerator(now.bits);", {"key_bits": 1024}, True),
            (curves, ec_spec, {"curve": "P-256"}, True),
            (rsa, use + "g.initialize(4096);", {"key_bits": 4096}, False),
        ):
            entry = scan(code % (*values, body))[0][-1]
            self.assertEqual(entry["parameters"], expected, body)
            note = "another object of the same class" in (entry["note"] or "")
            self.assertEqual(note, noted, body)

    def test_generator_in_a_list_that_is_returned(self):
        for made in ("new KeyPairGenerator[] {g}", "List.of(g)", 'Map.of("a", g)'):
            code = (
                "import java.security.*;\nimport java.util.*;\nclass A {\n"
                "Object f(boolean b) throws Exception {\n"
                'var g = KeyPairGenerator.getInstance("RSA");\n'
                f"if (b) {{ g.initialize(1024); return {made}; }}\n"
                "g.initialize(4096);\nreturn g.generateKeyPair();\n}\n}"
            )
            entries, _, problem = scan(code)
            self.assertIsNone(problem, made)
            self.assertEqual([e["parameters"] for e in entries], [{"key_bits": 1024}])

    def test_map_with_the_names_of_settings(self):
        code = (
            "import java.security.*;\nimport java.util.*;\nclass A {\n"
            'Map<String, String> m = Map.of("now", "MD5", "settings", "MD5");\n'
            'Map<String, String> all() { return Map.of("now", "x"); }\n'
            "void f(String k) throws Exception {\n"
            "MessageDigest.getInstance(m.get(k));\n}\n}"
        )
        entries, _, problem = scan(code)
        self.assertIsNone(problem)
        self.assertEqual([e["algorithm"] for e in entries], ["MD5"])

    def test_constructors_with_the_same_names_in_another_order(self):
        code = (
            "import java.security.*;\nclass A {\nclass Plan { int bits;\n"
            "Plan(int a, String b) { bits = a; }\n"
            "Plan(String b, int a) { bits = a; } }\n"
            "void f() throws Exception {\n"
            'int n = new Plan("x", 3072).bits;\n'
            'KeyPairGenerator.getInstance("RSA").initialize(n);\n}\n}'
        )
        entries, _, _ = scan(code)
        self.assertEqual([e["parameters"] for e in entries], [{"key_bits": 3072}])

    def test_equal_texts_from_two_calls_are_not_a_loop(self):
        code = (
            "import java.security.*;\nclass A {\n"
            "String cat(String a, String b) { return a + b; }\n"
            'void f() throws Exception {\nlog(cat("SHA", "-"));\n'
            'MessageDigest.getInstance(cat("SHA-", "256"));\n}\n}'
        )
        entries, _, _ = scan(code)
        self.assertIn("SHA-2", [e["algorithm"] for e in entries])
        self.assertNotIn("unknown", [e["algorithm"] for e in entries])

    def test_smallest_of_two_sizes(self):
        for body in (
            "new RSAKeyGenerator(b ? 3072 : 1024);",
            "new RSAKeyGenerator(b ? 1024 : 3072);",
            'KeyPairGenerator.getInstance("RSA")'
            ".initialize(new RSAKeyGenParameterSpec(b ? 3072 : 1024, e));",
        ):
            code = (
                "import java.security.*;\nimport java.security.spec.*;\n"
                "import com.nimbusds.jose.jwk.gen.*;\n"
                f"class A {{ void f(boolean b) throws Exception {{ {body} }} }}"
            )
            entries, _, _ = scan(code)
            self.assertEqual([e["parameters"] for e in entries], [{"key_bits": 1024}])

    def test_more_sizes_than_are_kept(self):
        cases = "".join(f"case {n}: s = {3000 + n}; break; " for n in range(150))
        for use in (
            "new RSAKeyGenerator(s);",
            "g.initialize(s);",
            "g.initialize(new RSAKeyGenParameterSpec(s, e));",
        ):
            code = (
                "import java.security.*;\nimport java.security.spec.*;\n"
                "import com.nimbusds.jose.jwk.gen.*;\n"
                "class A { void f(int k) throws Exception { int s = 4096;\n"
                'var g = KeyPairGenerator.getInstance("RSA");\n'
                f"switch (k) {{ {cases} default: s = 512; }}\n{use} }} }}"
            )
            self.assertEqual(scan(code)[2], "too-complex", use)

    def test_list_that_becomes_an_array(self):
        old = 'List.of("TLSv1", "TLSv1.2")'
        empty = "new String[0]"
        for body, expected in (
            (f"s.setEnabledProtocols({old}.toArray({empty}));", ["TLS 1.0"]),
            (f"s.setEnabledProtocols({old}.toArray(String[]::new));", ["TLS 1.0"]),
            (
                f"s.setEnabledProtocols({old}.stream().toArray(String[]::new));",
                ["TLS 1.0"],
            ),
            (
                'List<String> l = new ArrayList<>(); l.add("TLSv1"); '
                "s.setEnabledProtocols(l.toArray(new String[l.size()]));",
                ["TLS 1.0"],
            ),
            (
                f"String[] a = {old}.toArray({empty}); s.setEnabledProtocols(a);",
                ["TLS 1.0"],
            ),
            (
                's.setEnabledCipherSuites(List.of("TLS_RSA_WITH_AES_128_CBC_SHA")'
                f".toArray({empty}));",
                ["RSA"],
            ),
            (f"log({old.replace('TLSv1', 'x', 1)}.toArray({empty}));", []),
            (
                f'List<String> l = List.of("TLSv1.3"); l.toArray({empty}); '
                f"s.setEnabledProtocols(l.toArray({empty}));",
                [],
            ),
            # The array stays as it was made.
            (
                'List<String> l = new ArrayList<>(); l.add("TLSv1.3"); '
                f'String[] a = l.toArray({empty}); l.add("TLSv1"); '
                "s.setEnabledProtocols(a);",
                [],
            ),
            # A method of this file with the same name is followed as it is written.
            ("s.setEnabledProtocols(new Own().toArray());", ["TLS 1.1"]),
        ):
            own = (
                "static class Own { String[] toArray() "
                '{ return new String[] {"TLSv1.1"}; } } '
            )
            code = (
                "import java.util.*;\nimport javax.net.ssl.*;\n"
                f"class A {{ {own if 'Own' in body else ''}\n"
                f"void f(SSLSocket s) {{ {body} }} }}"
            )
            entries, _, problem = scan(code)
            self.assertIsNone(problem, body)
            self.assertEqual([e["algorithm"] for e in entries], expected, body)

    def test_too_many_key_settings(self):
        start = 'var g = KeyPairGenerator.getInstance("RSA"); '
        for body, partial in (
            ("if (b) g.initialize(2048);", True),
            ("g.initialize(2048);", False),
        ):
            entries, _, problem = scan(inside(start + body * 2000))
            self.assertEqual(entries[0]["parameters"], {"key_bits": 2048})
            self.assertEqual(problem is not None, partial)

    def test_two_key_types(self):
        jwt = "import java.security.*; import java.security.interfaces.*; import io.jsonwebtoken.Jwts;\n"
        code = inside(
            "Key k = b ? (RSAPrivateKey) load() : (ECPrivateKey) load();\n"
            "Jwts.builder().signWith(k);",
            jwt,
        )
        self.assertEqual(
            sorted(self.found(code)),
            [(4, "ECDSA", "signature"), (4, "RSA", "signature")],
        )
        code = inside(
            "Key k = load();\nif (k instanceof RSAPrivateKey r) Jwts.builder().signWith(r);\n"
            "else if (k instanceof ECPrivateKey r) Jwts.builder().signWith(r);",
            jwt,
        ).replace("String input", "String input, Key k0")
        self.assertEqual(
            self.found(code), [(4, "RSA", "signature"), (5, "ECDSA", "signature")]
        )

    def test_a_key_type_that_stands_for_two_curves(self):
        entry = self.one(
            "Jwts.parser().decryptWith((XECPrivateKey) load());",
            "import java.security.interfaces.*; import io.jsonwebtoken.Jwts;\n",
        )
        self.assertEqual((entry["algorithm"], entry["purpose"]), ("X25519", EXCHANGE))
        self.assertIn("X448", entry["note"])

    def test_21_a_suite_without_encryption(self):
        code = inside('x.setCipherSuites(new String[] {"TLS_RSA_WITH_NULL_SHA256"});')
        self.assertEqual(
            sorted(entry[1] for entry in self.found(code)), ["NULL cipher", "RSA"]
        )

    def test_equal_names_do_not_change_a_use(self):
        self.assertEqual(
            self.found(
                """
                import java.security.*; import javax.crypto.Cipher;
                class A {
                  static final String ALG = "SHA-256"; private Object cipher; int MD5;
                  void own() throws Exception { String ALG = "MD5"; MessageDigest.getInstance(ALG); }
                  void field() throws Exception { MessageDigest.getInstance(ALG); }
                  void open(String ALG) throws Exception { MessageDigest.getInstance(ALG); }
                  MessageDigest MessageDigest() throws Exception { return MessageDigest.getInstance("MD5"); }
                  void getInstance(String s) throws Exception { Cipher cipher = Cipher.getInstance("DES"); }
                  static class Inner { static final String ALG = "SHA-1";
                    Object a() throws Exception { return MessageDigest.getInstance(ALG); } }
                }
                """
            ),
            [
                (5, "MD5", "unknown"),
                (7, "unknown", "unknown"),
                (8, "MD5", "unknown"),
                (9, "DES", EXCHANGE),
                (11, "SHA-1", "unknown"),
            ],
        )

    def test_a_call_over_several_lines(self):
        for statement, line in (
            ('MessageDigest.getInstance(\n"MD5"\n);', 3),
            ('MessageDigest\n.getInstance("MD5")\n.digest(null);', 3),
            (
                "Jwts.builder()\n.subject(input)\n.signWith(\nJwts.SIG.RS256, key)\n.compact();",
                3,
            ),
        ):
            head = "import java.security.*; import io.jsonwebtoken.Jwts;\n"
            entries, _, _ = scan(inside(statement, head))
            self.assertEqual([e["line"] for e in entries], [line], statement)

    def test_a_certificate_is_its_own_item(self):
        self.assertEqual(
            self.found(
                f"""
                import java.security.*; import {BC}.cert.jcajce.*; import {BC}.operator.jcajce.*;
                class A {{ void a(Object i, Object n) throws Exception {{
                  KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(4096);
                  KeyPair k = g.generateKeyPair();
                  var b = new JcaX509v3CertificateBuilder(i, n, null, null, i, k.getPublic());
                  b.build(new JcaContentSignerBuilder("SHA256withRSA").build(k.getPrivate()));
                }} }}
                """
            ),
            [(4, "RSA", "certificate"), (7, "RSA", "certificate")],
        )

    def test_an_import_alone_is_a_hint(self):
        entries, hints, _ = scan("import com.auth0.jwt.JWT;\nclass A {}\n")
        self.assertEqual(entries, [])
        self.assertEqual(
            [(h["name"], h["kind"]) for h in hints], [("com.auth0.jwt", "import")]
        )


CALL = 'MessageDigest.getInstance("MD5");'
HEAD = "import java.security.*; class A { void a() throws Exception { " + CALL


class Hostile(Case):
    def test_broken_code_is_said_and_the_rest_is_read(self):
        for code in (
            HEAD,
            HEAD + " } } }",
            HEAD + ' String s = "open; } }',
            HEAD + " } /* open",
            HEAD + " int x = (1; } void b() { } }",
            HEAD + " } # }",
        ):
            entries, _, problem = scan(code)
            self.assertEqual(
                ([e["algorithm"] for e in entries], problem),
                (["MD5"], "broken-syntax"),
                code,
            )

    def test_other_encodings(self):
        code = HEAD + " } String \u00e9; }"
        for content in (code.encode("utf-8-sig"), code.encode("utf-16")):
            entries, _, problem = scan(content)
            self.assertEqual((len(entries), problem), (1, None))
        entries, _, _ = scan(code.encode("latin-1"))
        self.assertEqual(len(entries), 1)
        code = (
            'import java.security.*; class A { void a() { MessageDigest.getInstance("'
        )
        self.assertEqual(scan(code.encode() + b'\xff"); } }')[2], "broken-syntax")

    def test_too_deep_or_too_much_is_said(self):
        for text, problem in (
            ("(" * 5000 + "1" + ")" * 5000 + ";", "nested-too-deeply"),
            ("{" * 5000 + "}" * 5000, "nested-too-deeply"),
            ("x = a -> " * 5000 + "1;", "nested-too-deeply"),
        ):
            entries, _, found = scan(HEAD + text + " } }")
            self.assertEqual((len(entries), found), (1, problem))
        many = "void a() throws Exception { List<String> l = new ArrayList<>(); "
        many += 'l.add("MD5"); ' * 1001 + "}"
        self.assertEqual(
            scan(f"import java.util.*; class A {{ {many} }}")[2], "too-complex"
        )
        many = "void m(int a) { m(1); } " * 2000
        self.assertEqual(scan("class A { " + many + "}")[2], "too-complex")

    def test_a_choice_that_was_cut_is_unknown(self):
        table = ", ".join(f'"SHA{n}"' for n in range(300, 320))
        entries, _, _ = scan(
            inside(
                f"String[] all = {{{table}}};\n"
                'for (String s : all) Signature.getInstance(s + "withRSA");'
            )
        )
        self.assertIn("unknown", [e["algorithm"] for e in entries])

    def test_a_large_table_of_numbers_is_ordinary_code(self):
        table = ", ".join(str(n) for n in range(300))
        self.nothing(
            f"class A {{ static final int[] T = {{{table}}};\n"
            "int a(int i) { return T[i] + T[i + 1] + 5; } }"
        )

    def test_names_of_the_reader_cannot_be_used(self):
        self.nothing('class A { void a() { $.typed("MD5"); $typed("MD5"); $(); } }')

    def test_a_strange_method_loses_no_other_use(self):
        for code, problem in (
            ("void f() { AlgorithmParameterSpec.setKeySize(1); }", None),
            ("int g() { int g() { return 2; } return 1; }", "broken-syntax"),
            ("Signature g() { B g(", "broken-syntax"),
        ):
            entries, _, found = scan(
                "import java.security.*; import java.security.spec.*; class W { void w()"
                ' throws Exception { MessageDigest.getInstance("MD5"); } } class A { '
                + code
                + " }"
            )
            names = [entry["algorithm"] for entry in entries]
            self.assertEqual((names, found), (["MD5"], problem), code)

    def test_work_grows_with_the_file_only(self):
        for start, repeated in (
            (HEAD, "("),
            (HEAD, "a<"),
            (HEAD, "f({["),
            (HEAD + "x = a", "?b:c"),
            (HEAD + "x = a", ".b()"),
            (HEAD + 'x = "a"', '+"a"'),
            (HEAD + "String s = s;", "s = s + s;"),
            (HEAD, "if (a) b(); else "),
            (HEAD, '"'),
            (HEAD, "/*"),
            (HEAD, "\\u002f"),
            ("", "@A("),
            ("", "class A { "),
            ("class A { ", "void m(int a) { m(1); } "),
            ('enum A { A("MD5")', ', B("MD5")'),
        ):
            started = time.process_time()
            scan(start + repeated * (100_000 // len(repeated)))
            self.assertLess(time.process_time() - started, 20, repeated)

    def test_an_enum_keeps_5000_fields_and_getters(self):
        getters = "".join(f"int g{n}() {{ return b; }} " for n in range(4))
        for count, problem in ((1000, None), (1001, "too-complex")):
            constants = ", ".join(f"C{n}({n})" for n in range(count))
            entries, _, found = scan(
                f"enum E {{ {constants}; int b; E(int c) {{ b = c; }} {getters}}} "
                + inside('MessageDigest.getInstance("MD5");')
            )
            names = [entry["algorithm"] for entry in entries]
            self.assertEqual((names, found), (["MD5"], problem))

    def test_work_on_classes_grows_with_the_file_only(self):
        fields = "".join(f"int a{n};" for n in range(12_000))
        getters = "".join(f"int g{n}(){{return b;}}" for n in range(2000))
        for code in (
            "class A{}" * 20_000 + "class B{" + "new A(1);" * 20_000 + "}",
            f"class A{{{fields}}}class B implements {'A,' * 100_000}A{{}}",
            f"enum E{{{'a,' * 25_000};{getters}}}",
            f"enum E{{{'a,' * 25_000};E(){{{'x=y;' * 12_000}}}}}",
            f"enum E{{{'a(1),' * 10_000};int b;E(int c){{b=c;}}{getters}}}",
        ):
            started = time.process_time()
            scan(code)
            self.assertLess(time.process_time() - started, 20, code[:30])


if __name__ == "__main__":
    unittest.main()
