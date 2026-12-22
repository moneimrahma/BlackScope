"""A value is changed in place, as in bits -= 1024. Fictional code in every language."""

import unittest

from blackscope import crypto_scan

SIZES = {
    "a.py": (
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "bits = %s\nbits %s %s\nrsa.generate_private_key(65537, bits)\n"
    ),
    "a.mjs": (
        'import {generateKeyPairSync} from "node:crypto";\n'
        'let bits = %s; bits %s %s;\ngenerateKeyPairSync("rsa", {modulusLength: bits});'
    ),
    "a.go": (
        'package a\nimport ("crypto/rand"; "crypto/rsa")\n'
        "func f() { bits := %s; bits %s %s; rsa.GenerateKey(rand.Reader, bits) }"
    ),
    "A.java": (
        "import java.security.*;\nclass A { void f(int x) throws Exception {\n"
        'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n'
        "int bits = %s; bits %s %s; g.initialize(bits); } }"
    ),
}
PYTHON = "import hashlib, ssl\n"
CIPHERS = "\nssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).set_ciphers(s)\n"
KEY = "from cryptography.hazmat.primitives.asymmetric import rsa\n"
JAVA = (
    "import java.security.*;\nclass A { int b = 2048; String k = %s;\n"
    "void f(int x) throws Exception {\n"
    'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n%s } }'
)


class InPlace(unittest.TestCase):
    def examine(self, path, code):
        entries, _, problem = crypto_scan.examine(path, code.encode())
        self.assertIsNone(problem)
        return entries

    def sizes(self, path, code):
        return [e["parameters"].get("key_bits") for e in self.examine(path, code)]

    def names(self, path, code):
        return sorted({e["algorithm"] for e in self.examine(path, code)})

    def test_the_old_size_is_never_reported(self):
        for start, operator, amount, size in (
            (2048, "-=", 1024, 1024),
            (512, "*=", 2, 1024),
            (512, "<<=", 1, 1024),
            (1024, "+=", 1024, 2048),
            (2048, "/=", 2, 1024),
            (2048, ">>=", 1, 1024),
            (5120, "%=", 4096, 1024),
            (3072, "&=", 1024, 1024),
            (1024, "|=", 2048, 3072),
            (3072, "^=", 2048, 1024),
            (2048, "-=", "x", None),
        ):
            for path, code in SIZES.items():
                with self.subTest(path=path, start=start, operator=operator):
                    found = self.sizes(path, code % (start, operator, amount))
                    self.assertIn(found, ([size], [None]))

    def test_a_size_that_can_be_worked_out_is_known(self):
        for path in ("a.py", "A.java"):
            for change in ((2048, "-=", 1024), (512, "*=", 2), (512, "<<=", 1)):
                with self.subTest(path=path, change=change):
                    self.assertEqual(self.sizes(path, SIZES[path] % change), [1024])

    def test_one_more_and_one_less(self):
        for path in ("a.mjs", "a.go", "A.java"):
            for sign in ("++", "--"):
                with self.subTest(path=path, sign=sign):
                    code = SIZES[path] % (2048, sign, "")
                    self.assertEqual(self.sizes(path, code), [None])
        for path, body in (
            ("a.mjs", 'const a = ["md5"]; for (let i = 0; i < 1; i++) h(a[i]);'),
            ("a.mjs", 'const a = ["md5"]; let i = 0; h(a[i++]);'),
        ):
            with self.subTest(body=body):
                code = 'import {createHash as h} from "node:crypto"; ' + body
                self.assertEqual(self.names(path, code), ["MD5"])

    def test_names_outside_fields_and_arguments(self):
        for path, code in (
            (
                "a.py",
                "bits = 2048\ndef f():\n global bits\n bits -= 1024\nf()\n"
                "rsa.generate_private_key(65537, bits)",
            ),
            (
                "a.py",
                "class K: bits = 2048\nK.bits -= 1024\n"
                "rsa.generate_private_key(65537, K.bits)",
            ),
            (
                "a.py",
                "d = {'bits': 2048}\nd['bits'] -= 1024\n"
                "rsa.generate_private_key(65537, d['bits'])",
            ),
            (
                "a.py",
                "def f(bits):\n bits -= 1024\n rsa.generate_private_key(65537, bits)\n"
                "f(2048)\nf(4096)",
            ),
            (
                "a.py",
                "bits = 2048\nif x: bits -= 1024\nrsa.generate_private_key(65537, bits)",
            ),
            ("A.java", JAVA % ('""', "this.b -= 1024; g.initialize(this.b);")),
            ("A.java", JAVA % ('""', "g.initialize(b); } void h() { b -= 1024;")),
            ("A.java", JAVA % ('""', "int c = 2048; g.initialize(c -= 1024);")),
        ):
            with self.subTest(path=path, code=code):
                code = KEY + code if path == "a.py" else code
                self.assertEqual(self.sizes(path, code), [1024])

    def test_text_that_grows(self):
        for name, code, expected in (
            ("hash", "k = 'md'\nk += '5'\nhashlib.new(k)", ["MD5"]),
            ("other hash", "k = 'sha'\nk += '512'\nhashlib.new(k)", ["SHA-2"]),
            ("unknown hash", "k = 'sha'\nk += x\nhashlib.new(k)", ["unknown"]),
            ("suite", "s = 'AES128-SHA'\ns += ':DES-CBC3-SHA'" + CIPHERS, None),
            ("list and unknown", "s = 'DES-CBC3-SHA'\ns += x" + CIPHERS, None),
        ):
            with self.subTest(name=name):
                found = self.names("a.py", PYTHON + code)
                if expected is None:
                    self.assertIn("3DES", found)
                else:
                    self.assertEqual(found, expected)
        code = JAVA % ('"MD"', 'this.k += "5"; MessageDigest.getInstance(this.k);')
        self.assertIn("MD5", self.names("A.java", code))

    def test_changes_follow_each_other(self):
        code = "bits = 2048\nbits -= 512\nbits -= 512\nrsa.generate_private_key(65537, bits)"
        self.assertEqual(self.sizes("a.py", KEY + code), [1024])
        code = (
            "class C:\n def __init__(self): self.b = 2048\n"
            " def one(self): self.b -= 512\n def two(self): self.b -= 512\n"
            " def make(self): rsa.generate_private_key(65537, self.b)\n"
            "c = C()\nc.one()\nc.two()\nc.make()"
        )
        self.assertEqual(self.sizes("a.py", KEY + code), [1024])

    def test_an_index_that_moves_in_a_loop_can_be_any_entry(self):
        script = (
            'import {createHash as h} from "node:crypto"; const a = ["sha256", "md5"];'
        )
        java = JAVA % ('""', 'String[] a = {"SHA-256", "MD5"}; int i = 0; %s')
        call = "MessageDigest.getInstance(a[i++]);"
        for path, code in (
            ("a.mjs", script + "let i = 0; while (i < a.length) h(a[i++]);"),
            ("a.mjs", script + "let i = 0; do { h(a[i++]); } while (i < 2);"),
            ("A.java", java % ("while (i < 2) " + call)),
            ("A.java", java % ("for (; i < 2; ) { " + call + " }")),
        ):
            with self.subTest(path=path, code=code):
                self.assertIn("unknown", self.names(path, code))
                self.assertNotIn("SHA-2", self.names(path, code))
        self.assertIn("SHA-2", self.names("a.mjs", script + "let i = 0; h(a[i++]);"))

    def test_a_changed_argument_belongs_to_its_own_call(self):
        made = "class P:\n def __init__(self, k, more=%s):\n  k %s more\n  self.k = k\n"
        for default, operator, one, two, expected in (
            ("''", "+=", "'md5'", "'sha256'", "SHA-2"),
            ("'5'", "+=", "'md'", "'sha', '256'", "SHA-2"),
            ("''", "+=", "'sha256'", "'md5'", "MD5"),
        ):
            code = made % (default, operator)
            code += f"a = P({one})\nb = P({two})\nhashlib.new(b.k)"
            with self.subTest(code=code):
                self.assertEqual(self.names("a.py", PYTHON + code), [expected])
        code = made % ("1024", "-=") + "a = P(2048)\nb = P(4096)\n"
        for name, size in (("a", 1024), ("b", 3072)):
            use = f"rsa.generate_private_key(65537, {name}.k)"
            with self.subTest(name=name):
                self.assertEqual(self.sizes("a.py", KEY + code + use), [size])
        calls = "".join("P('sha256', '')\n" for _ in range(40))
        code = made % ("''", "+=") + calls + "hashlib.new(P('md5').k)"
        self.assertEqual(self.names("a.py", PYTHON + code), ["MD5"])

    def test_many_counters_in_one_field_do_not_use_up_the_limit(self):
        methods = "".join(f" def m{n}(self): self.n += {n}\n" for n in range(1, 200))
        code = (
            "class C:\n def __init__(self):\n  self.n = 0\n  self.k = 'md5'\n"
            f"{methods} def make(self): hashlib.new(self.k)\nC().make()"
        )
        self.assertEqual(self.names("a.py", PYTHON + code), ["MD5"])

    def test_lists_and_flags_stay_and_the_right_side_is_read(self):
        for name, code, expected in (
            ("list", "a = ['md5']\na += x\nfor k in a: hashlib.new(k)", ["MD5"]),
            (
                "flags",
                "c = ssl.create_default_context()\n"
                "c.minimum_version = ssl.TLSVersion.TLSv1\nc.options |= ssl.OP_NO_TLSv1",
                ["TLS 1.0"],
            ),
            ("right side", "t = b''\nt += hashlib.sha1(b'').digest()", ["SHA-1"]),
            (
                "counter",
                "a = ['sha256', 'md5']\ni = 0\nwhile i < 2:\n hashlib.new(a[i])\n i += 1",
                ["MD5", "SHA-2"],
            ),
        ):
            with self.subTest(name=name):
                self.assertEqual(self.names("a.py", PYTHON + code), expected)


if __name__ == "__main__":
    unittest.main()
