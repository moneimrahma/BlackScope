"""A function sets a variable outside itself. Fictional code in every language."""

import unittest

from blackscope import crypto_scan

PYTHON = "import hashlib\nK = '%s'\n%s\nhashlib.new(K)\n"
INNER = "import hashlib\nK = '%s'\ndef f(s):\n%s\n hashlib.new(K)\nf(0)\n"
SCRIPT = 'import {createHash} from "node:crypto";\nlet k = "%s";\n%s\ncreateHash(k);\n'
SCRIPT_INNER = (
    'import {createHash} from "node:crypto";\nlet k = "%s";\n'
    "function f(s) { %s\ncreateHash(k); }\nf(0);\n"
)
GO = (
    'package a\nimport ("crypto/rand"; "crypto/rsa"; "os")\nvar bits = %s\n%s\n'
    "func main() { %s\nrsa.GenerateKey(rand.Reader, bits) }\n"
)
JAVA = (
    'import java.security.*;\nclass A { static String k = "%s";\n%s\n'
    "void f(boolean s) throws Exception { %s\nMessageDigest.getInstance(k); } }\n"
)
IF = 'if os.Getenv("STRONG") != "" { bits = 3072 }'
BOTH = ["MD5", "SHA-2"]


class Outside(unittest.TestCase):
    def check(self, path, cases):
        for name, code, expected in cases:
            with self.subTest(path=path, name=name):
                entries, _, problem = crypto_scan.examine(path, code.encode())
                found = {
                    e["parameters"].get("key_bits") or e["algorithm"] for e in entries
                }
                self.assertEqual(sorted(found), expected)
                self.assertIsNone(problem)

    def test_a_path_that_does_not_set_it_keeps_the_value_from_before(self):
        self.check(
            "a.py",
            (
                ("if", INNER % ("md5", " global K\n if s: K = 'sha256'"), BOTH),
                (
                    "declared in a loop",
                    INNER % ("md5", " for n in s:\n  global K\n  K = 'sha256'"),
                    BOTH,
                ),
                (
                    "nonlocal",
                    "import hashlib\ndef o(s):\n K = 'md5'\n def f():\n  nonlocal K\n"
                    "  if s: K = 'sha256'\n  hashlib.new(K)\n f()\no(0)\n",
                    BOTH,
                ),
                (
                    "an attribute of a class",
                    INNER % ("md5", " global K\n class C:\n  K = 'sha256'"),
                    ["MD5"],
                ),
                (
                    "every path sets it",
                    INNER
                    % ("md5", " global K\n if s: K = 'sha256'\n else: K = 'sha3_256'"),
                    ["SHA-2", "SHA-3"],
                ),
                (
                    "a local name",
                    INNER % ("md5", " K = 'sha3_256'\n if s: K = 'sha256'"),
                    ["SHA-2", "SHA-3"],
                ),
            ),
        )
        self.check(
            "a.mjs",
            (
                ("if", SCRIPT_INNER % ("md5", 'if (s) { k = "sha256"; }'), BOTH),
                (
                    "switch",
                    SCRIPT_INNER
                    % ("md5", 'switch (s) { case 1: k = "sha256"; break; }'),
                    BOTH,
                ),
                (
                    "a local name in a loop",
                    SCRIPT_INNER % ("md5", 'for (const x of s) { var k = "sha256"; }'),
                    ["SHA-2"],
                ),
            ),
        )
        self.check(
            "a.go",
            (
                ("if", GO % (1024, "", IF), [1024]),
                ("else", GO % (1024, "", IF + " else { bits = 4096 }"), [3072]),
                ("a local name", GO % (1024, "", "bits := 4096; " + IF), [3072]),
            ),
        )
        self.check(
            "A.java", (("if", JAVA % ("MD5", "", 'if (s) k = "SHA-256";'), BOTH),)
        )

    def test_a_called_function_sets_it_in_a_loop(self):
        self.check(
            "a.py",
            (
                (
                    "while",
                    PYTHON
                    % (
                        "sha256",
                        "def c(n):\n global K\n while K != n: K = n\nc('md5')",
                    ),
                    BOTH,
                ),
                (
                    "declared in the loop",
                    "import hashlib\ndef o():\n K = 'sha256'\n def c(n):\n"
                    "  while x():\n   nonlocal K\n   K = n\n c('md5')\n"
                    " hashlib.new(K)\no()\n",
                    BOTH,
                ),
            ),
        )
        self.check(
            "a.mjs",
            (
                (
                    "while",
                    SCRIPT
                    % (
                        "sha256",
                        'function c(n) { while (k !== n) { k = n; } }\nc("md5");',
                    ),
                    BOTH,
                ),
                (
                    "for",
                    SCRIPT
                    % (
                        "sha256",
                        "function c(ns) { for (const n of ns) { k = n; } }\n"
                        'c(["md5"]);',
                    ),
                    BOTH,
                ),
            ),
        )
        loop = "func c(n int) { for bits != n { bits = n } }"
        self.check("a.go", (("for", GO % (3072, loop, "c(1024)"), [1024]),))
        loop = "void c(String n) { while (k != n) k = n; }"
        self.check("A.java", (("while", JAVA % ("SHA-256", loop, 'c("MD5");'), BOTH),))

    def test_a_call_sets_the_variable_that_the_function_means(self):
        setter = "function c(x) { k = x; }\n"
        shadow = (
            'function o() { let k = "sha3-256"; function on() { c("md5"); } on(); %s }'
            "\no();"
        )
        script = 'import {createHash} from "node:crypto";\nlet k = "sha256";\n' + setter
        self.check(
            "a.mjs",
            (
                ("call", SCRIPT % ("sha256", setter + 'c("md5");'), BOTH),
                ("read there", script + shadow % "createHash(k);", ["SHA-3"]),
                ("read outside", script + shadow % "" + "\ncreateHash(k);", BOTH),
            ),
        )
        for name, inner in (
            ("before", 'const g = () => { k = "sha512"; }; g(); k = "md5";'),
            (
                "in try",
                "try { const g = () => { k = k; }; g(); } finally {} k = 'md5';",
            ),
            ("inside", 'k = "sha512"; const g = () => { k = "md5"; }; g();'),
        ):
            code = script + f"f(); use();\nfunction f() {{ {inner} }}\n"
            code += "function use() { createHash(k); }"
            self.check("a.mjs", ((name, code, BOTH),))
        inner = "bits := 3072; c := func(n int) { bits = n }; c(1024)"
        self.check("a.go", (("inner function", GO % (4096, "", inner), [1024]),))


if __name__ == "__main__":
    unittest.main()
