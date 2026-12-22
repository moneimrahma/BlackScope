"""Values that change on their way: the weak one must not stand behind a stronger one.

Fictional code. Every case names what the report has to say.
"""

import unittest

from blackscope import crypto_scan

JAVA = (
    "import java.security.*;\nclass A { void f(boolean x) throws Exception {\n"
    'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n%s\n} }\n%s'
)
NODE = 'import {generateKeyPairSync as gen, createHash} from "node:crypto";\n%s'
PYTHON = (
    "import hashlib, ssl\n"
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "def gen(n): return rsa.generate_private_key(65537, n)\n%s"
)
GO = 'package a\nimport ("crypto/rand"; "crypto/rsa")\n%s'
SIZE = 'gen("rsa", {modulusLength: %s});'


class Values(unittest.TestCase):
    def sizes(self, path, code):
        """The key sizes that are reported. None stands for one that is not known."""
        entries, _, problem = crypto_scan.examine(path, code.encode())
        self.assertIsNone(problem)
        return [
            e["parameters"].get("key_bits") for e in entries if e["algorithm"] == "RSA"
        ]

    def check(self, path, cases, form="%s"):
        for name, code, expected in cases:
            with self.subTest(path=path, name=name):
                self.assertEqual(self.sizes(path, form % code), [expected])

    def test_a_counter_reaches_every_entry(self):
        self.check(
            "A.java",
            [("for", "for (int i = 0; i < 2; i++) g.initialize(s[i]);", 1024)],
            JAVA.replace("%s", "int[] s = {3072, 1024}; %s", 1).rpartition("%s")[0],
        )
        self.check(
            "a.mjs",
            [("for", f"for (let i = 0; i < 2; i++) {SIZE % 's[i]'}", 1024)],
            NODE % "const s = [3072, 1024]; %s",
        )
        loop = "s = [3072, 1024]\ni = 0\nwhile i < 2:\n    gen(s[i])\n    i += 1\n"
        self.check("a.py", [("while", loop, 1024)], PYTHON)
        loop = (
            "func f() { s := []int{3072, 1024}\n"
            "for i := 0; i < 2; i++ { rsa.GenerateKey(rand.Reader, s[i]) } }"
        )
        self.check("a.go", [("for", loop, 1024)], GO)

    def test_a_counter_names_every_algorithm(self):
        code = (
            'const s = ["sha256", "md5"]; for (let i = 0; i < 2; i++) createHash(s[i]);'
        )
        entries, _, _ = crypto_scan.examine("a.mjs", (NODE % code).encode())
        self.assertEqual(
            [e["note"] for e in entries], ["Chosen at run time from: SHA-2, MD5."]
        )

    def test_a_field_changed_through_its_class(self):
        kind = "class P { static int b = 2048; }"
        for change in ("P.b -= 1024;", "P.b--;"):
            code = JAVA % (f"{change} g.initialize(P.b);", kind)
            self.assertEqual(self.sizes("A.java", code), [None], change)
        code = "class P:\n    b = 2048\nP.b -= 1024\ngen(P.b)\n"
        self.assertEqual(self.sizes("a.py", PYTHON % code), [None])
        code = f"class P {{ static b = 2048 }}\nP.b -= 1024; {SIZE % 'P.b'}"
        self.assertEqual(self.sizes("a.mjs", NODE % code), [None])

    def test_a_constructor_that_changes_what_it_gets(self):
        for name, use, kind, expected in (
            ("field", "E.X.b", "int b; E(int c) { b = c; b -= 1024; }", None),
            ("set again", "E.X.b", "int b; E(int c) { b = c; b = 1024; }", None),
            ("argument", "E.X.b", "int b; E(int c) { c -= 1024; b = c; }", None),
            ("stored", "E.X.b", "int b; E(int c) { b = c; }", 2048),
        ):
            with self.subTest(name=name):
                code = JAVA % (f"g.initialize({use});", f"enum E {{ X(2048); {kind} }}")
                self.assertEqual(self.sizes("A.java", code), [expected])
        for name, body, expected in (
            ("changed", "b -= 1024;", None),
            ("set", "b = 1024;", 1024),
            ("checked", "if (b < 0) throw new Error();", 2048),
        ):
            with self.subTest(name=name):
                kind = f"record P(int b) {{ P {{ {body} }} }}"
                code = JAVA % ("g.initialize(new P(2048).b());", kind)
                self.assertEqual(self.sizes("A.java", code), [expected])

    def test_a_change_in_a_branch(self):
        self.check(
            "a.mjs",
            [("minus", f"let n = 2048; if (x) n -= 1024; {SIZE % 'n'}", 1024)],
            NODE,
        )
        code = "func f(x bool) { n := 2048; if x { n -= 1024 }\n%s }"
        code %= "rsa.GenerateKey(rand.Reader, n)"
        self.assertEqual(self.sizes("a.go", GO % code), [1024])
        code = "def f(x):\n    n = 1024\n    n /= 2\n    if x: n = 3072\n    gen(n)\n"
        self.assertEqual(self.sizes("a.py", PYTHON % code), [None])

    def test_what_a_function_sets_counts_wherever_it_is_written(self):
        use, change = f"function t() {{ {SIZE % 'c.bits'} }}", "c.bits = 1024"
        for first, second in (
            (use, f"function s() {{ {change} }}"),
            (f"function s() {{ {change} }}", use),
        ):
            code = f"const c = {{bits: 3072}};\nexport {first}\nexport {second}"
            self.assertEqual(self.sizes("a.mjs", NODE % code), [1024])
        deep = code.replace("{bits: 3072}", "{a: {bits: 3072}}").replace("c.b", "c.a.b")
        self.assertEqual(self.sizes("a.mjs", NODE % deep), [1024])
        strong = (
            code.replace("3072", "0").replace("1024", "3072").replace(" 0}", " 1024}")
        )
        self.assertEqual(self.sizes("a.mjs", NODE % strong), [1024])
        name = (
            'let k = 3072;\nexport function t() { gen("rsa", {modulusLength: k}); }\n'
        )
        name += "export function s() { k = 1024 }"
        self.assertEqual(self.sizes("a.mjs", NODE % name), [1024])
        table = (
            'c = {"b": 3072}\ndef t():\n    gen(c["b"])\ndef s():\n    c["b"] = 1024\n'
        )
        self.assertEqual(self.sizes("a.py", PYTHON % table), [1024])
        table = (
            'var c = map[string]int{"b": 3072}\n'
            'func f() { rsa.GenerateKey(rand.Reader, c["b"]) }\n'
            'func g() { c["b"] = 1024 }'
        )
        self.assertEqual(self.sizes("a.go", GO % table), [1024])

    def test_a_table_of_a_function_is_its_own(self):
        code = (
            f"function s(c) {{ c.bits = 1024 }}\n"
            f"export function t() {{ const c = {{bits: 3072}}; {SIZE % 'c.bits'} }}\n"
            "export function u() { const c = {bits: 3072}; s(c); }\n"
        )
        self.assertEqual(self.sizes("a.mjs", NODE % code), [3072])
        code = f"const c = {{bits: 1024}};\nc.bits = 3072;\n{SIZE % 'c.bits'}"
        self.assertEqual(self.sizes("a.mjs", NODE % code), [3072])

    def test_an_entry_of_a_list_is_replaced(self):
        code = "s = [3072]\ns[0] = 1024\ngen(s[0])\n"
        self.assertEqual(self.sizes("a.py", PYTHON % code), [1024])
        code = JAVA % ("int[] s = {3072}; s[0] = 1024; g.initialize(s[0]);", "")
        self.assertEqual(self.sizes("A.java", code), [1024])

    def test_what_is_added_to_a_list_counts(self):
        each = "for n in c: gen(n)\n"
        self.check(
            "a.py",
            [
                ("append", f"c = [3072]\nc.append(1024)\n{each}", 1024),
                ("extend", f"c = [3072]\nc.extend([1024])\n{each}", 1024),
                ("+=", f"c = [3072]\nc += [1024]\n{each}", 1024),
                ("insert", "c = [3072]\nc.insert(0, 1024)\ngen(c[0])\n", 1024),
                ("update", "c = {'n': 3072}\nc.update(n=1024)\ngen(c['n'])\n", 1024),
                ("last", "c = [1024]\nif x: c.append(3072)\ngen(c[-1])\n", 1024),
                ("stays", "c = [3072]\nc.append(1024)\ngen(c[0])\n", 3072),
                (
                    "in a function",
                    f"def add(to): to.append(1024)\nc = [3072]\nadd(c)\n{each}",
                    1024,
                ),
            ],
            PYTHON,
        )
        each = f"for (const n of c) {SIZE % 'n'}"
        self.check(
            "a.mjs",
            [
                ("push", f"const c = [3072]; c.push(1024); {each}", 1024),
                ("spread", f"const c = [3072]; c.push(...[1024]); {each}", 1024),
                ("splice", f"const c = [3072]; c.splice(0, 1, 1024); {each}", 1024),
                (
                    "first",
                    f"const c = []; if (x) c.push(3072); c.push(1024); {SIZE % 'c[0]'}",
                    1024,
                ),
            ],
            NODE,
        )
        made = "var c = new java.util.ArrayList<Integer>();"
        self.check(
            "A.java",
            [
                ("first", "if (x) c.add(3072); c.add(1024);", 1024),
                ("place", "c.add(3072); c.add(0, 1024);", 1024),
                ("set", "c.add(3072); c.set(0, 1024);", 1024),
                ("all", "c.addAll(java.util.List.of(1024, 3072));", 1024),
            ],
            JAVA % (f"{made} %s g.initialize(c.get(0));", ""),
        )

    def test_only_values_that_pass_the_conditions_count(self):
        body = "def f(kind, n):\n%s\nf('rsa', 3072)\nf('ec', 256)\n"
        self.check(
            "a.py",
            [
                ("if", body % "    if kind == 'rsa':\n        gen(n)", 3072),
                (
                    "else",
                    body % "    if kind == 'ec':\n        n\n    else: gen(n)",
                    3072,
                ),
                (
                    "return",
                    body % "    if kind == 'ec':\n        return\n    gen(n)",
                    3072,
                ),
                (
                    "match",
                    body % "    match kind:\n        case 'rsa': gen(n)\n"
                    "        case 'ec': pass",
                    3072,
                ),
                (
                    "raise",
                    "def f(n):\n    if n < 2048:\n        raise ValueError\n    gen(n)\n"
                    "f(3072)\nf(1024)\n",
                    3072,
                ),
                (
                    "weak",
                    body % "    if kind == 'rsa':\n        gen(n)" + "f('rsa', 1024)\n",
                    1024,
                ),
                (
                    "maybe",
                    "def f(n, x):\n    if n < 2048 and x:\n        raise ValueError\n"
                    "    gen(n)\nf(1024, g())\nf(3072, g())\n",
                    1024,
                ),
            ],
            PYTHON,
        )
        make = SIZE % "n"
        ends = '\nf("rsa", 3072); f("ec", 256);'
        self.check(
            "a.mjs",
            [
                ("if", f'if (kind === "rsa") {make}', 3072),
                (
                    "switch",
                    f'switch (kind) {{ case "ec": return; case "rsa": {make} }}',
                    3072,
                ),
                ("falls", f'switch (kind) {{ case "ec": n; case "rsa": {make} }}', 256),
            ],
            NODE % ("function f(kind, n) { %s }" + ends),
        )
        make = "rsa.GenerateKey(rand.Reader, n)"
        self.check(
            "a.go",
            [
                ("iota", f"if k == RSA {{ {make} }}", 3072),
                ("switch", f"switch k {{ case RSA: {make}\ncase EC: return }}", 3072),
                (
                    "falls",
                    f"switch k {{ case EC: fallthrough\ncase RSA: {make} }}",
                    256,
                ),
            ],
            GO % "type K int\nconst ( RSA K = iota\nEC )\nfunc f(k K, n int) { %s }\n"
            "func m() { f(RSA, 3072); f(EC, 256) }\n",
        )
        make = (
            'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(n);'
        )
        self.check(
            "A.java",
            [
                ("if", f"if (k == Kind.RSA) {{ {make} }}", 3072),
                (
                    "arrow",
                    f"switch (k) {{ case RSA -> {{ {make} }} default -> {{}} }}",
                    3072,
                ),
                ("falls", f"switch (k) {{ case EC: m(); case RSA: {make} }}", 256),
            ],
            "import java.security.*;\nenum Kind { RSA, EC }\nclass A {\n"
            "void f(Kind k, int n) throws Exception { %s }\n"
            "void m() throws Exception { f(Kind.RSA, 3072); f(Kind.EC, 256); } }\n",
        )

    def test_a_list_that_is_put_into_itself(self):
        code = "import hashlib\nhashlib.md5(b'a')\na = []\n"
        for i in range(40):
            code += f"def f{i}(l, n):\n    l.append(n)\n    f{(i + 1) % 40}(l, l)\n"
            code += f"    hashlib.new(l[0])\nf{i}(a, 'md5')\n"
        entries, _, problem = crypto_scan.examine("a.py", code.encode())
        self.assertIsNone(problem)
        self.assertIn(("MD5", 2), {(e["algorithm"], e["line"]) for e in entries})
        self.assertIn(("MD5", 7), {(e["algorithm"], e["line"]) for e in entries})

    def test_a_long_list_does_not_stop_the_file(self):
        more = "".join(f"c.append('name{n}')\n" for n in range(2000))
        self.check("a.py", [("long", f"c = []\n{more}gen(1024)\n", 1024)], PYTHON)


class Suites(unittest.TestCase):
    def names(self, code):
        code = PYTHON % (code + "\nc = ssl.create_default_context(); c.set_ciphers(n)")
        entries, _, _ = crypto_scan.examine("a.py", code.encode())
        return {e["algorithm"] for e in entries if e["line"] > 4}

    def test_a_list_that_is_made_longer_keeps_its_names(self):
        for code in (
            'n = "RC4" if old else "AESGCM"\nn += ":AES128-SHA"',
            'n = "AESGCM"\nn += ":RC4"\nn += ":AES128-SHA"',
        ):
            self.assertEqual(self.names(code), {"RC4", "RSA"}, code)

    def test_what_is_taken_out_for_good_is_not_reported(self):
        for text, expected in (
            ("AES128-SHA:!kRSA", set()),
            ("ECDHE-RSA-AES128-SHA:AES128-SHA:!kRSA", {"ECDH", "RSA"}),
            ("ECDHE-RSA-AES128-SHA:!aRSA", {"ECDH"}),
            # This one can come back later in the list.
            ("AES128-SHA:-kRSA", {"RSA"}),
            # Only suites with both are taken out.
            ("AES128-SHA:!kRSA+SHA", {"RSA"}),
            ("ECDHE-ARIA128-GCM-SHA256", {"ECDH", "RSA"}),
        ):
            self.assertEqual(self.names(f'n = "{text}"'), expected, text)


if __name__ == "__main__":
    unittest.main()
