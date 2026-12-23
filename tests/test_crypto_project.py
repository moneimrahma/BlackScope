"""Cryptography that is followed from file to file. All projects here are fictional."""

import json
import unittest
from unittest.mock import patch

from blackscope import code_scan, crypto_outline, crypto_project, crypto_scan
from tests.test_crypto_check import Code

RSA = "from cryptography.hazmat.primitives.asymmetric import rsa\n"
NODE = 'import { generateKeyPairSync } from "node:crypto";\n'
JAVA = "package app;\nimport java.security.*;\n"
SHORT = ("quantum-vulnerable", "outdated")
LONG = ("quantum-vulnerable",)


class Project(Code):
    def setUp(self):
        super().setUp()
        (self.code / "app.py").unlink()
        self.across = patch.object(crypto_outline, "ACROSS_FILES", True)
        self.across.start()
        self.addCleanup(patch.stopall)

    def found(self, files):
        """{(path, line): [(algorithm, size or curve, classes)]}, the same for check."""
        for path, text in files.items():
            self.write(path, text)
        self.result = crypto_scan.scan(self.code)
        both = code_scan.scan(self.code, jobs=2)
        self.assertEqual(self.result["entries"], both["entries"])
        self.assertEqual(self.result["hints"], both["hints"])
        self.assertEqual(self.result["alone"], both["alone"])
        found = {}
        for e in self.result["entries"]:
            size = e["parameters"].get("key_bits") or e["parameters"].get("curve")
            what = e["algorithm"], size, tuple(e["classes"])
            found.setdefault((e["path"], e["line"]), []).append(what)
        return found

    def test_each_file_is_followed_alone_unless_it_is_switched_on(self):
        self.across.stop()
        files = {
            "settings.py": "BITS = 1024\n",
            "keys.py": RSA
            + "from settings import BITS\nrsa.generate_private_key(65537, BITS)\n",
            "sizes.mjs": "export const bits = 1024;\n",
            "keys.mjs": NODE + 'import { bits } from "./sizes.mjs";\n'
            'generateKeyPairSync("rsa", { modulusLength: bits });\n',
        }
        with patch.object(crypto_project, "connect") as connect:
            found = self.found(files)
        connect.assert_not_called()
        self.assertEqual(
            found,
            {
                ("keys.py", 3): [("RSA", None, LONG)],
                ("keys.mjs", 3): [("RSA", None, LONG)],
            },
        )
        self.assertEqual(self.result["alone"], [])

    def test_python(self):
        files = {
            "app/__init__.py": "",
            "app/settings.py": "BITS = 1024\nNAME = 'md5'\nclass Keys:\n    size = 3072\n",
            "app/make.py": RSA
            + "def new(size): return rsa.generate_private_key(65537, size)\n",
            "app/hashing.py": "import hashlib\nfrom .settings import NAME\ndef h(d): return hashlib.new(NAME, d)\n",
            "app/main.py": "from .make import new\nfrom . import settings as s\nnew(s.BITS)\n",
        }
        self.assertEqual(
            self.found(files),
            {
                ("app/hashing.py", 3): [("MD5", None, ("outdated",))],
                ("app/make.py", 2): [("RSA", 1024, SHORT)],
            },
        )
        self.assertEqual(self.result["hints"], [])
        files["app/main.py"] = files["app/main.py"].replace("s.BITS", "s.Keys.size")
        found = self.found(files)
        self.assertEqual(found["app/make.py", 2], [("RSA", 3072, LONG)])

    def test_javascript_and_typescript(self):
        files = {
            "tsconfig.json": '{"compilerOptions": {"paths": {"@/*": ["./src/*"]}}}',
            "src/settings.ts": "export const settings = { bits: 1024 };\n",
            "src/keys.ts": NODE
            + "export function make(bits: number) {\n"
            + '  return generateKeyPairSync("rsa", { modulusLength: bits });\n}\n',
            "src/index.ts": 'export * from "./keys";\n',
            "src/use.ts": 'import { make } from "@/index";\n'
            'import { settings } from "./settings";\nmake(settings.bits);\n',
        }
        found = self.found(files)
        self.assertEqual(found, {("src/keys.ts", 3): [("RSA", 1024, SHORT)]})

    def test_a_field_that_another_file_sets(self):
        files = {
            "settings.mjs": "export const settings = { bits: 3072 };\n",
            "start.mjs": 'import { settings } from "./settings.mjs";\n'
            "export function start() { settings.bits = 1024; }\n",
            "keys.mjs": NODE + 'import { settings } from "./settings.mjs";\n'
            'generateKeyPairSync("rsa", { modulusLength: settings.bits });\n',
        }
        found = self.found(files)
        self.assertEqual(found, {("keys.mjs", 3): [("RSA", 1024, SHORT)]})

        files = {
            "settings.js": "const inner = { tls: { bits: 3072 } };\nmodule.exports = inner;\n",
            "start.js": 'const c = require("./settings");\n'
            "exports.go = () => { c.tls.bits = 1024; };\n",
            "keys.js": 'const crypto = require("crypto"), c = require("./settings");\n'
            'crypto.generateKeyPairSync("rsa", { modulusLength: c.tls.bits });\n',
        }
        found = self.found(files)
        self.assertEqual(found["keys.js", 2], [("RSA", 1024, SHORT)])

    def test_go_is_followed_inside_a_file_only(self):
        files = {
            "go.mod": "module fictional.example/app\n",
            "config/config.go": "package config\nconst Bits = 1024\n",
            "keys/keys.go": 'package keys\nimport ("crypto/rand"; "crypto/rsa")\n'
            "func New(bits int) (*rsa.PrivateKey, error) {\n"
            "return rsa.GenerateKey(rand.Reader, bits) }\n",
            "keys/more.go": 'package keys\nimport "fictional.example/app/config"\n'
            "func Usual() { New(config.Bits) }\n",
        }
        found = self.found(files)
        self.assertEqual(found, {("keys/keys.go", 4): [("RSA", None, LONG)]})
        self.assertEqual(self.result["alone"], [])

    def test_java(self):
        files = {
            "app/Kind.java": "package app;\nenum Kind { SMALL(1024), LARGE(3072);\n"
            "final int bits; Kind(int b) { bits = b; }\nint bits() { return bits; } }\n",
            "app/Maker.java": JAVA
            + "class Maker { static KeyPair make(int bits) throws Exception {\n"
            + 'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n'
            + "g.initialize(bits); return g.generateKeyPair(); } }\n",
            "app/Main.java": "package app;\nclass Main { void f() throws Exception {\n"
            "Maker.make(Kind.%s.bits()); } }\n",
        }
        for kind, expected in (("SMALL", (1024, SHORT)), ("LARGE", (3072, LONG))):
            changed = files | {"app/Main.java": files["app/Main.java"] % kind}
            found = self.found(changed)
            self.assertEqual(found, {("app/Maker.java", 4): [("RSA", *expected)]})

    def test_an_enum_whose_constants_answer_differently(self):
        """What a method returns for one constant is not said of another one."""
        files = {
            "app/Kind.java": "package app;\nenum Kind {\n"
            "EC { @Override boolean ec() { return true; } }, RSA { };\n"
            "boolean ec() { return false; }\n"
            'String label() { return ec() ? "EC" : "RSA"; } }\n',
            "app/Maker.java": JAVA
            + "class Maker { static void make(String name) throws Exception {\n"
            + "KeyPairGenerator.getInstance(name); } }\n",
            "app/Main.java": "package app;\nclass Main { void f() throws Exception {\n"
            "Maker.make(Kind.RSA.label()); } }\n",
        }
        found = self.found(files)
        self.assertEqual(
            found, {("app/Maker.java", 4): [("unknown", None, ("unknown",))]}
        )
        note = self.result["entries"][0]["note"]
        self.assertEqual(note, "Chosen at run time from: EC, RSA.")

    def test_a_caller_with_an_unknown_value_is_not_hidden(self):
        files = {
            "make.py": RSA
            + "def new(size): return rsa.generate_private_key(65537, size)\n",
            "one.py": "from make import new\nnew(3072)\n",
            "two.py": "import sys\nfrom make import new\nnew(int(sys.argv[1]))\n",
        }
        found = self.found(files)
        self.assertEqual(found, {("make.py", 2): [("RSA", None, LONG)]})

    def test_a_caller_that_gives_the_function_another_name_counts(self):
        python = RSA + "def new(size): return rsa.generate_private_key(65537, size)\n"
        found = self.found(
            {
                "a/make.py": python,
                "a/large.py": "from a.make import new\nnew(3072)\n",
                "a/small.py": "from a.make import new as small\nsmall(1024)\n",
                "b/__init__.py": "from .make import new as made\n",
                "b/make.py": python,
                "b/large.py": "from b.make import new\nnew(3072)\n",
                "b/small.py": "from b import made\nmade(1024)\n",
                "c/make.mjs": NODE + "export default function (modulusLength) {\n"
                'return generateKeyPairSync("rsa", { modulusLength });\n}\n',
                "c/large.mjs": 'import make from "./make.mjs";\nmake(3072);\n',
                "c/small.mjs": 'import little from "./make.mjs";\nlittle(1024);\n',
                "app/Keys.java": JAVA + "class Keys {\nstatic KeyPair make(int size)"
                " throws Exception {\n"
                'var made = KeyPairGenerator.getInstance("RSA");\n'
                "made.initialize(size);\nreturn made.generateKeyPair();\n}\n}\n",
                "app/Large.java": JAVA
                + "class Large { Object k = Keys.make(3072); }\n",
                "app/Small.java": JAVA + "import static app.Keys.make;\n"
                "class Small { Object f() throws Exception { return make(1024); } }\n",
            }
        )
        self.assertEqual(
            found,
            {
                ("a/make.py", 2): [("RSA", 1024, SHORT)],
                ("b/make.py", 2): [("RSA", 1024, SHORT)],
                ("c/make.mjs", 3): [("RSA", 1024, SHORT)],
                ("app/Keys.java", 5): [("RSA", 1024, SHORT)],
            },
        )

    def test_a_file_that_hands_the_function_on_under_another_name(self):
        script = NODE + "export function make(modulusLength) {\n"
        script += 'return generateKeyPairSync("rsa", { modulusLength });\n}\n'
        python = RSA + "def new(size): return rsa.generate_private_key(65537, size)\n"
        found = self.found(
            {
                "a/make.mjs": script,
                "a/large.mjs": 'import { make } from "./make.mjs";\nmake(3072);\n',
                "a/on.mjs": 'import { make } from "./make.mjs";\n'
                "export { make as key };\n",
                "a/small.mjs": 'import { key } from "./on.mjs";\nkey(1024);\n',
                "b/make.py": python,
                "b/large.py": "from b.make import new\nnew(3072)\n",
                "b/on.py": 'from b.make import new\nKINDS = {"rsa": new}\n',
                "b/small.py": 'from b.on import KINDS\nKINDS["rsa"](1024)\n',
            }
        )
        self.assertEqual(
            found,
            {
                ("a/make.mjs", 3): [("RSA", 1024, SHORT)],
                ("b/make.py", 2): [("RSA", 1024, SHORT)],
            },
        )

    def test_zero_and_empty_text_stand_for_the_usual_value(self):
        found = self.found(
            {
                "keys.go": 'package keys\nimport ("crypto/rand"; "crypto/rsa")\n'
                "func New(bits int) {\nif bits == 0 { bits = 3072 }\n"
                "rsa.GenerateKey(rand.Reader, bits)\n}\n"
                "func Bare(bits int) { rsa.GenerateKey(rand.Reader, bits) }\n"
                "func All() {\nNew(0)\nBare(0)\n}\n",
                "name.py": "import hashlib\ndef digest(name):\n"
                '    if not name:\n        name = "sha256"\n    hashlib.new(name)\n',
                "call.py": 'from name import digest\ndigest("")\n',
            }
        )
        self.assertEqual(
            found,
            {
                ("keys.go", 5): [("RSA", 3072, LONG)],
                ("keys.go", 7): [("RSA", None, LONG)],
                ("name.py", 5): [("SHA-2", None, ())],
            },
        )

    def test_a_size_of_another_kind_of_key_does_not_count(self):
        found = self.found(
            {
                "keys.py": RSA + "def new(kind, size):\n    if kind == 'rsa':\n"
                "        return rsa.generate_private_key(65537, size)\n",
                "use.py": "from keys import new\nnew('rsa', 3072)\nnew('ec', 256)\n",
                "make.mjs": NODE + "export function make(kind, modulusLength) {\n"
                'if (kind === "rsa") generateKeyPairSync("rsa", { modulusLength });\n}\n',
                "call.mjs": 'import { make } from "./make.mjs";\n'
                'make("rsa", 3072);\nmake("ec", 256);\n',
                "app/Kind.java": "package app;\nenum Kind { RSA, CURVE }\n",
                "app/Keys.java": JAVA
                + "class Keys { static void make(Kind kind, int bits) throws Exception {\n"
                "if (kind == Kind.RSA) {\n"
                'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n'
                "g.initialize(bits); } } }\n",
                "app/Use.java": "package app;\nclass Use { void f() throws Exception {\n"
                "Keys.make(Kind.RSA, 3072);\nKeys.make(Kind.CURVE, 256); } }\n",
            }
        )
        self.assertEqual(
            found,
            {
                ("keys.py", 4): [("RSA", 3072, LONG)],
                ("make.mjs", 3): [("RSA", 3072, LONG)],
                ("app/Keys.java", 5): [("RSA", 3072, LONG)],
            },
        )

    def test_a_key_that_comes_back_through_another_file_hides_no_use(self):
        found = self.found(
            {
                "keys.ts": 'import { generateKeyPairSync, publicEncrypt } from "crypto";\n'
                'export const pair = () => generateKeyPairSync("rsa", {\n'
                "modulusLength: 2048 });\n"
                "export const wrap = (text: Buffer, open: string) =>\n"
                "publicEncrypt({ key: open }, text);\n",
                "keys.test.ts": 'import { pair, wrap } from "./keys";\n'
                "const { publicKey } = pair();\nwrap(text, publicKey);\n",
            }
        )
        self.assertEqual(
            found,
            {
                ("keys.ts", 2): [("RSA", 2048, LONG)],
                ("keys.ts", 5): [("RSA", None, LONG)],
            },
        )

    def test_a_token_signed_with_a_key_of_another_file_stays(self):
        sign = "new CompactSign(text).setProtectedHeader(%s).sign(key);\n"
        found = self.found(
            {
                "keys.ts": 'import { generateKeyPair } from "jose";\n'
                "export async function pair() {\n"
                'return await generateKeyPair("RS256", { modulusLength: 3072 });\n}\n',
                "sign.ts": 'import { CompactSign } from "jose";\n'
                "export function answer(text, { key }) {\nreturn "
                + sign % '{ alg: "RS256" }'
                + "}\nexport function other(text, key, header) {\nreturn "
                + sign % "header"
                + "}\n",
                "use.ts": 'import { answer, other } from "./sign";\n'
                'import { pair } from "./keys";\nconst made = await pair();\n'
                'answer("a", { key: made.privateKey });\n'
                'other("a", made.privateKey, read());\n',
            }
        )
        self.assertEqual(
            found,
            {
                ("keys.ts", 3): [("RSA", 3072, LONG)],
                ("sign.ts", 3): [("RSA", None, LONG)],
                ("sign.ts", 6): [("RSA", None, LONG)],
            },
        )

    def test_a_signature_with_a_key_of_another_file_keeps_its_weak_hash(self):
        found = self.found(
            {
                "keys.js": NODE + "export const pair = "
                'generateKeyPairSync("rsa", { modulusLength: 3072 });\n',
                "use.js": 'import { createSign, createVerify } from "node:crypto";\n'
                'import { pair } from "./keys.js";\nexport const mark = (data) =>\n'
                'createSign("RSA-SHA1").update(data).sign(pair.privateKey);\n'
                "export const look = (data, given) =>\n"
                'createVerify("SHA1").update(data).verify(pair.publicKey, given);\n',
            }
        )
        self.assertEqual(
            found,
            {
                ("keys.js", 2): [("RSA", 3072, LONG)],
                ("use.js", 4): [("RSA", None, SHORT)],
                ("use.js", 6): [("RSA", None, SHORT)],
            },
        )

    def test_a_key_that_is_only_handed_out_is_reported_once(self):
        found = self.found(
            {
                "size.mjs": "export const bits = 2048;\n",
                "keys.mjs": 'import { generateKeyPairSync, publicEncrypt } from "crypto";\n'
                'import { bits } from "./size.mjs";\nimport { save } from "./store.mjs";\n'
                'const pair = generateKeyPairSync("rsa", { modulusLength: bits });\n'
                "save(pair.publicKey);\npublicEncrypt(pair.publicKey, text);\n",
                "store.mjs": 'import { publicEncrypt } from "crypto";\n'
                'export function save(key) { publicEncrypt(key, "a"); }\n',
            }
        )
        self.assertEqual(
            found,
            {
                ("keys.mjs", 4): [("RSA", 2048, LONG)],
                ("store.mjs", 2): [("RSA", None, LONG)],
            },
        )

    def test_a_setting_stays_after_a_function_of_another_file_was_followed(self):
        found = self.found(
            {
                "a.mjs": 'import { createHash } from "node:crypto";\n'
                "export function digest(name, text) {\n"
                "return createHash(name).update(text).digest();\n}\n",
                "b.mjs": 'import tls from "node:tls";\n'
                'import { digest } from "./a.mjs";\n'
                'export const settings = { minVersion: "TLSv1" };\n'
                'export const same = digest("sha256", "x");\n',
            }
        )
        self.assertIn(("TLS 1.0", None, ("outdated",)), found["b.mjs", 3])

    def test_only_so_many_hints_are_kept_and_all_are_counted(self):
        files = {
            f"m{n}.py": 'import hashlib\nONE = "md5"\nTWO = "sha1"\n' for n in range(4)
        }
        self.found(files)
        every = self.result["hints"]
        self.assertEqual((len(every), self.result["hint_count"]), (12, 12))
        with patch.object(crypto_scan, "MAX_HINTS", 3):
            self.found(files)
            both = code_scan.scan(self.code, jobs=2)
        self.assertEqual(self.result["hints"], every[:3])
        self.assertEqual((self.result["hint_count"], both["hint_count"]), (12, 12))
        with patch.object(crypto_scan, "MAX_HINTS", 3):
            hints = crypto_scan.Hints()
            for path, some in (("a", [1, 2]), ("b", [3, 4]), ("a", [5]), ("c", [6])):
                hints.set(path, some)
        self.assertEqual((hints.all(), hints.count()), ([5, 3, 6], 4))

    def test_a_key_from_a_test_does_not_hide_what_the_program_does(self):
        files = {
            "seal.py": "from Crypto.Cipher import PKCS1_OAEP\n"
            "def seal(key, data): return PKCS1_OAEP.new(key).encrypt(data)\n",
            "tests/test_seal.py": "from Crypto.PublicKey import RSA\n"
            "from seal import seal\nseal(RSA.generate(3072), b'')\n",
        }
        found = self.found(files)
        self.assertEqual(found["seal.py", 2], [("RSA", None, LONG)])
        self.assertEqual(found["tests/test_seal.py", 3], [("RSA", 3072, LONG)])

    def test_files_that_are_not_part_of_the_project_are_never_read(self):
        outside = self.home / "outside.py"
        outside.write_text("BITS = 1024\n")
        (self.code / "linked.py").symlink_to(outside)
        files = {
            "keys.py": RSA
            + "from linked import BITS\nfrom ..outside import BITS as B\n"
            "rsa.generate_private_key(65537, BITS)\nrsa.generate_private_key(65537, B)\n"
        }
        found = self.found(files)
        self.assertEqual(
            found,
            {
                ("keys.py", 4): [("RSA", None, LONG)],
                ("keys.py", 5): [("RSA", None, LONG)],
            },
        )

    def test_files_that_import_each_other_come_to_an_end(self):
        files = {
            f"m{n}.py": RSA + f"from m{(n + 1) % 4} import f as g, B as C\nB = C\n"
            f"def f(n): g(n); g(B); rsa.generate_private_key(65537, n)\n"
            for n in range(4)
        }
        files["m0.py"] += "f(1024)\n"
        found = self.found(files)
        self.assertEqual(
            {k: v[0][0] for k, v in found.items()},
            {(f"m{n}.py", 4): "RSA" for n in range(4)},
        )
        self.assertEqual(self.result["alone"], [])

    def test_too_little_time_is_said(self):
        files = {
            "make.py": RSA
            + "def new(size): return rsa.generate_private_key(65537, size)\n",
            "use.py": "from make import new\nnew(1024)\n",
        }
        with patch.object(crypto_project, "MAX_SECONDS", -1):
            found = self.found(files)
            self.assertEqual(found, {("make.py", 2): [("RSA", None, LONG)]})
            self.assertEqual(self.result["alone"], ["make.py", "use.py"])
            for command in (("crypto", "scan"), ("check",)):
                report = self.scan(command=command)
                said = [t for t in report["limits"] if "2 files belong" in t]
                self.assertEqual(len(said), 1, json.dumps(report["limits"]))
        self.assertEqual(self.found(files), {("make.py", 2): [("RSA", 1024, SHORT)]})

    def test_a_reader_that_fails_leaves_what_each_file_shows(self):
        files = {
            "make.py": RSA
            + "def new(size): return rsa.generate_private_key(65537, size)\n",
            "use.py": "from make import new\nnew(1024)\n",
        }
        for name in ("_project", "follow"):
            with patch.object(crypto_project, name, side_effect=ValueError):
                found = self.found(files)
            self.assertEqual(found, {("make.py", 2): [("RSA", None, LONG)]})
            self.assertIn("make.py", self.result["alone"])


if __name__ == "__main__":
    unittest.main()
