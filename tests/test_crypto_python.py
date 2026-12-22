"""The code scan on fictional Python files."""

import textwrap
import time
import unittest

from blackscope import crypto_catalog, crypto_scan


def scan(code, path="src/app.py"):
    entries, hints, problem = crypto_scan.examine(path, textwrap.dedent(code).encode())
    found = [
        (e["line"], e["algorithm"], e["classes"], e["purpose"])
        for e in entries
        if e["classes"]
    ]
    return found, entries, hints, problem


class EndToEnd(unittest.TestCase):
    def test_one_call_is_found_and_text_is_not(self):
        found, entries, hints, problem = scan(
            """
            import hashlib
            # hashlib.sha1(b"in a comment")
            TEXT = "hashlib.sha1(b'in a string')"
            print(hashlib.md5(b"fictional").hexdigest())
            """
        )
        self.assertEqual(found, [(5, "MD5", ["outdated"], "unknown")])
        self.assertEqual((entries[0]["api"], entries[0]["column"]), ("hashlib.md5", 7))
        self.assertEqual((hints, problem), ([], None))

    def test_an_import_alone_is_a_hint(self):
        _, entries, hints, _ = scan("import paramiko\n")
        self.assertEqual(entries, [])
        self.assertEqual(
            [(h["name"], h["kind"]) for h in hints], [("paramiko", "import")]
        )


PYCA = """
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
"""


class Rulings(unittest.TestCase):
    """Contract 1.4, one case for each ruling that Python can show."""

    def found(self, code):
        return [entry[1:] for entry in scan(code)[0]]

    def places(self, code):
        return [entry[:2] for entry in scan(code)[0]]

    def test_1_hmac_is_no_finding_with_any_hash(self):
        found, entries, _, _ = scan(
            """
            import hashlib, hmac
            hmac.new(b"k", b"m", hashlib.sha1)
            hmac.new(b"k", b"m", "md5")
            hmac.new(b"k", b"m", "sha256")
            """
        )
        self.assertEqual(found, [])
        self.assertEqual([e["algorithm"] for e in entries], ["HMAC"] * 3)
        self.assertEqual(
            ["SHA-2" in (e["note"] or "") for e in entries], [True, True, False]
        )

    def test_2_only_a_setting_marks_a_hash(self):
        found, entries, _, _ = scan(
            """
            import hashlib
            cache_key = hashlib.md5(b"x")  # not for security
            hashlib.md5(b"x", usedforsecurity=False)
            """
        )
        self.assertEqual(found, [(3, "MD5", ["outdated"], "unknown")])
        self.assertIn("may not mean", entries[0]["note"])

    def test_3_a_fallback_is_its_own_item(self):
        _, entries, _, _ = scan(
            """
            import ssl
            ctx = ssl.create_default_context()
            ctx.set_groups("X25519MLKEM768:X25519")
            """
        )
        self.assertEqual(
            [(e["algorithm"], e["classes"]) for e in entries],
            [("X25519", ["quantum-vulnerable"]), ("X25519MLKEM768", ["post-quantum"])],
        )
        self.assertIn("fallback", entries[0]["note"])

    def test_4_parts_combined_by_hand_say_so(self):
        _, entries, _, _ = scan(
            PYCA
            + """
from cryptography.hazmat.primitives.asymmetric import mlkem
a = x25519.X25519PrivateKey.generate().exchange(peer)
b, c = mlkem.MLKEM768PublicKey.from_public_bytes(d).encapsulate()
key = a + b
"""
        )
        self.assertEqual([e["algorithm"] for e in entries], ["X25519", "ML-KEM"])
        self.assertEqual(entries[0]["classes"], ["quantum-vulnerable"])
        self.assertIn("ML-KEM", entries[0]["note"])

    def test_6_a_default_is_a_hint(self):
        found, entries, hints, _ = scan(
            """
            import ssl
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            old = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
            """
        )
        self.assertEqual(
            found, [(5, "TLS 1.0", ["outdated"], "key-exchange-or-encryption")]
        )
        self.assertEqual(
            [(h["line"], h["kind"]) for h in hints],
            [(3, "library-default"), (4, "library-default")],
        )

    def test_7_named_suites_are_resolved(self):
        for suite, expected in (
            ("AES256-GCM-SHA384", [("RSA", "key-exchange-or-encryption")]),
            (
                "ECDHE-RSA-AES256-GCM-SHA384",
                [("ECDH", "key-exchange-or-encryption"), ("RSA", "signature")],
            ),
            ("TLS_AES_256_GCM_SHA384", []),
            ("HIGH:!aNULL", []),
        ):
            found = self.found(
                f"import ssl\nssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).set_ciphers({suite!r})\n"
            )
            self.assertEqual([(a, p) for a, _, p in found], expected, suite)

    def test_8_a_loaded_key_is_a_hint_until_it_is_used(self):
        load = PYCA + "key = serialization.load_pem_private_key(data, None)\n"
        found, _, hints, _ = scan(load)
        self.assertEqual(found, [])
        self.assertIn("loaded-key", [h["kind"] for h in hints])
        self.assertEqual(
            self.found(load + "key.sign(b'x')\n"),
            [("unknown", ["unknown"], "signature")],
        )
        self.assertEqual(
            self.found(load + "key.sign(b'x', padding.PKCS1v15(), hashes.SHA256())\n"),
            [("RSA", ["quantum-vulnerable"], "signature")],
        )

    def test_9_one_item_where_the_algorithm_is_decided(self):
        self.assertEqual(
            self.places(
                PYCA
                + """
key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
key.sign(b"x", padding.PKCS1v15(), hashes.SHA256())
key.public_key().verify(s, b"x", padding.PKCS1v15(), hashes.SHA256())
curve = ec.generate_private_key(ec.SECP256R1())
curve.exchange(ec.ECDH(), peer)
"""
            ),
            [(6, "RSA"), (9, "ECDH")],
        )

    def test_9_a_wrapper_is_reported_at_the_call_that_names(self):
        self.assertEqual(
            self.places(
                """
                import hashlib
                def outer(name, data):
                    return digest(name, data)
                def digest(name, data):
                    return hashlib.new(name, data)
                def fixed(data):
                    return hashlib.md5(data)
                digest("md5", "text")
                outer("sha1", "text")
                fixed("one")
                fixed("two")
                """
            ),
            [(8, "MD5"), (9, "MD5"), (10, "SHA-1")],
        )

    def test_9_wrappers_in_any_order(self):
        code = "import hashlib\ndef w0(name): return hashlib.new(name)\n"
        for number in range(1, 4):
            code += f"def w{number}(name): return w{number - 1}(name)\n"
        self.assertEqual(self.places(code + "w3('sha1')\n"), [(6, "SHA-1")])

    def test_9_a_function_that_is_passed_on(self):
        self.assertEqual(
            self.places(
                """
                import hashlib
                def run(function, data):
                    return function(data)
                run(hashlib.md5, b"")
                """
            ),
            [(5, "MD5")],
        )

    def test_10_a_table_gives_one_unknown_item(self):
        for table in ('{"a": "md5", "b": "sha256"}', '["md5", "sha256"]'):
            found, entries, hints, _ = scan(
                f"import hashlib\nT = {table}\nhashlib.new(T[x])\n"
            )
            self.assertEqual(found, [(3, "unknown", ["unknown"], "unknown")])
            self.assertIn("MD5, SHA-2", entries[0]["note"])
            self.assertEqual(hints, [])
        found, _, hints, _ = scan(
            "import hashlib\nT = {'a': hashlib.md5, 'b': 'sha1'}\nhashlib.sha256()\n"
        )
        self.assertEqual(found, [])
        self.assertEqual(
            [(h["name"], h["kind"]) for h in hints],
            [("MD5", "unused-name"), ("SHA-1", "unused-name")],
        )

    def test_11_the_openssl_program_is_a_hint(self):
        found, _, hints, _ = scan(
            """
            import os, subprocess
            subprocess.run(["openssl", "genrsa", "1024"])
            os.system("openssl dgst -md5 file")
            subprocess.run(["ls", "openssl"])
            """
        )
        self.assertEqual(found, [])
        self.assertEqual(
            [(h["line"], h["kind"]) for h in hints],
            [(3, "openssl-program"), (4, "openssl-program")],
        )

    def test_10_a_table_of_modules_gives_one_unknown_item(self):
        found, entries, _, _ = scan(
            """
            from Crypto.Hash import MD5, SHA256
            T = {"a": MD5, "b": SHA256}
            T[x].new(b"")
            """
        )
        self.assertEqual(found, [(4, "unknown", ["unknown"], "unknown")])
        self.assertIn("MD5, SHA-2", entries[0]["note"])
        self.assertEqual(entries[0]["api"], "Crypto.Hash")

    def test_a_key_of_a_hybrid_that_is_also_used_alone(self):
        lines = [
            "hpke.MLKEM768X25519PrivateKey(other, part)",
            "part.exchange(peer)",
        ]
        start = PYCA + (
            "from cryptography.hazmat.primitives import hpke\n"
            "part = x25519.X25519PrivateKey.generate()\n"
        )
        for order in (lines, lines[::-1]):
            found = self.found(start + "\n".join(order))
            self.assertEqual([a for a, _, _ in found], ["X25519", "ML-KEM hybrid"])

    def test_other_spellings_of_a_name_are_read(self):
        wide = "".join(chr(ord(c) + 0xFEE0) for c in "hashlib")
        self.assertEqual(self.places(f"import {wide} as h\nh.md5()\n"), [(2, "MD5")])
        text = "# coding: utf-7\nimport +AGgAYQBzAGgAbABpAGI- as h\nh.md5()\n"
        self.assertEqual(self.places(text), [(3, "MD5")])

    def test_a_used_field_is_no_hint(self):
        found, _, hints, _ = scan(
            """
            import hashlib
            class Box:
                def __init__(self):
                    self.name = "md5"
                def run(self):
                    return hashlib.new(self.name)
            """
        )
        self.assertEqual((found[0][:2], hints), ((7, "MD5"), []))

    def test_names_of_ciphers(self):
        for text, expected in (
            ("des-ede3-cbc", "3DES"),
            ("des_ede", "3DES"),
            ("DESede/CBC/PKCS5Padding", "3DES"),
            ("des-cbc", "DES"),
            ("aes-128-gcm", "AES"),
            ("design", None),
        ):
            self.assertEqual(crypto_catalog.cipher(text), expected, text)

    def test_a_named_hybrid_covers_its_parts(self):
        self.assertEqual(
            self.found(
                PYCA
                + """
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import mlkem
part = x25519.X25519PrivateKey.generate()
hpke.MLKEM768X25519PrivateKey(mlkem.MLKEM768PrivateKey.generate(), part)
hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
"""
            ),
            [("ML-KEM hybrid", ["post-quantum"], "key-exchange-or-encryption")] * 2,
        )

    def test_a_certificate_is_its_own_item(self):
        self.assertEqual(
            [
                (line, algorithm, purpose)
                for line, algorithm, _, purpose in scan(
                    PYCA
                    + """
key = ec.generate_private_key(ec.SECP256R1())
x509.CertificateBuilder().subject_name(n).sign(key, hashes.SHA256())
"""
                )[0]
            ],
            [(6, "ECDSA", "certificate"), (7, "ECDSA", "certificate")],
        )


class Hostile(unittest.TestCase):
    def test_a_cut_is_said(self):
        calls = "import hashlib\ndef f(a): hashlib.new(a)\n" + "f('md5')\n" * 1001
        found, _, _, problem = scan(calls)
        self.assertEqual((len(found), problem), (1000, "too-complex"))

    def test_work_grows_with_the_file_only(self):
        for text in (
            "import hashlib\n" + "def f(): hashlib.md5()\n" * 10_000,
            "L = [" + ",".join(f"'n{i}'" for i in range(50_000)) + "]\nL[x]\n" * 9,
            "import hashlib as x\n" + "x = x.a\n" * 30_000,
            "import hashlib\ndef f(a): hashlib.new(a)\n" + "f('md5')\n" * 20_000,
            "import hashlib\n"
            + "".join(f"x = y if z else 'n{i}'\nx[x]\n" for i in range(5_000)),
        ):
            started = time.process_time()
            scan(text)
            self.assertLess(time.process_time() - started, 20, text[:60])


if __name__ == "__main__":
    unittest.main()
