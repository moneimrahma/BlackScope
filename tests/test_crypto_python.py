"""The code scan on fictional Python files."""

import textwrap
import time
import unittest

from blackscope import crypto_catalog, crypto_flow, crypto_python, crypto_scan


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
            self.assertEqual([a for a, _, _ in found], ["X25519", "MLKEM768-X25519"])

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
            [("MLKEM768-X25519", ["post-quantum"], "key-exchange-or-encryption")] * 2,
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


class Scopes(unittest.TestCase):
    """Names, types and settings that are easy to follow to the wrong place."""

    def told(self, code):
        """What was found, and the hints that are not only about an import."""
        found, _, hints, _ = scan(code)
        hints = [(h["line"], h["name"]) for h in hints if h["kind"] != "import"]
        return [entry[:2] for entry in found], hints

    def test_a_member_does_not_hide_an_import_in_methods(self):
        self.assertEqual(
            self.told(
                """
                import hashlib
                from hashlib import sha1
                KIND = "sha1"
                class Page:
                    hashlib = "a label"
                    KIND = "md5"
                    def __init__(self, body):
                        self.sha1 = sha1(body)
                    def tag(self, body):
                        def later():
                            return hashlib.md5(body)
                        return later(), hashlib.new(KIND, body)
                    def own(self, body):
                        import hashlib as h
                        return h.new(self.KIND, body)
                """
            ),
            ([(9, "SHA-1"), (12, "MD5"), (13, "SHA-1"), (16, "MD5")], []),
        )

    def test_a_class_body_sees_its_own_names(self):
        self.assertEqual(
            self.told(
                """
                import hashlib
                def make():
                    kind = "sha1"
                    class Page:
                        kind = "md5"
                        made = hashlib.new(kind)
                        def tag(self):
                            return hashlib.new(kind)
                """
            ),
            ([(7, "MD5"), (9, "SHA-1")], []),
        )

    def test_a_context_from_elsewhere_is_followed(self):
        self.assertEqual(
            self.told(
                """
                import ssl
                from typing import Optional
                class Server:
                    context: ssl.SSLContext
                    def start(self, other, *, maybe: Optional["ssl.SSLContext"] = None):
                        self.context.minimum_version = ssl.TLSVersion.TLSv1
                        other.inner.maximum_version = ssl.TLSVersion.TLSv1_1
                        maybe.set_ciphers("AES128-GCM-SHA256")
                        other.set_ciphers("AES128-GCM-SHA256")
                        other.set_ecdh_curve("prime256v1")
                """
            ),
            (
                [(7, "TLS 1.0"), (8, "TLS 1.1"), (9, "RSA"), (10, "RSA"), (11, "ECDH")],
                [],
            ),
        )
        alone = scan('def f(c): c.set_ciphers("AES128-GCM-SHA256")')[1]
        self.assertEqual(
            [(e["algorithm"], e["api"]) for e in alone],
            [("RSA", "ssl.SSLContext.set_ciphers")],
        )

    def test_the_same_names_elsewhere_are_no_tls(self):
        found, entries, hints, _ = scan(
            """
            import ssl
            from cryptography.hazmat.primitives.asymmetric import ec
            def start(game, words):
                game.minimum_version = 3
                game.maximum_version = "TLSv1"
                game.set_groups(["fictional", "friends"])
                game.set_groups("fictional")
                game.set_ciphers("caesar")
                game.set_ciphers(words)
                game.minimum_version = ec.SECP256R1()
                ssl.SSLContext(ec.SECP256R1())
            """
        )
        self.assertEqual((found, entries), ([], []))
        self.assertEqual({h["kind"] for h in hints}, {"import"})

    def test_a_key_of_a_written_type_is_followed(self):
        self.assertEqual(
            scan(
                PYCA
                + """
class Box:
    inner: x25519.X25519PrivateKey
def load() -> rsa.RSAPrivateKey: ...
def use(a: "ec.EllipticCurvePrivateKey", b: ed25519.Ed25519PublicKey | None, c: Box):
    a.exchange(ec.ECDH(), other)
    b.verify(b"", b"")
    c.inner.exchange(other)
    load().decrypt(b"", padding.PKCS1v15())
"""
            )[0],
            [
                (line, algorithm, ["quantum-vulnerable"], purpose)
                for line, algorithm, purpose in (
                    (10, "ECDH", "key-exchange-or-encryption"),
                    (11, "Ed25519", "signature"),
                    (12, "X25519", "key-exchange-or-encryption"),
                    (13, "RSA", "key-exchange-or-encryption"),
                )
            ],
        )

    def test_a_known_key_counts_more_than_its_written_type(self):
        found = scan(
            PYCA
            + """
def use(key: rsa.RSAPrivateKey):
    return key.decrypt(b"", padding.PKCS1v15())
use(rsa.generate_private_key(65537, 2048))
"""
        )[0]
        self.assertEqual(
            found,
            [(8, "RSA", ["quantum-vulnerable"], "key-exchange-or-encryption")],
        )

    def test_a_comparison_is_no_use(self):
        self.assertEqual(
            self.told(
                """
                import hashlib, ssl
                REFUSED = "md5"
                def check(version, name, function):
                    if version < ssl.TLSVersion.TLSv1_2 or version == ssl.PROTOCOL_TLSv1:
                        raise ValueError
                    if name == REFUSED or name in ("sha1", "md4") or function is hashlib.md5:
                        raise ValueError
                    match version:
                        case ssl.TLSVersion.TLSv1_1:
                            raise ValueError
                    return hashlib.sha1(b"").hexdigest() == name
                """
            ),
            ([(12, "SHA-1")], []),
        )

    def test_a_call_is_where_it_starts(self):
        self.assertEqual(
            self.told(
                """
                import hashlib
                digest = (
                    hashlib
                    .md5(b"")
                    .hexdigest()
                )
                """
            )[0],
            [(4, "MD5")],
        )

    def test_partial_gives_its_arguments_on(self):
        self.assertEqual(
            self.told(
                """
                import hashlib
                from functools import partial
                def tag(kind, body):
                    return hashlib.new(kind, body)
                partial(hashlib.sha1, usedforsecurity=False)(b"")
                partial(hashlib.new, "sha1")
                partial(partial(hashlib.new, "md5"), b"")
                partial(tag, "md5")
                partial(hashlib.new)("sha1")
                named = partial(hashlib.new, data=b"")
                named("sha1")
                quiet = partial(hashlib.md5, usedforsecurity=False)
                quiet(b"")
                loud = partial(hashlib.md5, usedforsecurity=False)
                loud(b"", usedforsecurity=True)
                """
            )[0],
            [
                *((7, "SHA-1"), (8, "MD5"), (9, "MD5"), (10, "SHA-1")),
                *((11, "SHA-1"), (15, "MD5")),
            ],
        )

    def test_a_type_alone_keeps_the_value(self):
        self.assertEqual(
            self.told(
                """
                import hashlib, ssl
                from hashlib import sha1
                kind = "md5"
                kind: str
                hashlib.new(kind)
                class Row:
                    sha1: str
                    context: ssl.SSLContext
                    def go(self):
                        self.sha1(b"")
                        self.context: ssl.SSLContext
                        self.context.set_ciphers("AES128-GCM-SHA256")
                """
            )[0],
            [(6, "MD5"), (13, "RSA")],
        )

    def test_a_later_call_shows_the_kind_of_a_loaded_key(self):
        load = "key = serialization.load_pem_private_key(data, None)\n"
        calls = (
            "key.sign(data, chosen, chosen)",
            "key.decrypt(data, padding.PKCS1v15())",
        )
        for first, second in (calls, calls[::-1]):
            found = scan(f"{PYCA}{load}{first}\n{second}\n")[0]
            self.assertEqual(
                found,
                [(6, "RSA", ["quantum-vulnerable"], "key-exchange-or-encryption")],
            )

    def test_every_written_type_counts(self):
        self.assertEqual(
            self.told(
                """
                from typing import Union
                from cryptography.hazmat.primitives.asymmetric import dsa, ec
                def one(key: Union[ec.EllipticCurvePrivateKey, dsa.DSAPrivateKey, None]):
                    return key.sign(*a)
                def two(key: dsa.DSAPrivateKey | ec.EllipticCurvePrivateKey | None):
                    return key.sign(*a)
                """
            )[0],
            [(5, "DSA"), (5, "ECDSA"), (7, "DSA"), (7, "ECDSA")],
        )

    def test_a_lowest_version_says_that_newer_ones_are_allowed(self):
        code = "import ssl\nc.{}_version = ssl.TLSVersion.{}\n"
        for place, version, expected in (
            ("minimum", "TLSv1", crypto_catalog.NEWER_TOO),
            ("minimum", "TLSv1_1", None),
            ("maximum", "TLSv1", None),
        ):
            entries = scan(code.format(place, version))[1]
            self.assertEqual([e["note"] for e in entries], [expected])

    def test_a_suite_without_encryption_is_outdated(self):
        found = scan("import ssl\nc.set_ciphers('ECDHE-RSA-NULL-SHA:NULL-SHA256')\n")[0]
        self.assertIn(
            (2, "NULL cipher", ["outdated"], "key-exchange-or-encryption"), found
        )
        self.assertEqual({entry[1] for entry in found}, {"NULL cipher", "ECDH", "RSA"})
        self.assertEqual(
            scan("import ssl\nc.set_ciphers('HIGH:!NULL:!eNULL')\n")[0], []
        )

    def test_a_key_for_two_purposes_says_so(self):
        for body in ("key.sign(*a)\nkey.decrypt(*b)", "key.decrypt(*b)\nkey.sign(*a)"):
            for start in ("key = rsa.generate_private_key(65537, 2048)", "import key"):
                if start == "import key":
                    body = f"def use(key: rsa.RSAPrivateKey):\n {body}".replace(
                        "\nkey", "\n key"
                    )
                _, entries, _, _ = scan(f"{PYCA}{start}\n{body}\n")
                self.assertEqual(
                    [(e["purpose"], e["note"]) for e in entries],
                    [
                        (
                            "key-exchange-or-encryption",
                            "The same key also signs. Use a key of its own for each purpose.",
                        )
                    ],
                )

    def test_every_name_that_getattr_gets_counts(self):
        self.assertEqual(
            self.told(
                """
                import hashlib
                for kind in ("md5", "sha1"):
                    getattr(hashlib, kind)()
                getattr(hashlib, {"a": "md5", "b": "sha1"}[key])()
                class Tool: new = hashlib.md5
                class Other: new = hashlib.sha1
                getattr(Tool if key else Other, "new")()
                """
            ),
            (
                [(4, "MD5"), (4, "SHA-1"), (5, "unknown"), (8, "MD5"), (8, "SHA-1")],
                [],
            ),
        )

    def test_many_names_on_other_objects_are_no_problem(self):
        names = [f"n{i}" for i in range(400)]
        code = f"import hashlib\nfor name in {names}:\n getattr(BASE, name)()\n"
        self.assertIsNone(scan(code.replace("BASE", "other"))[3])
        self.assertEqual(scan(code.replace("BASE", "hashlib"))[3], "too-complex")

    def test_every_entry_of_a_loop_is_named(self):
        self.assertEqual(
            self.told(
                """
                import hashlib
                KINDS = {"a": "md5", "b": "sha1"}
                [hashlib.new(kind) for kind in ("sha1", "sha256")]
                {name: hashlib.new(kind) for name, kind in KINDS.items()}
                for kind in KINDS.values():
                    hashlib.new(kind)
                """
            ),
            (
                [(4, "SHA-1"), (5, "MD5"), (5, "SHA-1"), (7, "MD5"), (7, "SHA-1")],
                [],
            ),
        )


class Paths(unittest.TestCase):
    """Ruling 20: only what some path can use is reported, and all of it."""

    def test_each_place_gets_what_can_reach_it(self):
        for name, code, expected in (
            ("both", "if a: k='sha1'\nelse: k='sha256'\nnew(k)", "6 SHA-1, 6 SHA-2"),
            ("one", "if a: k='sha1'\nnew(k)", "5 MD5, 5 SHA-1"),
            ("other", "if a: k='sha1'\nelse: new(k)", "5 MD5"),
            ("raise", "if a:\n k='sha1'\n raise E(k)\nnew(k)", "7 MD5"),
            ("again", "for x in y:\n new(k)\n k='sha1'", "5 MD5, 5 SHA-1"),
            (
                "break",
                "while a:\n new(k)\n if x:\n  k='sha1'\n  break\nnew(k)",
                "5 MD5, 9 MD5, 9 SHA-1",
            ),
            (
                "continue",
                "while a:\n new(k)\n if x:\n  k='sha1'\n  continue\n k='sha256'",
                "5 MD5, 5 SHA-1, 5 SHA-2",
            ),
            (
                "nested",
                "while a:\n while b:\n  new(k)\n  k='sha1'",
                "6 MD5, 6 SHA-1",
            ),
            ("try", "try: k='sha256'\nexcept E: raise\nnew(k)", "6 SHA-2"),
            (
                "handler",
                "try:\n k='sha1'\n go()\n k='sha256'\nexcept E: new(k)",
                "8 MD5, 8 SHA-1, 8 SHA-2",
            ),
            (
                "raise in try",
                "try:\n if a:\n  k='sha1'\n  raise E\nexcept E: new(k)",
                "8 MD5, 8 SHA-1",
            ),
            ("finally", "try: go()\nfinally: k='sha256'\nnew(k)", "6 SHA-2"),
            (
                "match",
                "match a:\n case 1: k='sha1'\n case _: k='sha256'\nnew(k)",
                "7 SHA-1, 7 SHA-2",
            ),
            ("open", "match a:\n case 1: k='sha1'\nnew(k)", "6 MD5, 6 SHA-1"),
            ("with", "with a: k='sha256'\nnew(k)", "5 SHA-2"),
            (
                "loop else",
                "while a:\n if b: break\nelse: k='sha1'\nnew(k)",
                "7 MD5, 7 SHA-1",
            ),
            (
                "field again",
                "o = {'k': k}\nwhile a:\n new(o['k'])\n o['k'] = 'sha1'",
                "6 MD5, 6 SHA-1",
            ),
            (
                "field",
                "o = {'k': k}\nif a: o['k'] = 'sha1'\nnew(o['k'])",
                "6 MD5, 6 SHA-1",
            ),
            ("replaced field", "o = {'k': k}\no['k'] = 'sha1'\nnew(o['k'])", "6 SHA-1"),
        ):
            for inside in (False, True):
                body = f"k='md5'\n{code}"
                shift = 0
                if inside:
                    body = "def f():\n" + textwrap.indent(body, " ")
                    shift = 1
                with self.subTest(name, inside=inside):
                    source = f"\nfrom hashlib import new\n{body}\n"
                    _, entries, _, problem = scan(source)
                    self.assertIsNone(problem)
                    found = sorted((e["line"] - shift, e["algorithm"]) for e in entries)
                    text = ", ".join(f"{line} {name}" for line, name in found)
                    self.assertEqual(text, expected)

    def test_a_field_that_only_a_leaving_path_sets(self):
        for leave in ("return", "raise E"):
            code = f"""
import hashlib
def f(ready):
    options = {{}}
    if ready:
        options["name"] = "sha256"
        {leave}
    for name in options:
        print(options[name], options.values(), options.get("name"))
    hashlib.new(options["name"])
hashlib.md5()
"""
            _, entries, _, problem = scan(code)
            self.assertIsNone(problem)
            self.assertEqual(
                [(e["line"], e["algorithm"]) for e in entries],
                [(10, "unknown"), (11, "MD5")],
            )

    def test_a_function_keeps_what_its_path_has_set(self):
        code = """
from hashlib import new
def f(a):
    kind = "md5"
    if a:
        kind = "sha1"
        return lambda body: new(kind, body)
    kind = "sha256"
    return lambda body: new(kind, body)
"""
        entries = scan(code)[1]
        self.assertEqual(
            [(e["line"], e["algorithm"]) for e in entries], [(7, "SHA-1"), (9, "SHA-2")]
        )

    def test_an_outer_name_changes_for_the_rest_of_the_function(self):
        rules = crypto_flow.Rules(
            calls={"lib.new": crypto_python._new_hash(0)},
            names={},
            bare={},
            libraries=("lib",),
            assigns_outward=True,
        )
        kind = crypto_flow.Name(name="kind")

        def use(line):
            function = crypto_flow.Name(name="new")
            return crypto_flow.Call(line, 1, func=function, args=[kind])

        def put(text, declares=False):
            return crypto_flow.Assign(
                target=kind, value=crypto_flow.Const(value=text), declares=declares
            )

        body = [
            crypto_flow.Import(name="new", target="lib.new"),
            put("md5", declares=True),
            crypto_flow.Function(name="change", body=[put("sha256"), use(1)]),
            crypto_flow.Function(name="other", body=[use(2)]),
        ]
        found = crypto_flow.Flow(rules).run(body)
        self.assertEqual(
            sorted((use.line, use.algorithm) for use in found),
            [(1, "SHA-2"), (2, "MD5"), (2, "SHA-2")],
        )


class Hostile(unittest.TestCase):
    def test_long_chains_are_read_completely(self):
        cases = "".join(f" case {n}:\n  k{n} = 'n'\n" for n in range(4_000))
        elifs = "".join(f"elif a: k{n} = 'n'\n" for n in range(600))
        for chain in (f"match a:\n{cases}", f"if a: pass\n{elifs}"):
            code = f"import hashlib\nk = 'md5'\n{chain}hashlib.new(k)\n"
            found, _, _, problem = scan(code)
            self.assertEqual(([entry[1] for entry in found], problem), (["MD5"], None))

    def test_an_argument_keeps_every_caller_after_a_branch(self):
        code = "import hashlib\ndef f(k):\n if a: k = 'sha256'\n hashlib.new(k)\n"
        found, _, _, problem = scan(code + "f('md5')\n" * 300)
        self.assertEqual((len(found), problem), (300, None))

    def test_many_paths_take_bounded_time(self):
        start = time.process_time()
        for text in (
            "k = 'md5'\n" + "if a: k = 'sha1'\nelse: k = 'sha256'\n" * 10_000,
            "while a:\n" + " if b:\n  k = 'md5'\n  break\n" * 10_000,
            "k = 'n'\n" + "".join(f"if a: k = 'n{n}'\n" for n in range(20_000)),
            "\n".join(" " * n + "while a:" for n in range(90))
            + "\n"
            + " " * 90
            + "k=1",
            "while a:\n"
            + "".join(f" k{n} = 'n'\n if b: break\n" for n in range(5_000)),
        ):
            scan("import hashlib\n" + text)
        self.assertLess(time.process_time() - start, 20)

    def test_a_choice_that_is_cut_is_said(self):
        for count, expected in ((90, None), (400, "too-complex")):
            names = ", ".join(f"'n{i}': 'x{i}'" for i in range(count))
            code = (
                f"import hashlib\nT = {{{names}, 'last': 'md5'}}\nhashlib.new(T[x])\n"
            )
            self.assertEqual(scan(code)[3], expected)
            self.assertIsNone(scan(code.replace("hashlib.new", "print"))[3])

    def test_columns_count_characters(self):
        entries = scan("import hashlib; x = 'é𝔸'; hashlib.md5(); 'é'; hashlib.md5()")[1]
        self.assertEqual([e["column"] for e in entries], [27, 47])

    def test_a_long_line_is_read_once(self):
        start = time.process_time()
        scan("import hashlib; x = 'é'" + "; a" * 150_000)
        self.assertLess(time.process_time() - start, 5)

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
