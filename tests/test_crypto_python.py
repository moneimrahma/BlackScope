"""The code scan on fictional Python files."""

import gc
import textwrap
import time
import tracemalloc
import unittest

from blackscope import (
    crypto_catalog,
    crypto_flow,
    crypto_python,
    crypto_registry,
    crypto_scan,
)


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


OBJECTS = """\
import hashlib
from dataclasses import dataclass, field
from typing import NamedTuple
from hashlib import new
"""


def algorithms(code):
    _, entries, _, problem = scan(OBJECTS + code)
    found = sorted((e["line"], e["algorithm"]) for e in entries)
    return ", ".join(f"{line} {name}" for line, name in found), problem


class Objects(unittest.TestCase):
    """Each object has its own fields. Unclear ones have those of every object."""

    def test_each_object_has_its_own_fields(self):
        for name, code, expected in (
            (
                "positional",
                "@dataclass\nclass P:\n bits: int\n kind: str='sha1'\nA=P(1,'md5')\nB=P(2,'sha384')\nC=P(3)\nnew(A.kind)\nnew(B.kind)\nnew(C.kind)",
                "9 MD5, 10 SHA-2, 14 SHA-1",
            ),
            (
                "constructor sets nothing before",
                "class P:\n def __init__(self,x):\n  try: return\n  finally: self.k='md5'\nnew(P(1).k)",
                "9 MD5",
            ),
            (
                "constructor ends in try",
                "class P:\n def __init__(self,x):\n  self.k='sha256'\n  try: return\n  finally: self.k='md5'\nnew(P(1).k)",
                "10 MD5",
            ),
            (
                "constructor ends in two",
                "class P:\n def __init__(self,x):\n  self.k='sha256'\n  try:\n   try:\n    if x: return\n    self.k='sha1'\n   finally: go()\n  finally: x=1\nnew(P(1).k)",
                "14 SHA-1, 14 SHA-2",
            ),
            (
                "factory ends in try",
                "class P: pass\ndef make():\n p=P()\n p.k='sha1'\n try: return p\n finally: p.k='md5'\nnew(make().k)",
                "11 MD5",
            ),
            (
                "default from a call",
                "def kind(): return 'md5'\n@dataclass\nclass P:\n k: str=kind()\nnew(P().k)",
                "9 MD5",
            ),
            (
                "options",
                "class P:\n def __init__(self,o): self.k=o['k']\nA=P({'k':'md5'})\nB=P({'k':'sha256'})\nnew(B.k)\nnew(A.k)",
                "9 SHA-2, 10 MD5",
            ),
            (
                "options kept",
                "class P:\n def __init__(self,o): self.o=o\nA=P({'k':'md5'})\nB=P({'k':'sha256'})\nnew(B.o['k'])",
                "9 SHA-2",
            ),
            (
                "options nested",
                "class P:\n def __init__(self,o): self.k=o['t']['k']\nA=P({'t':{'k':'md5'}})\nB=P({'t':{'k':'sha256'}})\nnew(B.k)",
                "9 SHA-2",
            ),
            (
                "options equal",
                "class P:\n def __init__(self,o): self.k=o['k']\nA=P({'k':'md5'})\nB=P({'k':'md5'})\nnew(B.k)",
                "9 MD5",
            ),
            (
                "options shared",
                "class P:\n def __init__(self,o): self.k=o['k']\nO={'k':'md5'}\nA=P(O)\nB=P(O)\nC=P({'k':'sha1'})\nnew(B.k)",
                "11 MD5",
            ),
            (
                "options method",
                "class P:\n k='sha256'\n def s(self,o):\n  go()\n  self.k=o['k']\nA=P()\nB=P()\nA.s({'k':'md5'})\nB.s({'k':'sha1'})\nnew(B.k)",
                "14 SHA-1",
            ),
            (
                "options factory",
                "class P: pass\ndef mk(o):\n p=P()\n p.k=o['k']\n return p\nA=mk({'k':'md5'})\nB=mk({'k':'sha256'})\nnew(B.k)",
                "12 SHA-2",
            ),
            (
                "order",
                "class P:\n def __init__(self,k): self.k=k\ncur=P('sha256')\ndef h(): new(cur.k)\nclass Q(P):\n def weaken(self):\n  self.k='md5'\n  log(self)\ndef f(): g=Q('sha256'); g.weaken()",
                "7 SHA-2",
            ),
            (
                "order one",
                "class P:\n def __init__(self,k): self.k=k\n def weaken(self):\n  self.k='md5'\n  log(self)\ncur=P('sha256')\ndef h(): new(cur.k)\ndef f(): g=P('sha256'); g.weaken()",
                "10 SHA-2",
            ),
            (
                "named tuple",
                "class P(NamedTuple):\n kind: str\nA=P('md5')\nB=P('sha384')\ndef f(): new(B.kind)",
                "8 SHA-2",
            ),
            (
                "field default",
                "@dataclass\nclass P:\n kind: str=field(default='md5')\nB=P()\nC=P('sha256')\nnew(B.kind)\nnew(C.kind)",
                "9 SHA-2, 10 MD5",
            ),
            (
                "init",
                "class P:\n def __init__(self,k='sha1'):\n  self.k=k\nA=P()\nB=P('sha256')\nnew(A.k)\nnew(B.k)",
                "9 SHA-2, 10 SHA-1",
            ),
            (
                "init changes",
                "class P:\n def __init__(self,k):\n  self.k='md5'\n  if k: self.k='sha1'\nA=P(1)\nnew(A.k)",
                "10 MD5, 10 SHA-1",
            ),
            (
                "init replaced",
                "class P:\n def __init__(self,k):\n  self.k='md5'\n  self.k='sha1'\nA=P(1)\nnew(A.k)",
                "10 SHA-1",
            ),
            (
                "class default",
                "class P:\n k='sha256'\nA=P()\nA.k='md5'\nB=P()\nnew(B.k)\nnew(A.k)",
                "10 SHA-2, 11 MD5",
            ),
            (
                "set in function",
                "class P:\n k='sha256'\ndef f(p): p.k='md5'\nA=P()\nB=P()\nf(A)\nnew(B.k)\nnew(A.k)",
                "11 SHA-2, 12 MD5",
            ),
            (
                "method",
                "class P:\n def __init__(self,k): self.k=k\n def run(self): new(self.k)\nA=P('md5')\nB=P('sha256')\nB.run()",
                "9 SHA-2",
            ),
            (
                "method unknown",
                "class P:\n def __init__(self,k): self.k=k\n def run(self): new(self.k)\nA=P('md5')\nB=P('sha256')",
                "8 MD5, 9 SHA-2",
            ),
            (
                "getter",
                "class P:\n def __init__(self,k): self._k=k\n def k(self): return self._k\nA=P('md5')\nB=P('sha256')\nnew(B.k())",
                "9 SHA-2",
            ),
            (
                "setter",
                "class P:\n k='sha1'\n def set(self,k): self.k=k\nA=P()\nB=P()\nA.set('md5')\nB.set('sha256')\nnew(B.k)\nnew(A.k)",
                "10 MD5, 11 SHA-2",
            ),
            (
                "long setter",
                "class P:\n k='sha1'\n def set(self,k):\n  go()\n  self.k=k\nA=P()\nB=P()\nA.set('md5')\nB.set('sha256')\nnew(B.k)",
                "13 SHA-2",
            ),
            (
                "default before",
                "class P:\n k='md5'\n def __init__(self,k): self.k=k\nA=P('sha384')\ndef f(): new(A.k)",
                "8 SHA-2",
            ),
            (
                "constructor helper",
                "class P:\n def __init__(self,k): self.set(k)\n def set(self,k):\n  self.k=k\n  self.r=1\ndef f():\n A=P('md5')\n B=P('sha256')\n new(A.k)\n new(B.k)",
                "11 MD5, 12 SHA-2",
            ),
            (
                "later method",
                "class P:\n def __init__(self): self.set()\n def set(self):\n  self.k='sha256'\n def down(self):\n  self.k='md5'\n  self.r=1\ndef f():\n A=P()\n new(A.k)",
                "14 SHA-2",
            ),
            (
                "method replaces",
                "class P:\n def __init__(self): self.k='md5'\n def up(self):\n  self.k='sha256'\n  self.r=1\ndef f():\n A=P()\n A.up()\n new(A.k)",
                "13 SHA-2",
            ),
            (
                "method can replace",
                "class P:\n def __init__(self): self.k='md5'\n def up(self,x):\n  if x: return\n  self.k='sha256'\ndef f():\n A=P()\n A.up(g())\n new(A.k)",
                "13 MD5, 13 SHA-2",
            ),
            (
                "method of a method",
                "class P:\n k='md5'\n def a(self): self.b()\n def b(self): self.k='sha256'\ndef f():\n A=P()\n A.a()\n new(A.k)",
                "12 SHA-2",
            ),
            (
                "function replaces",
                "class P:\n k='md5'\ndef set(p,k):\n go()\n p.k=k\ndef f():\n A=P()\n B=P()\n set(A,'sha256')\n set(B,'sha1')\n new(A.k)",
                "13 SHA-2",
            ),
            (
                "method that nobody calls",
                "class P:\n def __init__(self): self.k='sha256'\n def old(self): self.k='sha1'\n def set(self,x):\n  if x: self.k='sha384'\ndef f(x):\n A=P()\n A.set(x)\n new(A.k)",
                "13 SHA-2",
            ),
            (
                "set again in a method",
                "class P:\n k='md5'\n def set(self,x):\n  self.k='sha256'\n  if x: self.k='sha3_256'\ndef f(x):\n A=P()\n A.set(x)\n new(A.k)",
                "13 SHA-2, 13 SHA-3",
            ),
            (
                "builder",
                "class P:\n k='sha1'\n def w(self,k):\n  self.k=k\n  return self\nA=P().w('md5')\nB=P().w('sha256')\nnew(B.k)",
                "11 SHA-2",
            ),
            (
                "objects in a list",
                "class P:\n def all(self,o,k):\n  for p in o: p.k=k\ndef f():\n A=P()\n B=P()\n A.all([B],'md5')\n A.all([],'sha256')\n new(B.k)",
                "11 MD5, 12 SHA-2",
            ),
            (
                "copies",
                "import copy, dataclasses\n@dataclass\nclass P:\n k: str='sha256'\ndef f():\n A=P('md5')\n B=dataclasses.replace(A,k='sha1')\n C=copy.copy(A)\n A.k='sha384'\n new(A.k)\n new(B.k)\n new(C.k)",
                "10 MD5, 14 SHA-2, 15 SHA-1",
            ),
            (
                "factory",
                "class P:\n def __init__(self,k): self.k=k\ndef make(k): return P(k)\nA=make('md5')\nB=make('sha256')\nnew(B.k)\nnew(A.k)",
                "8 MD5, 9 SHA-2",
            ),
            (
                "factory fields",
                "class P: pass\ndef make(k):\n p=P()\n p.k='sha1'\n if k:\n  p.k=k\n  return p\n return p\nA=make('md5')\nB=make('sha256')\nnew(B.k)",
                "14 SHA-2, 15 SHA-1",
            ),
            (
                "factory of a fixed value",
                "class P:\n def __init__(self,k): self.k=k\ndef old(): return P('md5')\ndef now(): return P('sha256')\ndef f():\n A=old()\n new(A.k)",
                "7 MD5",
            ),
            (
                "factory or other",
                "class P:\n def __init__(self,k): self.k=k\nclass Q:\n k='sha384'\ndef old(): return P('md5')\ndef f(x):\n A=old() if x else Q()\n new(A.k)",
                "9 MD5, 12 SHA-2",
            ),
            (
                "factory tuple",
                "class P: pass\ndef make(k):\n p=P()\n p.k=k\n return p, None\nA,e=make('md5')\nB,e=make('sha256')\nnew(B.k)\nnew(A.k)",
                "10 MD5, 11 SHA-2",
            ),
            (
                "parameter",
                "class P:\n def __init__(self,k): self.k=k\ndef use(p): new(p.k)\nA=P('md5')\nB=P('sha256')\nuse(B)",
                "9 SHA-2",
            ),
            (
                "either",
                "class P:\n def __init__(self,k): self.k=k\nA=P('md5')\nB=P('sha1')\nC=P('sha256')\nD=A if x else C\nnew(D.k)",
                "7 MD5, 9 SHA-2",
            ),
            (
                "path",
                "class P:\n def __init__(self,k): self.k=k\nA=P('md5')\nif x: A.k='sha1'\nnew(A.k)\nA.k='sha256'\nnew(A.k)",
                "7 MD5, 9 SHA-1, 11 SHA-2",
            ),
            (
                "inherit",
                "class P:\n def __init__(self,k): self.k=k\nclass Q(P):\n def __init__(self,k): super().__init__(k)\nclass R(P): pass\nA=Q('md5')\nB=Q('sha256')\nD=R('sha1')\nnew(A.k)\nnew(B.k)\nnew(D.k)",
                "10 MD5, 11 SHA-2, 12 SHA-1",
            ),
            (
                "inherit method",
                "class P:\n def run(self): new(self.k)\nclass Q(P):\n k='md5'\nQ().run()",
                "6 MD5",
            ),
            (
                "loop objects",
                "class P:\n k='sha256'\no=None\nfor x in y:\n if o: new(o.k)\n n=P()\n n.k='md5'\n o=n",
                "9 MD5",
            ),
            (
                "in loop",
                "class P:\n k='sha256'\nfor x in y:\n n=P()\n new(n.k)\n n.k='md5'",
                "9 SHA-2",
            ),
            (
                "later set",
                "class P:\n k='sha256'\nn=P()\ndef f(): n.k='md5'\ndef g(): new(n.k)",
                "9 MD5, 9 SHA-2",
            ),
            (
                "closure",
                "class P:\n def __init__(self,k): self.k=k\n def run(self): return lambda: new(self.k)\nA=P('md5')\nB=P('sha256')\nB.run()",
                "9 SHA-2",
            ),
            (
                "classmethod",
                "class P:\n def __init__(self,k): self.k=k\n @classmethod\n def of(cls,k): return cls(k)\nA=P.of('md5')\nB=P.of('sha256')\nnew(B.k)",
                "10 SHA-2",
            ),
            (
                "recursion",
                "class P:\n def __init__(self,k): self.k=k\ndef f(n):\n if n: return f(n-1)\n return P('md5')\nnew(f(3).k)",
                "9 MD5",
            ),
            (
                "nested",
                "class I:\n def __init__(self,k): self.k=k\nclass O:\n def __init__(self,k): self.i=I(k)\nA=O('md5')\nB=O('sha256')\nnew(B.i.k)",
                "10 SHA-2",
            ),
            (
                "in dict",
                "class P:\n def __init__(self,k): self.k=k\nD={'a':P('md5'),'b':P('sha256')}\nnew(D['b'].k)",
                "7 SHA-2",
            ),
        ):
            with self.subTest(name):
                self.assertEqual(algorithms(code), (expected, None))

    def test_an_object_is_seen_as_it_was_at_the_call(self):
        head = "class P:\n def __init__(self): self.k='sha1'\n def set(self,k):\n  self.k=k\n  return self\n def run(self): return new(self.k)\nclass H:\n def __init__(self,t): self.t=t\n def go(self): new(self.t.k)\n"
        for name, code, expected in (
            ("set then use", "def f():\n p=P()\n p.set('sha256')\n p.run()", "SHA-2"),
            ("fluent", "def f(): P().set('sha384').run()", "SHA-2"),
            ("shared", "C=P()\nC.set('sha384')\ndef f(): new(C.k)\nC.run()", "SHA-2"),
            (
                "handed on",
                "def a(p): b(p)\ndef b(p): new(p.k)\ndef f():\n p=P()\n p.set('sha256')\n p.run()\n a(p)",
                "SHA-2",
            ),
            (
                "each call",
                "def b(p): new(p.k)\ndef f():\n p=P()\n p.set('md5')\n p.run()\n p.k='sha256'\n b(p)",
                "MD5, SHA-2",
            ),
            (
                "held by another object",
                "def f():\n p=P()\n p.set('sha256')\n p.run()\n h=H(p)\n h.go()\n p.set('sha3_256')\n h.go()",
                "SHA-2, SHA-3",
            ),
            (
                "global between two calls",
                "C=P()\ndef h(): new(C.k)\nC.k='md5'\nh()\nC.k='sha256'\nC.run()",
                "MD5, SHA-2",
            ),
            (
                "own object in a deeper call",
                "def f(p,n):\n if n:\n  new(p.k)\n  p.run()\n  return\n q=P()\n q.k='md5'\n f(q,1)\n q.k='sha256'\nf(None,0)",
                "MD5",
            ),
            (
                "builder with a weak default",
                "class Q:\n def __init__(self,k): self.k=k\n def run(self): new(self.k)\nclass B:\n def __init__(self): self.k='md5'\n def w(self,k):\n  self.k=k\n  return self\n def build(self): return Q(self.k)\ndef f():\n b=B().w('sha256')\n b.build().run()\nP().set('sha256').run()",
                "SHA-2",
            ),
            (
                "builder that hands itself on",
                "class Q:\n def __init__(self,b): self.k=b.k\nclass B:\n def __init__(self): self.k='md5'\n def w(self,k):\n  self.k=k\n  return self\n def build(self): return Q(self)\ndef f():\n b=B().w('sha256')\n new(b.build().k)\nP().set('sha256').run()",
                "SHA-2",
            ),
            (
                "left in a branch",
                "B=H(P())\nB.t.k='sha256'\nB.t.run()\ndef f(a):\n p=P().set('sha256')\n B.t=p\n if a:\n  p.k='md5'\n  return 1\n p.k='sha384'\ndef g(): B.go()",
                "MD5, SHA-2",
            ),
            (
                "changed in an endless loop",
                "def f():\n p=P().set('sha256')\n p.run()\n h=H(p)\n while True:\n  p.k='md5'\n  h.go()\n  p.k='sha256'",
                "MD5, SHA-2",
            ),
        ):
            with self.subTest(name=name):
                told = crypto_python.analyze("a.py", (OBJECTS + head + code).encode())
                names = {use.algorithm for use in told.uses} - {"unknown"}
                self.assertEqual(", ".join(sorted(names)), expected)
                self.assertIsNone(told.problem)

    def test_what_was_written_through_a_name_is_read_there(self):
        head = "class P:\n def __init__(self,k): self.k=k\n def set(self,k): self.k=k\n def run(self): new(self.k)\ndef use(o): new(o['k'])\n"
        either = "def f(x):\n p=P('md5') if x else P('sha1')\n p.run()\n"
        for name, code, expected in (
            (
                "field",
                "def f(x):\n p=P('md5') if x else P('sha1')\n p.k='sha256'\n new(p.k)\n p.run()",
                "SHA-2",
            ),
            (
                "setter",
                "def f(x):\n p=P('md5') if x else P('sha1')\n p.set('sha256')\n p.run()",
                "SHA-2",
            ),
            (
                "one branch",
                f"{either} if x: p.k='sha256'\n new(p.k)",
                "MD5, SHA-1, SHA-2",
            ),
            (
                "changed through another name",
                "def f(x):\n q=P('md5')\n p=q if x else P('md5')\n p.k='sha256'\n q.k='sha3_256'\n new(p.k)\n P('sha256').run()",
                "SHA-2, SHA-3",
            ),
            (
                "the name stands for another one",
                "def f(x):\n a=P('md5')\n b=P('sha1')\n p=a if x else b\n q=a if g() else b\n p.k='sha256'\n new(q.k)",
                "MD5, SHA-1, SHA-2",
            ),
            (
                "table",
                "def f(o):\n o['k']='sha256'\n new(o['k'])\nf({'k':'md5'})",
                "SHA-2",
            ),
            (
                "table changed after it was passed",
                "def f():\n o={'k':'md5'}\n use(o)\n o['k']='sha256'\n use(o)",
                "MD5, SHA-2",
            ),
            (
                "table changed by a function",
                "def weaken(o): o['k']='md5'\ndef f():\n o={'k':'sha256'}\n weaken(o)\n new(o['k'])",
                "MD5, SHA-2",
            ),
            (
                "table of its own under the name of a parameter",
                "def g(o):\n o={}\n o['k']='md5'\ndef f():\n o={'k':'sha256'}\n g(o)\n new(o['k'])",
                "SHA-2",
            ),
            (
                "another table in the next round",
                "def f(l):\n o={'k':'sha256'}\n for i in l:\n  use(o)\n  o={'k':'md5'}",
                "MD5, SHA-2",
            ),
        ):
            with self.subTest(name=name):
                told = crypto_python.analyze("a.py", (OBJECTS + head + code).encode())
                names = {use.algorithm for use in told.uses} - {"unknown"}
                self.assertEqual(", ".join(sorted(names)), expected)
                self.assertIsNone(told.problem)

    def test_a_value_of_an_unknown_object_says_so(self):
        head = "class P:\n def __init__(self,k): self.k=k\n"
        run = " def run(self): new(self.k)\n"
        build = "class B:\n def w(self,k):\n  self.k=k\n  return self\n def p(self): return P(self.k)\n"
        for code, unsure in (
            (f"{head}{run}A=P('md5')\nB=P('sha256')", True),
            (f"{head}{run}A=P('md5')\nB=P('sha256')\nB.run()", False),
            (f"{head}A=P('md5')\nB=P('sha256')\nnew(A.k)\nnew(B.k)", False),
            (f"{head}A=P('md5')\nif x: A.k='sha1'\nnew(A.k)", False),
            (f"{head}{build}A=B().w('md5').p()\nC=B().w('sha256').p()\nnew(C.k)", True),
            (
                f"{head}A=P('md5')\nB=P('md5')\nfor p in (A,B): p.k='sha256'\nnew(A.k)",
                True,
            ),
            (f"{head}A=P('sha256')\ndef g(): new(A.k)\ng()\nA.k='md5'", True),
        ):
            with self.subTest(code=code):
                uses = crypto_python.analyze("a.py", (OBJECTS + code).encode()).uses
                told = [crypto_flow.ANY_OBJECT in (use.note or "") for use in uses]
                self.assertTrue(uses)
                self.assertEqual(told, [unsure] * len(uses))

    def test_only_what_decides_the_result_gets_the_note(self):
        code = "from hashlib import sha1\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nclass P:\n def __init__(self,d,b):\n  self.d=d\n  self.b=b\n def r(self):\n  sha1(self.d)\n  rsa.generate_private_key(65537,self.b)\nP('a',1024)\nP('b',2048)"
        uses = crypto_python.analyze("a.py", code.encode()).uses
        told = {u.algorithm: crypto_flow.ANY_OBJECT in (u.note or "") for u in uses}
        self.assertEqual(told, {"SHA-1": False, "RSA": True})
        code = "import jwt\nclass P:\n def __init__(self,a): self.a=a\n def r(self): jwt.decode(t,k,algorithms=self.a)\nP(['HS256'])\nP(['RS256'])"
        uses = crypto_python.analyze("a.py", code.encode()).uses
        told = [crypto_flow.ANY_OBJECT in (u.note or "") for u in uses]
        self.assertEqual(told, [True, True])

    def test_a_plain_name_gets_no_note_about_objects(self):
        code = "class P:\n def __init__(self,x): self.k='md5' if x else 'sha256'\n def run(self): new(self.k)\ndef f(x):\n k='sha256'\n if x: k='md5'\n new(k)"
        uses = crypto_python.analyze("a.py", (OBJECTS + code).encode()).uses
        told = [(use.line, crypto_flow.ANY_OBJECT in (use.note or "")) for use in uses]
        self.assertEqual(sorted(set(told)), [(7, True), (11, False)])

    def test_lists_that_were_passed_to_each_object(self):
        code = "class P:\n def __init__(self,n): self.n=n\nA=P(['md5'])\nB=P(['sha256'])\nnew(B.n[0])"
        self.assertEqual(algorithms(code), ("9 SHA-2", None))

    def test_what_follows_a_loop_or_runs_at_the_end(self):
        for name, code, expected in (
            (
                "break last",
                "k='md5'\nfor x in y:\n try:\n  k='sha1'\n  break\n finally: k='sha256'\nnew(k)",
                "11 MD5, 11 SHA-2",
            ),
            (
                "continue last",
                "k='md5'\nfor x in y:\n try:\n  k='sha1'\n  continue\n finally: k='sha256'\nnew(k)",
                "11 MD5, 11 SHA-2",
            ),
            (
                "break two",
                "k='md5'\nwhile True:\n try:\n  try:\n   k='sha1'\n   break\n  finally: a=1\n finally: k='sha256'\nnew(k)",
                "13 SHA-2",
            ),
            (
                "last return",
                "def f():\n k='sha256'\n try:\n  go()\n  if a:\n   k='md5'\n   return\n  k='sha1'\n finally: new(k)",
                "13 MD5, 13 SHA-1, 13 SHA-2",
            ),
            (
                "last sees no",
                "k='md5'\ntry:\n k='sha256'\n go()\nfinally: new(k)",
                "9 SHA-2",
            ),
            (
                "endless none",
                "k='md5'\nwhile 1:\n k='sha1'\n if a: k='sha256'; break\nelse: k='md5'\nnew(k)",
                "10 SHA-2",
            ),
            (
                "dead",
                "def f():\n while True: go()\nnew('md5')",
                "7 MD5",
            ),
            (
                "else after break",
                "def f(o):\n k='sha1'\n for x in o:\n  if x: break\n else: k='sha512'\n new(k)",
                "10 SHA-1, 10 SHA-2",
            ),
            (
                "else without break",
                "def f(o):\n k='sha1'\n for x in o: go(x)\n else: k='sha512'\n new(k)",
                "9 SHA-2",
            ),
            (
                "entry changed late",
                "def f(o):\n s={'k':'sha384'}\n for x in o:\n  new(s['k'])\n  s['k']='md5'",
                "8 MD5, 8 SHA-2",
            ),
            (
                "left early",
                "def f(s):\n k='md5'\n try: s.read()\n except OSError: return\n else: k='sha256'\n finally: new(k)",
                "10 MD5, 10 SHA-2",
            ),
            (
                "set before return",
                "def f(s):\n k='sha256'\n try:\n  k='sha1'\n  return s\n finally: new(k)",
                "10 SHA-1",
            ),
            (
                "entry moved in a loop",
                "s={'k':'sha1'}\nfor x in o:\n k=s['k']\n s['k']='sha384'\n if a: s['j']='md5'\n if a: new(s['j'])\n else: s['j']=k",
                "10 MD5, 10 SHA-1, 10 SHA-2",
            ),
            (
                "copy made later in a loop",
                "import copy\nclass P:\n k='sha1'\n def __init__(self,a): self.k=a\nq=P('blake2b')\np=P('sha1')\nwhile True:\n if a: new(p.k)\n else:\n  p=copy.copy(q)\n  while b: p.k='md5'\n  q.k='sha3_256'",
                "9 BLAKE2, 10 SHA-1, 12 MD5, 12 SHA-1, 12 SHA-3",
            ),
            (
                "last in last",
                "k='md5'\ntry: go()\nfinally:\n try: go()\n finally:\n  try: go()\n  finally:\n   try: go()\n   finally:\n    try: k='sha1'\n    finally:\n     go()\n     k='sha384'\nnew(k)",
                "18 SHA-2",
            ),
            (
                "object changed after its return",
                "class P:\n def __init__(self): self.k='sha256'\ndef mk(a,b):\n p=P()\n try:\n  if a: return p\n  go()\n finally:\n  if b: return None\n  p.k='md5'\n return None\nnew(mk(1,0).k)",
                "16 MD5",
            ),
            (
                "return in a deep last",
                "def f():\n k='md5'\n try: go()\n finally:\n  try: go()\n  finally:\n   try: go()\n   finally:\n    try: go()\n    finally:\n     try:\n      if a:\n       k='sha1'\n       return\n      k='sha384'\n     finally: new(k)",
                "20 MD5, 20 SHA-1, 20 SHA-2",
            ),
            (
                "only left by break",
                "while True:\n k='sha1'\n if go():\n  k='sha512'\n  break\nnew(k)",
                "10 SHA-2",
            ),
        ):
            with self.subTest(name):
                self.assertEqual(algorithms(code), (expected, None))

    def test_a_value_that_moves_through_many_names(self):
        moves = "".join(f" v{n} = v{n - 1}\n" for n in range(11, 0, -1))
        names = "".join(f"v{n} = 'sha256'\n" for n in range(12))
        code = f"{names}v0 = 'md5'\nwhile ask():\n{moves}new(v11)"
        self.assertEqual(algorithms(code), ("30 MD5, 30 SHA-2", None))
        many = "".join(f" v{n} = v{n - 1}\n" for n in range(400, 0, -1))
        code = f"v0 = 'md5'\nwhile ask():\n{many}new(v400)"
        self.assertEqual(algorithms(code)[1], "too-complex")

    def test_one_of_several_lists(self):
        code = """
import jwt
names = ["RS256"] if old else ["ES256"]
jwt.decode(token, key, algorithms=names)
"""
        self.assertEqual(algorithms(code), ("8 ECDSA, 8 RSA", None))

    def test_a_default_beside_an_unknown_object(self):
        name, const = crypto_flow.Name, crypto_flow.Const
        default = crypto_flow.Assign(target=name(name="kind"), value=const(value="md5"))
        nodes = [
            crypto_flow.Import(name="new", target="hashlib.new"),
            crypto_flow.Import(name="os", target="os"),
            crypto_flow.Assign(
                target=crypto_flow.Table(pairs=[(const(value="KIND"), default)]),
                value=crypto_flow.Attr(base=name(name="os"), name="environ"),
            ),
            crypto_flow.Call(1, 1, name(name="new"), [name(name="kind")]),
        ]
        found = crypto_flow.Flow(crypto_python.RULES).run(nodes)
        self.assertEqual([use.algorithm for use in found], ["MD5"])

    def test_an_options_object_that_is_taken_apart(self):
        name = crypto_flow.Name
        for given, expected in (
            (["md5", None], ["MD5", "SHA-1"]),
            (["md5"], ["MD5"]),
            (["md5", "sha256"], ["MD5", "SHA-2"]),
        ):
            default = crypto_flow.Assign(
                target=name(name="kind"), value=crypto_flow.Const(value="sha1")
            )
            key = crypto_flow.Const(value="k")
            body = [
                crypto_flow.Assign(
                    target=crypto_flow.Table(pairs=[(key, default)]),
                    value=name(name="options"),
                ),
                crypto_flow.Call(1, 1, name(name="new"), [name(name="kind")]),
            ]
            nodes = [
                crypto_flow.Import(name="new", target="hashlib.new"),
                crypto_flow.Function(
                    name="use", parameters=[("options", None)], body=body
                ),
            ]
            for text in given:
                value = crypto_flow.Const(value=text)
                table = crypto_flow.Table(pairs=[(key, value)] if text else [])
                nodes.append(crypto_flow.Call(2, 1, name(name="use"), [table]))
            found = crypto_flow.Flow(crypto_python.RULES).run(nodes)
            self.assertEqual(sorted(use.algorithm for use in found), expected)

    def test_many_objects_of_one_class_hide_nothing(self):
        head = "class T:\n def __init__(self, n, c): self.name = n; self.code = c\n"
        head += " def set(self, c):\n  self.code = c\n  return self\n"
        head += "def new_t(n, c): return T(n, c)\n"
        for call in ("T('n{0}', {0})", "new_t('n{0}', {0})", "T('n', 0).set({0})"):
            for count in (300, 1200):
                lines = "".join(f" v{n} = {call.format(n)}\n" for n in range(count))
                code = f"{head}if x:\n{lines}def f():\n{lines} new('sha1')\nnew('md5')"
                with self.subTest(call, count=count):
                    end = count * 2 + 13
                    found, problem = algorithms(code)
                    self.assertEqual(found, f"{end} SHA-1, {end + 1} MD5")
                    self.assertIn(problem, ("too-complex", None)[count < 900 :])

    def test_objects_of_a_library_are_new_in_each_pass(self):
        code = "import hmac\nclass P:\n def __init__(self, h): self.h = h\n"
        code += " def run(self): return hmac.new(b'', b'', self.h)\n"
        code += "P(hashlib.sha256()).run()\n" * 70
        self.assertEqual(algorithms(code)[1], None)

    def test_a_class_that_makes_itself_comes_to_an_end(self):
        code = """
class T:
 def __init__(self, x, y):
  self.a = x
  self.b = self.f(x)
 def f(self, x):
  if q: return x
  return self.m(self.m(self.a))
 def g(self, x): return T(self.h(self.a), self.a)
 def h(self, x):
  self.a = x
  return self.f(x)
 def m(self, x):
  x = self.b
  self.a = self.g(self.f(x))
  return x
hashlib.new(T("md5", None).f(1).a)
"""
        self.assertEqual(algorithms(code)[1], None)

    def test_a_label_ends_an_outer_loop(self):
        def put(text):
            name = crypto_flow.Name(name="kind")
            return crypto_flow.Assign(target=name, value=crypto_flow.Const(value=text))

        for again, expected in ((False, ["SHA-1"]), (True, [])):
            leave = crypto_flow.Exit(loop=True, again=again, label="outer")
            inner = crypto_flow.Block(body=[put("sha1"), leave], loop=True)
            outer = crypto_flow.Block(
                body=[put("md5"), inner, put("sha256")],
                loop=True,
                endless=True,
                label="outer",
            )
            function = crypto_flow.Name(name="new")
            use = crypto_flow.Call(9, 1, function, [crypto_flow.Name(name="kind")])
            start = crypto_flow.Import(name="new", target="hashlib.new")
            found = crypto_flow.Flow(crypto_python.RULES).run([start, outer, use])
            known = [use.algorithm for use in found if use.algorithm != "unknown"]
            self.assertEqual(known, expected)

    def test_many_objects_take_bounded_time(self):
        head = "class P:\n def __init__(self, k): self.k = k\n"
        head += " def t(self, k):\n  go()\n  self.k = k\n  return self\na = P(1)\n"
        lasts = "".join(f"{' ' * n}try: pass\n{' ' * n}finally:\n" for n in range(40))
        for text in (
            head + "".join(f"a = a.t({n})\n" for n in range(1_500)),
            head + "".join(f"b{n} = P({n}); b{n}.t({n})\n" for n in range(1_000)),
            head
            + "".join(f"a.f{n} = {n}\n" for n in range(1_000))
            + "".join(f"b{n} = P(1)\n" for n in range(1_000)),
            lasts + " " * 40 + "pass\n",
        ):
            started = time.process_time()
            scan(OBJECTS + text)
            self.assertLess(time.process_time() - started, 8, text[:60])


class Hostile(unittest.TestCase):
    def test_long_chains_are_read_completely(self):
        cases = "".join(f" case {n}:\n  k{n} = 'n'\n" for n in range(4_000))
        elifs = "".join(f"elif a: k{n} = 'n'\n" for n in range(600))
        for chain in (f"match a:\n{cases}", f"if a: pass\n{elifs}"):
            code = f"import hashlib\nk = 'md5'\n{chain}hashlib.new(k)\n"
            found, _, _, problem = scan(code)
            self.assertEqual(([entry[1] for entry in found], problem), (["MD5"], None))

    def test_a_helper_can_return_what_an_earlier_call_left(self):
        for code in (
            "def pick(k): return k if k else saved\nsaved = pick('md5')",
            "def pick(k):\n global saved\n if k: saved = k\n return saved\npick('md5')",
            "T = {}\ndef pick(k):\n if k: T['k'] = k\n return T['k']\npick('md5')",
            "class P: pass\nP.k = ''\ndef pick(k):\n if k: P.k = k\n return P.k\npick('md5')",
            "T = {}\ndef pick(k):\n old = T.get('k')\n T['k'] = k\n return old or k\npick('md5')",
            "T = {}\ndef pick(k):\n T.setdefault('k', k)\n return T.get('k') or k\npick('md5')",
            "def pick(k, seen=[]):\n seen.append(k)\n for one in seen: return one\n return k\npick('md5')",
            "def last(k): return k if k else saved\ndef pick(k): return last(k)\nsaved = pick('md5')",
        ):
            with self.subTest(code=code):
                found, _, _, problem = scan(
                    f"import hashlib\n{code}\nhashlib.new(pick(''))\n"
                )
                self.assertIn("MD5", [entry[1] for entry in found])
                self.assertIsNone(problem)

    def test_a_function_can_replace_a_name_outside_itself(self):
        head = "import hashlib\nK = 'sha256'\ndef conf(k):\n global K\n K = k\n"
        for name, code, expected in (
            ("module", f"{head}conf('md5')\nhashlib.new(K)", ["MD5", "SHA-2"]),
            ("never called", f"{head}hashlib.new(K)", ["SHA-2"]),
            (
                "set again",
                f"{head}conf('md5')\nK = 'sha3_256'\nhashlib.new(K)",
                ["SHA-3"],
            ),
            (
                "read in a function",
                f"{head}def use(): hashlib.new(K)\nconf('md5')\nuse()",
                ["MD5", "SHA-2"],
            ),
            (
                "called in a function",
                f"{head}def f():\n conf('md5')\n hashlib.new(K)\nf()",
                ["MD5", "SHA-2"],
            ),
            (
                "through another function",
                f"{head}def two(k): conf(k)\ntwo('md5')\nhashlib.new(K)",
                ["MD5", "SHA-2"],
            ),
            (
                "a local name is another one",
                f"{head}def f():\n K = 'sha3_256'\n conf('md5')\n hashlib.new(K)\nf()",
                ["SHA-3"],
            ),
            (
                "fixed text",
                "import hashlib\nK = 'sha256'\ndef weak():\n global K\n K = 'md5'\nweak()\nhashlib.new(K)",
                ["MD5", "SHA-2"],
            ),
            (
                "no value before",
                "import hashlib\ndef conf(k):\n global K\n K = k\nconf('md5')\nhashlib.new(K)",
                ["MD5"],
            ),
            (
                "nonlocal",
                "import hashlib\ndef f():\n K = 'sha256'\n def conf(k):\n  nonlocal K\n  K = k\n conf('md5')\n hashlib.new(K)\nf()",
                ["MD5", "SHA-2"],
            ),
            (
                "constructor",
                "import hashlib\nK = 'sha256'\nclass C:\n def __init__(self, k):\n  global K\n  K = k\nC('md5')\nhashlib.new(K)",
                ["MD5", "SHA-2"],
            ),
            (
                "global below a local name, read there",
                "import hashlib\nK = 'sha256'\ndef f():\n K = 'sha3_256'\n def conf(k):\n  global K\n  K = k\n conf('md5')\n hashlib.new(K)\nf()",
                ["SHA-3"],
            ),
            (
                "global below a local name, read in the module",
                "import hashlib\nK = 'sha256'\ndef f():\n K = 'sha3_256'\n def conf(k):\n  global K\n  K = k\n conf('md5')\nf()\nhashlib.new(K)",
                ["MD5", "SHA-2"],
            ),
            (
                "passed on below a local name, read there",
                f"{head}def f():\n K = 'sha3_256'\n def on(): conf('md5')\n on()\n hashlib.new(K)\nf()",
                ["SHA-3"],
            ),
            (
                "passed on below a local name, read in the module",
                f"{head}def f():\n K = 'sha3_256'\n def on(): conf('md5')\n on()\nf()\nhashlib.new(K)",
                ["MD5", "SHA-2"],
            ),
            (
                "function in a branch",
                f"{head}if x:\n K = 'sha3_256'\n def f():\n  conf('md5')\n  hashlib.new(K)\n f()",
                ["MD5", "SHA-3"],
            ),
        ):
            with self.subTest(name=name):
                _, entries, _, problem = scan(code)
                names = {entry["algorithm"] for entry in entries}
                self.assertEqual(sorted(names), expected)
                self.assertIsNone(problem)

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

    def test_many_returns_take_bounded_time(self):
        code = "import hashlib\ndef f(x):\n k='md5'\n" + " if x: return k\n" * 20_000
        start = time.process_time()
        found, _, _, problem = scan(f"{code} hashlib.new(k)\n")
        self.assertLess(time.process_time() - start, 8)
        self.assertEqual(([entry[1] for entry in found], problem), (["MD5"], None))

    def test_a_list_that_grows_in_branches_is_read_once(self):
        for step, problem in (
            ("    if x: a = [*a, 's']\n", "too-complex"),
            ("    a = [*a, 's']\n", None),
        ):
            for count in (40, 3_000):
                code = f"import hashlib\ndef f(x):\n    a = ['md5']\n{step * count}"
                start = time.process_time()
                found, _, _, told = scan(f"{code}    hashlib.new(a)\n")
                self.assertLess(time.process_time() - start, 10)
                self.assertEqual([entry[1] for entry in found], ["MD5"])
                self.assertEqual(told, problem if count > 40 else None)

    def test_ways_out_of_nested_loops_take_bounded_memory(self):
        java = "import java.security.*; class A { void f(int[] x) throws Exception { %s } }"
        way = "for (int a : x) { try { if (a > 1) break; if (a > 2) continue; } finally { "
        body = way * 12 + 'MessageDigest.getInstance("MD5");' + "} }" * 12
        lines = ["import hashlib", "def f(x):"]
        for depth in range(1, 25, 2):
            for line in (
                "for a in x:",
                " try:",
                "  if a > 1: break",
                "  if a > 2: continue",
                " finally:",
            ):
                lines.append(" " * depth + line)
        lines.append(" " * 25 + "hashlib.new('md5')")
        for path, code in (("A.java", java % body), ("a.py", "\n".join(lines))):
            with self.subTest(path=path):
                tracemalloc.start()
                try:
                    found, _, _, problem = scan(code, path)
                    peak = tracemalloc.get_traced_memory()[1]
                finally:
                    tracemalloc.stop()
                self.assertLess(peak, 10_000_000)
                self.assertEqual([entry[1] for entry in found], ["MD5"])
                self.assertIsNone(problem)

    def test_a_choice_that_is_cut_is_said(self):
        for count, expected in ((90, None), (400, "too-complex")):
            names = ", ".join(f"'n{i}': 'x{i}'" for i in range(count))
            code = (
                f"import hashlib\nT = {{{names}, 'last': 'md5'}}\nhashlib.new(T[x])\n"
            )
            self.assertEqual(scan(code)[3], expected)
            self.assertIsNone(scan(code.replace("hashlib.new", "print"))[3])

    def test_the_collector_is_on_again_after_each_file(self):
        self.assertTrue(gc.isenabled())
        for content in (b"import hashlib", b"import hashlib\nx = " + b"(" * 5_000):
            crypto_registry.analyze(crypto_python, "a.py", content)
            self.assertTrue(gc.isenabled())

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
