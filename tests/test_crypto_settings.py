"""Certificates, keys, TLS and SSH settings and manifests, all of them fictional.

Keys and certificates are built here from made-up numbers, so no real key is in Git.
"""

import base64
import gc
import itertools
import json
import random
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from fnmatch import fnmatchcase
from pathlib import Path
from unittest import mock

from blackscope import crypto_catalog as catalog
from blackscope import crypto_registry, crypto_scan, crypto_settings
from blackscope import crypto_settings_keys as keys
from blackscope import crypto_settings_lists as lists
from blackscope import crypto_settings_manifests as manifests
from blackscope import crypto_settings_servers as servers

VULNERABLE, OUTDATED, MODERN = "quantum-vulnerable", "outdated", "post-quantum"
EXCHANGE, SIGNATURE = "key-exchange-or-encryption", "signature"


def scan(path, content):
    """(findings as (line, algorithm, classes, purpose), all entries, hints, problem)"""
    content = content.encode() if isinstance(content, str) else content
    if crypto_registry.choose(path, content[:4096]) is not crypto_settings:
        return set(), [], [], None
    entries, hints, problem = crypto_scan.examine(path, content)
    found = {
        (e["line"], e["algorithm"], "+".join(e["classes"]), e["purpose"])
        for e in entries
        if e["classes"]
    }
    return found, entries, hints, problem


def names(path, content):
    return {(line, name) for line, name, _, _ in scan(path, content)[0]}


# --- A small DER writer ---------------------------------------------------------------


def der(tag, *parts):
    data = b"".join(parts)
    size = len(data)
    if size < 128:
        return bytes([tag, size]) + data
    count = (size.bit_length() + 7) // 8
    return bytes([tag, 0x80 | count]) + size.to_bytes(count) + data


def seq(*parts):
    return der(0x30, *parts)


def number(value):
    return der(2, value.to_bytes(value.bit_length() // 8 + 1))


def oid(text):
    first, second, *rest = map(int, text.split("."))
    data = b""
    for value in (first * 40 + second, *rest):
        digits = [value & 0x7F]
        while value := value >> 7:
            digits.append(0x80 | value & 0x7F)
        data += bytes(reversed(digits))
    return der(6, data)


def bits(data):
    return der(3, b"\0", data)


NULL = der(5)
RSA, EC, PSS = "1.2.840.113549.1.1.1", "1.2.840.10045.2.1", "1.2.840.113549.1.1.10"
RSA_SHA256, RSA_SHA1 = "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.5"
RSA_MD5, ECDSA_SHA256 = "1.2.840.113549.1.1.4", "1.2.840.10045.4.3.2"
P256, P192 = "1.2.840.10045.3.1.7", "1.2.840.10045.3.1.1"
ED25519, X25519 = "1.3.101.112", "1.3.101.110"
MLDSA65, MLKEM768 = "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.4.2"
SLHDSA = "2.16.840.1.101.3.4.3.20"


def modulus(size):
    """A made-up number of the right length. It is not the product of two primes."""
    return (1 << size - 1) + 12345


def rsa_key(size=2048):
    return seq(seq(oid(RSA), NULL), bits(seq(number(modulus(size)), number(65537))))


def plain_key(name, *parameters):
    return seq(seq(oid(name), *parameters), bits(b"fictional key bytes"))


def extension(name, value):
    return seq(oid(name), der(4, value))


def certificate(key, signer=RSA_SHA256, *, years=1, extensions=(), parameters=NULL):
    signed = seq(oid(signer), parameters) if parameters else seq(oid(signer))
    body = [
        der(0xA0, number(2)),
        number(7),
        signed,
        seq(),
        seq(der(0x17, b"260101000000Z"), der(0x17, b"%d0101000000Z" % (26 + years))),
        seq(),
        key,
    ]
    if extensions:
        body.append(der(0xA3, seq(*extensions)))
    return seq(seq(*body), signed, bits(b"fictional signature"))


CA = extension("2.5.29.19", seq(der(1, b"\xff")))
NOT_CA = extension("2.5.29.19", seq())
CODE = extension("2.5.29.37", seq(oid("1.3.6.1.5.5.7.3.3")))
WEB = extension("2.5.29.37", seq(oid("1.3.6.1.5.5.7.3.1")))
AGREE_ONLY = extension("2.5.29.15", der(3, b"\3\x08"))


def pem(label, data):
    text = base64.encodebytes(data).decode()
    return f"-----BEGIN {label}-----\n{text}-----END {label}-----\n"


PRIVATE = "PRIVATE" + " KEY"


def private(kind=RSA, *parameters, key=None):
    inner = key or seq(number(0), number(modulus(2048)), number(65537))
    return seq(number(0), seq(oid(kind), *(parameters or (NULL,))), der(4, inner))


def ssh_fields(*fields):
    return b"".join(len(field).to_bytes(4) + field for field in fields)


def ssh_public(name, *fields):
    data = ssh_fields(name.encode(), *fields)
    return f"{name} {base64.b64encode(data).decode()} someone@host.example\n"


class Certificates(unittest.TestCase):
    def one(self, data, path="tls/server.pem", label="CERTIFICATE"):
        for name, content in (
            (path, pem(label, data)),
            (path.replace(".pem", ".der"), data),
        ):
            with self.subTest(name):
                found, entries, _, problem = scan(name, content)
                self.assertIsNone(problem)
                self.assertEqual(len(entries), 1)
        return entries[0]

    def check(self, entry, algorithm, classes, purpose="certificate", **parameters):
        self.assertEqual(entry["algorithm"], algorithm)
        self.assertEqual("+".join(entry["classes"]), classes)
        self.assertEqual(entry["purpose"], purpose)
        self.assertEqual(entry["parameters"], parameters)

    def test_classical_certificates(self):
        both = f"{VULNERABLE}+{OUTDATED}"
        entry = self.one(certificate(rsa_key()))
        self.check(entry, "RSA", VULNERABLE, key_bits=2048, signature_hash="SHA-2")
        entry = self.one(certificate(rsa_key(1024)))
        self.check(entry, "RSA", both, key_bits=1024, signature_hash="SHA-2")
        entry = self.one(certificate(rsa_key(), RSA_SHA1))
        self.check(entry, "RSA", both, key_bits=2048, signature_hash="SHA-1")
        entry = self.one(certificate(rsa_key(), RSA_MD5))
        self.check(entry, "RSA", both, key_bits=2048, signature_hash="MD5")
        curve = plain_key(EC, oid(P256))
        entry = self.one(certificate(curve, ECDSA_SHA256, parameters=None))
        self.check(entry, "ECDSA", VULNERABLE, curve="P-256", signature_hash="SHA-2")
        curve = plain_key(EC, oid(P192))
        entry = self.one(certificate(curve, ECDSA_SHA256, parameters=None))
        self.check(entry, "ECDSA", both, curve="P-192", signature_hash="SHA-2")
        entry = self.one(certificate(plain_key(ED25519), ED25519, parameters=None))
        self.check(entry, "Ed25519", VULNERABLE)

    def test_a_curve_key_that_may_only_agree_on_keys(self):
        curve = plain_key(EC, oid(P256))
        entry = self.one(certificate(curve, extensions=[AGREE_ONLY]))
        self.assertEqual(entry["algorithm"], "ECDH")

    def test_post_quantum_certificates(self):
        entry = self.one(certificate(plain_key(MLDSA65), MLDSA65, parameters=None))
        self.check(entry, "ML-DSA", MODERN, set="ML-DSA-65")
        entry = self.one(certificate(plain_key(SLHDSA), SLHDSA, parameters=None))
        self.check(entry, "SLH-DSA", MODERN, set="SLH-DSA-SHA2-128s")
        for name, algorithm in (
            ("1.2.840.113549.1.9.16.3.17", "LMS"),
            ("1.3.6.1.5.5.7.6.34", "XMSS"),
            ("1.3.6.1.5.5.7.6.35", "XMSS"),
            ("1.3.6.1.5.5.7.6.45", "ML-DSA hybrid"),
        ):
            entry = self.one(certificate(plain_key(name), name, parameters=None))
            self.check(entry, algorithm, MODERN)

    def test_a_chain_is_as_strong_as_its_signature(self):
        entry = self.one(certificate(plain_key(MLDSA65), RSA_SHA256))
        self.check(entry, "RSA", VULNERABLE, signature_hash="SHA-2")
        self.assertEqual(entry["note"], keys.OTHER_SIGNER)
        entry = self.one(certificate(rsa_key(), MLDSA65, parameters=None))
        self.check(entry, "RSA", VULNERABLE, key_bits=2048)
        self.assertEqual(entry["note"], keys.MODERN_SIGNER)
        entry = self.one(certificate(plain_key(MLKEM768), MLDSA65, parameters=None))
        self.check(entry, "ML-KEM", MODERN, set="ML-KEM-768")

    def test_the_hash_of_rsa_pss_is_in_the_parameters(self):
        sha256 = seq(oid("2.16.840.1.101.3.4.2.1"))
        for parameters, hashed in (
            (seq(der(0xA0, sha256)), "SHA-2"),
            (seq(), "SHA-1"),
        ):
            entry = self.one(certificate(rsa_key(), PSS, parameters=parameters))
            self.assertEqual(entry["parameters"]["signature_hash"], hashed)

    def test_what_must_hold_for_many_years(self):
        for lasting, options in (
            (True, {"extensions": [CA]}),
            (True, {"extensions": [CODE]}),
            (True, {"years": 6}),
            (False, {"extensions": [NOT_CA, WEB]}),
            (False, {"years": 5}),
            (False, {}),
        ):
            with self.subTest(options):
                entry = self.one(certificate(rsa_key(), **options))
                self.assertEqual(entry["parameters"].get("long_lived"), lasting or None)

    def test_an_unknown_algorithm_is_not_guessed(self):
        entry = self.one(certificate(plain_key("1.2.3.4.5"), "1.2.3.4.6"))
        self.check(entry, "unknown", "unknown")

    def test_requests_lists_and_bundles(self):
        body = seq(number(0), seq(), rsa_key(), der(0xA0))
        request = seq(body, seq(oid(RSA_SHA256), NULL), bits(b"fictional"))
        entry = self.one(request, "tls/new.pem", "CERTIFICATE REQUEST")
        self.check(entry, "RSA", VULNERABLE, key_bits=2048, signature_hash="SHA-2")
        self.assertEqual(entry["api"], "certificate request")
        dates = der(0x17, b"260101000000Z")
        body = seq(number(1), seq(oid(RSA_SHA1), NULL), seq(), dates)
        revoked = seq(body, seq(oid(RSA_SHA1), NULL), bits(b"fictional"))
        entry = self.one(revoked, "tls/revoked.pem", "X509 CRL")
        self.check(
            entry,
            "RSA",
            f"{VULNERABLE}+{OUTDATED}",
            SIGNATURE,
            signature_hash="SHA-1",
        )
        inside = [certificate(rsa_key()), certificate(plain_key(ED25519), ED25519)]
        data = seq(number(1), der(0x31), seq(oid("1.2.3")), der(0xA0, *inside))
        bundle = seq(oid("1.2.840.113549.1.7.2"), der(0xA0, data))
        for path, content in (
            ("tls/chain.p7b", bundle),
            ("tls/chain.pem", pem("PKCS7", bundle)),
        ):
            self.assertEqual(names(path, content), {(1, "RSA"), (1, "Ed25519")})

    def test_a_large_bundle_is_read_in_full_or_not_at_all(self):
        small = certificate(plain_key(ED25519), ED25519, parameters=None)

        def bundle(count):
            data = seq(
                number(1), der(0x31), seq(oid("1.2.3")), der(0xA0, small * count)
            )
            return seq(oid("1.2.840.113549.1.7.2"), der(0xA0, data))

        _, entries, _, problem = scan("tls/all.p7b", bundle(2001))
        self.assertEqual((len(entries), problem), (2001, None))
        with mock.patch.object(keys, "MAX_BUNDLE", 2000):
            self.assertEqual(scan("tls/all.p7b", bundle(2001))[3], "broken-syntax")

    def test_each_block_is_on_its_own_line(self):
        first, second = certificate(rsa_key()), certificate(plain_key(ED25519), ED25519)
        text = "Fictional root\n" + pem("CERTIFICATE", first) + "\n# and a second\n"
        line = text.count("\n") + 1
        text += pem("CERTIFICATE", second)
        self.assertEqual(
            names("certs/ca-bundle.crt", text), {(2, "RSA"), (line, "Ed25519")}
        )
        self.assertEqual(
            names("certs/ca-bundle.crt", text.replace("\n", "\r\n")),
            {(2, "RSA"), (line, "Ed25519")},
        )


class Keys(unittest.TestCase):
    def test_public_keys(self):
        for data, expected in (
            (rsa_key(), ("RSA", VULNERABLE, "unknown")),
            (rsa_key(1024), ("RSA", f"{VULNERABLE}+{OUTDATED}", "unknown")),
            (plain_key(EC, oid(P256)), ("EC", VULNERABLE, "unknown")),
            (plain_key(X25519), ("X25519", VULNERABLE, EXCHANGE)),
            (plain_key(ED25519), ("Ed25519", VULNERABLE, SIGNATURE)),
            (plain_key(MLKEM768), ("ML-KEM", MODERN, EXCHANGE)),
            (plain_key(MLDSA65), ("ML-DSA", MODERN, SIGNATURE)),
            (plain_key("1.2.3.4"), ("unknown", "unknown", "unknown")),
        ):
            with self.subTest(expected):
                self.assertEqual(
                    scan("keys/a.pem", pem("PUBLIC KEY", data))[0], {(1, *expected)}
                )
                self.assertEqual(scan("keys/a.der", data)[0], {(1, *expected)})

    def test_parameters(self):
        group = seq(number(modulus(1024)), number(2))
        found = scan("tls/dhparam.pem", pem("DH PARAMETERS", group))[0]
        self.assertEqual(found, {(1, "DH", f"{VULNERABLE}+{OUTDATED}", EXCHANGE)})
        group = seq(number(modulus(3072)), number(2))
        found = scan("tls/dhparam.pem", pem("DH PARAMETERS", group))[0]
        self.assertEqual(found, {(1, "DH", VULNERABLE, EXCHANGE)})

    def test_a_private_key_shows_its_algorithm_and_nothing_else(self):
        curve = seq(number(1), der(4, b"fictional"), der(0xA0, oid(P256)))
        blob = ssh_fields(b"ssh-ed25519", b"k" * 32)
        opened = b"openssh-key-v1\0" + ssh_fields(b"none", b"none", b"")
        opened += number(1)[2:].rjust(4, b"\0") + ssh_fields(blob, b"x" * 90)
        bare = [number(0), number(modulus(2048)), *map(number, range(3, 10))]
        for label, data, expected in (
            (PRIVATE, private(), "RSA"),
            (PRIVATE, private(ED25519, key=der(4, b"k" * 32)), "Ed25519"),
            (PRIVATE, private(MLKEM768, key=b"k" * 64), "ML-KEM"),
            (f"RSA {PRIVATE}", seq(*bare), "RSA"),
            (f"EC {PRIVATE}", curve, "EC"),
            (f"OPENSSH {PRIVATE}", opened, "Ed25519"),
        ):
            with self.subTest(label, expected=expected):
                _, entries, _, problem = scan("keys/server.key", pem(label, data))
                self.assertIsNone(problem)
                self.assertEqual([e["algorithm"] for e in entries], [expected])
                # The advice for SSH is chosen by this name.
                ssh = "SSH " * label.startswith("OPENSSH")
                self.assertEqual(entries[0]["api"], f"{ssh}private key")
                self.assertLessEqual(entries[0]["parameters"].keys(), {"set"})
        for data in (private(), curve):
            self.assertEqual(len(scan("keys/server.der", data)[1]), 1)

    def test_a_short_private_key_is_outdated(self):
        inner = seq(number(0), number(modulus(1024)), number(65537))
        found, entries, _, _ = scan("a.key", pem(PRIVATE, private(key=inner)))
        self.assertEqual(found, {(1, "RSA", f"{VULNERABLE}+{OUTDATED}", "unknown")})
        self.assertEqual(entries[0]["parameters"], {"key_bits": 1024})

    def test_encrypted_keys(self):
        locked = seq(seq(oid("1.2.840.113549.1.5.13"), seq()), der(4, b"fictional"))
        for path, content in (
            ("a.key", pem(f"ENCRYPTED {PRIVATE}", locked)),
            ("a.der", locked),
        ):
            found, entries, _, problem = scan(path, content)
            self.assertEqual(found, {(1, "unknown", "unknown", "unknown")})
            self.assertEqual((entries[0]["note"], problem), (keys.LOCKED, None))
        text = pem(f"RSA {PRIVATE}", b"fictional bytes").replace(
            "-----\n", "-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\n", 1
        )
        found, _, _, problem = scan("rsa.key", text)
        self.assertEqual(found, {(1, "RSA", VULNERABLE, "unknown")})
        self.assertIsNone(problem)

    def test_nothing_of_a_key_reaches_the_result(self):
        marker = b"FICTIONAL-SECRET-MARKER"
        secret = private(ED25519, key=der(4, marker))
        for content in (pem(PRIVATE, secret), pem(PRIVATE, secret)[:-40], secret):
            text = repr(scan("a.key", content)) + repr(scan("a.pem", content))
            self.assertNotIn(marker.decode(), text)
            self.assertNotIn(base64.b64encode(marker).decode()[4:20], text)

    def test_openssh_public_keys(self):
        rsa = [b"\1\0\1", modulus(3072).to_bytes(385)]
        text = "# ssh-rsa AAAAB3NzaC1yc2E in a comment\n"
        text += ssh_public("ssh-rsa", *rsa)
        text += 'command="x" ' + ssh_public("ssh-ed25519", b"k" * 32)
        text += ssh_public("ecdsa-sha2-nistp256", b"nistp256", b"k" * 65)
        text += ssh_public("ssh-mldsa44-ed25519", b"k" * 99)
        for path in (".ssh/authorized_keys", "keys/id.pub"):
            found, entries, _, problem = scan(path, text)
            self.assertEqual(
                found,
                {
                    (2, "RSA", VULNERABLE, SIGNATURE),
                    (3, "Ed25519", VULNERABLE, SIGNATURE),
                    (4, "ECDSA", VULNERABLE, SIGNATURE),
                    (5, "ML-DSA hybrid", MODERN, SIGNATURE),
                },
            )
            self.assertIsNone(problem)
            self.assertEqual(entries[1]["column"], 13)
            self.assertNotIn("someone", repr(entries))

    def test_damaged_files_say_so(self):
        whole = pem("CERTIFICATE", certificate(rsa_key()))
        for name, content in (
            ("no end", whole[:-30]),
            ("cut", whole.replace("\n", "", 1)[:200]),
            ("not base64", whole.replace("M", "!", 3)),
            ("wrong content", pem("CERTIFICATE", b"fictional")),
            ("another end", whole.replace("END CERTIFICATE", "END X509 CERTIFICATE")),
            ("two starts", whole.splitlines()[0] + "\n" + whole),
        ):
            with self.subTest(name):
                _, entries, _, problem = scan("a.pem", content)
                self.assertIn(problem, ("broken-syntax", "unsupported-language"))
                self.assertNotIn("post-quantum", repr(entries))
        found, _, _, problem = scan("a.pem", whole + whole[:300])
        self.assertEqual(problem, "broken-syntax")
        self.assertEqual({entry[1] for entry in found}, {"RSA", "unknown"})
        data = certificate(rsa_key())
        for size in (*range(0, 300, 7), len(data) - 1):
            self.assertEqual(scan("a.der", data[:size])[3], "broken-syntax")

    def test_files_that_only_look_alike(self):
        text = "The file starts with -----BEGIN CERTIFICATE----- and so on.\n"
        for path, content in (
            ("docs/tls.md", pem("CERTIFICATE", certificate(rsa_key()))),
            ("notes.txt", text),
            ("music.key", b"PK\3\4 a presentation"),
            ("rsa_ecdsa.txt", "rsa ecdsa ed25519 sha1\n"),
            ("license.key", "a fictional license\n"),
        ):
            with self.subTest(path):
                self.assertEqual(scan(path, content)[1], [])
        entries, _, problem = scan("a.pem", text)[1:]
        self.assertEqual((entries, problem), ([], "unsupported-language"))

    def test_key_stores_are_named_as_not_read(self):
        for path in ("app/keystore.jks", "a.p12", "b.PFX"):
            self.assertEqual(
                scan(path, b"\xfe\xed")[1:], ([], [], "unsupported-key-store")
            )


HYBRID = "X25519MLKEM768"


class Nginx(unittest.TestCase):
    def test_settings_that_are_found(self):
        text = """
            http {
              ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
              server {
                listen 443 ssl;
                ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA;
                ssl_ecdh_curve "prime256v1:X25519";
                proxy_ssl_protocols SSLv3;
              }
            }
            """
        found, entries, hints, problem = scan("deploy/nginx.conf", text)
        self.assertEqual(
            found,
            {
                (3, "TLS 1.0", OUTDATED, EXCHANGE),
                (3, "TLS 1.1", OUTDATED, EXCHANGE),
                (6, "ECDH", VULNERABLE, EXCHANGE),
                (6, "RSA", VULNERABLE, EXCHANGE),
                (6, "3DES", OUTDATED, EXCHANGE),
                (7, "ECDH", VULNERABLE, EXCHANGE),
                (7, "X25519", VULNERABLE, EXCHANGE),
                (8, "SSL 3.0", OUTDATED, EXCHANGE),
            },
        )
        self.assertEqual((hints, problem), ([], None))
        entry = next(e for e in entries if e["line"] == 6)
        self.assertEqual((entry["column"], entry["api"]), (17, "ssl_ciphers"))
        self.assertEqual({e["language"] for e in entries}, {"nginx"})

    def test_what_is_not_a_finding(self):
        for text in (
            "server { listen 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve %s; }",
            "# ssl_protocols SSLv3;\nserver { listen 443 ssl; ssl_ecdh_curve %s; }",
            'add_header X "ssl_protocols SSLv3;"; ssl_ecdh_curve %s;',
            "log_format x '$ssl_protocol TLSv1 RC4'; ssl_ecdh_curve %s;",
            "server_name tlsv1.example; my_ssl_protocols TLSv1; ssl_ecdh_curve %s;",
            "ssl_ecdh_curve %s; content_by_lua_block { local x = '}' ssl_protocols }",
            "ssl_protocols TLSv1.3; ssl_ciphers ECDHE-RSA-AES128-SHA:RC4-SHA;"
            " ssl_ecdh_curve %s;",
        ):
            with self.subTest(text):
                found, _, hints, _ = scan("nginx.conf", text % HYBRID)
                self.assertEqual({name for _, name, _, _ in found}, {HYBRID})
                self.assertEqual(hints, [])

    def test_a_value_that_every_server_replaces_has_no_effect(self):
        own = "server { listen 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519; }"
        text = "http { ssl_protocols TLSv1;\n%s %s }"
        self.assertEqual(names("nginx.conf", text % (own, own)), {(2, "X25519")})
        plain = "server { listen 80; }"
        self.assertEqual(names("nginx.conf", text % (own, plain)), {(2, "X25519")})
        other = "server { listen 8443 ssl; }"
        self.assertIn((1, "TLS 1.0"), names("nginx.conf", text % (own, other)))
        unseen = "include sites/*.conf;"
        self.assertIn((1, "TLS 1.0"), names("nginx.conf", text % (own, unseen)))
        self.assertIn((1, "TLS 1.0"), names("nginx.conf", text % ("", "")))

    def test_defaults_are_hints(self):
        for text, expected in (
            ("server { listen 443 ssl; }", ["OpenSSL default groups"]),
            ("server { listen 443 quic; }", ["OpenSSL default groups"]),
            ("ssl_ecdh_curve auto;", ["OpenSSL default groups"]),
            ("ssl_ciphers HIGH:!aNULL:!MD5;", ["OpenSSL default cipher list"]),
            ("server { listen 80; }", []),
            ("server { listen 443 ssl; ssl_reject_handshake on; }", []),
            ("ssl_ecdh_curve X25519; server { listen 443 ssl; }", []),
            ("ssl_conf_command Groups X448; server { listen 443 ssl; }", []),
        ):
            with self.subTest(text):
                found, _, hints, _ = scan("nginx.conf", "http { %s }" % text)
                self.assertEqual([h["name"] for h in hints], expected)
                self.assertEqual(
                    {h["kind"] for h in hints}, set(expected and ["library-default"])
                )
                self.assertNotIn("unknown", {entry[1] for entry in found})

    def test_openssl_commands(self):
        text = f"""
            ssl_conf_command Groups X25519;
            ssl_conf_command Groups {HYBRID};
            ssl_conf_command MinProtocol TLSv1.1;
            ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
            ssl_conf_command SignatureAlgorithms RSA+SHA1:ecdsa_secp256r1_sha256:mldsa65;
            """
        found = scan("snippets/tls.conf", text)[0]
        self.assertEqual(
            found,
            {
                (3, HYBRID, MODERN, EXCHANGE),
                (4, "TLS 1.1", OUTDATED, EXCHANGE),
                (6, "RSA", f"{VULNERABLE}+{OUTDATED}", SIGNATURE),
                (6, "ECDSA", VULNERABLE, SIGNATURE),
                (6, "ML-DSA", MODERN, SIGNATURE),
            },
        )

    def test_values_from_outside_are_unknown(self):
        for value in ("${CIPHERS}", "{{ tls_ciphers }}", "$ciphers", "@CIPHERS@"):
            with self.subTest(value):
                found, entries, _, _ = scan("nginx.conf.j2", f"ssl_ciphers {value};")
                self.assertEqual(found, {(1, "unknown", "unknown", EXCHANGE)})
                self.assertEqual(entries[0]["note"], lists.VARIABLE)

    def test_dhe_needs_parameters_in_nginx(self):
        text = "ssl_ciphers DHE-RSA-AES256-GCM-SHA384;"
        notes = {e["algorithm"]: e["note"] for e in scan("nginx.conf", text)[1]}
        self.assertIn("ssl_dhparam", notes["DH"])
        text += "\nssl_dhparam dh.pem;"
        entries = scan("nginx.conf", text)[1]
        self.assertEqual({e["note"] for e in entries}, {None})
        self.assertIn((2, "DH"), names("nginx.conf", text))

    def test_broken_files_keep_what_was_read(self):
        for text in (
            "ssl_protocols TLSv1;\nserver {",
            "ssl_protocols TLSv1;\n}",
            'ssl_protocols TLSv1;\nadd_header "never closed;\nserver_name a;',
            "ssl_protocols TLSv1;\nserver_name a",
        ):
            with self.subTest(text):
                found, _, _, problem = scan("nginx.conf", text)
                self.assertEqual(problem, "broken-syntax")
                self.assertEqual({name for _, name, _, _ in found}, {"TLS 1.0"})
        deep = "ssl_protocols TLSv1;" + "server {" * 200
        found, _, _, problem = scan("nginx.conf", deep)
        self.assertEqual((len(found), problem), (1, "nested-too-deeply"))


class Apache(unittest.TestCase):
    def test_settings_that_are_found(self):
        text = """
            <IfModule mod_ssl.c>
            SSLProtocol all -SSLv3
            sslciphersuite "ECDHE-ECDSA-AES128-GCM-SHA256:\\
              RC4-SHA"
            <VirtualHost *:443>
              SSLEngine on
              SSLOpenSSLConfCmd Curves secp384r1
              SSLProxyProtocol +TLSv1.1
            </VirtualHost>
            </IfModule>
            """
        found, entries, hints, problem = scan("httpd.conf", text)
        self.assertEqual(
            found,
            {
                (3, "TLS 1.0", OUTDATED, EXCHANGE),
                (3, "TLS 1.1", OUTDATED, EXCHANGE),
                (4, "ECDH", VULNERABLE, EXCHANGE),
                (4, "ECDSA", VULNERABLE, SIGNATURE),
                (4, "RC4", OUTDATED, EXCHANGE),
                (4, "RSA", VULNERABLE, EXCHANGE),
                (8, "ECDH", VULNERABLE, EXCHANGE),
                (9, "TLS 1.1", OUTDATED, EXCHANGE),
            },
        )
        self.assertEqual((hints, problem), ([], None))
        self.assertEqual({e["language"] for e in entries}, {"apache"})

    def versions(self, words):
        return {name for _, name in names("httpd.conf", f"SSLProtocol {words}")}

    def test_protocol_signs(self):
        old = {"TLS 1.0", "TLS 1.1"}
        self.assertEqual(self.versions("all"), {"SSL 3.0", *old})
        self.assertEqual(self.versions("all -SSLv3 -TLSv1 -TLSv1.1"), set())
        self.assertEqual(self.versions("-all +TLSv1.2 +TLSv1.3"), set())
        self.assertEqual(self.versions("TLSv1 +TLSv1.1"), old)
        # Without a sign, the later word replaces the earlier one.
        self.assertEqual(self.versions("TLSv1 TLSv1.2"), set())

    def test_what_is_not_a_finding(self):
        for text in (
            "# SSLProtocol SSLv3\nSSLProtocol -all +TLSv1.3",
            "SSLProtocol TLSv1\nSSLProtocol -all +TLSv1.3",
            "SSLProtocol -all +TLSv1.3\nSSLCipherSuite RC4-SHA",
            "SSLProtocol TLSv1.3\nSSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384",
            'Header set X "SSLProtocol SSLv3"\nServerName rc4.example',
            "SSLProtocol all\n<VirtualHost a>\nSSLEngine on\nSSLProtocol TLSv1.3\n"
            "SSLOpenSSLConfCmd Groups X25519MLKEM768\n</VirtualHost>",
        ):
            with self.subTest(text):
                self.assertLessEqual(
                    {name for _, name in names("apache2.conf", text)}, {HYBRID}
                )

    def test_lines_that_continue(self):
        for end in ("\n", "\r\n", "\r"):
            text = (
                f"ServerName a{end}SSLCipherSuite RC4-\\{end}SHA{end}SSLProtocol TLSv1"
            )
            self.assertEqual(
                names("httpd.conf", text), {(2, "RC4"), (2, "RSA"), (4, "TLS 1.0")}
            )

    def test_a_condition_may_be_false(self):
        text = "SSLProtocol TLSv1\n<IfDefine NEW>\nSSLProtocol TLSv1.3\n</IfDefine>"
        self.assertEqual(names("httpd.conf", text), {(1, "TLS 1.0")})

    def test_the_last_openssl_command_wins_under_any_name(self):
        curves, new = "SSLOpenSSLConfCmd Curves X%s\n", "SSLOpenSSLConfCmd Groups "
        text = curves % "25519" + new + HYBRID + "\n"
        self.assertEqual(names("httpd.conf", text), {(2, HYBRID)})
        text += curves % "448"
        self.assertEqual(names("httpd.conf", text), {(3, "X448")})
        text += f"<IfDefine NEW>\n{new}P-256\n</IfDefine>\n"
        self.assertEqual(names("httpd.conf", text), {(3, "X448"), (5, "ECDH")})

    def test_defined_values(self):
        text = 'Define P "TLSv1"\nSSLProtocol ${P}\nSSLCipherSuite ${UNSEEN}'
        self.assertEqual(names("httpd.conf", text), {(2, "TLS 1.0"), (3, "unknown")})

    def test_defaults_and_broken_files(self):
        _, _, hints, problem = scan("a.conf", "<VirtualHost a>\nSSLEngine on")
        self.assertEqual([h["name"] for h in hints], ["OpenSSL default groups"])
        self.assertEqual(problem, "broken-syntax")


class OpenSSL(unittest.TestCase):
    CHAIN = "openssl_conf = init\n[init]\nssl_conf = all\n[all]\nsystem_default = tls\n"

    def test_settings_that_are_found(self):
        text = self.CHAIN + (
            "[tls]\nMinProtocol = TLSv1 # old\nCipherString = kRSA+AES:!kDHE\n"
            "Groups = P-256\n[req]\ndefault_bits = 1024\ndefault_md = sha1\n"
        )
        found, entries, hints, problem = scan("etc/openssl.cnf", text)
        self.assertEqual(
            found,
            {
                (7, "TLS 1.0", OUTDATED, EXCHANGE),
                (8, "RSA", VULNERABLE, EXCHANGE),
                (9, "ECDH", VULNERABLE, EXCHANGE),
                (11, "RSA", f"{VULNERABLE}+{OUTDATED}", "certificate"),
                (12, "SHA-1", OUTDATED, "certificate"),
            },
        )
        self.assertEqual((hints, problem), ([], None))
        self.assertEqual({e["language"] for e in entries}, {"openssl"})

    def test_what_is_not_a_finding(self):
        for text in (
            "[tls]\n# MinProtocol = TLSv1\nMinProtocol = TLSv1.2",
            "[tls]\nMinProtocol = TLSv1\nMinProtocol = TLSv1.2",
            f"[tls]\nGroups = {HYBRID}\nMinProtocol = TLSv1.3",
            "[tls]\nMinProtocol = TLSv1.2\n[unused]\nMinProtocol = SSLv3",
            "[req]\ndefault_md = sha256\n[tls]\nMinProtocol = TLSv1.2",
            "[req_dn]\nCN = MinProtocol TLSv1 rsa\n[tls]\nMinProtocol = TLSv1.3",
            '[tls]\nMinProtocol = TLSv1.2\n[x]\nnote = "default_md = md5"',
        ):
            with self.subTest(text):
                found = names("openssl.cnf", self.CHAIN + text)
                self.assertLessEqual({name for _, name in found}, {HYBRID})

    def test_variables_and_sections(self):
        text = "[low]\nv = TLSv1.1\n[tls]\nMinProtocol = $low::v\nGroups = $ENV::G\n"
        self.assertEqual(names("a.cnf", text), {(4, "TLS 1.1"), (5, "unknown")})

    def test_versions(self):
        for text, expected in (
            ("MinProtocol = SSLv3\nMaxProtocol = TLSv1", {"SSL 3.0"}),
            ("MaxProtocol = TLSv1.1", {"TLS 1.1"}),
            ("a.MinProtocol = DTLSv1\nb.MinProtocol = TLSv1.2", {"TLS 1.1"}),
            ("Protocol = -ALL, TLSv1, TLSv1.2", {"TLS 1.0"}),
            ("Protocol = ALL,-SSLv3", {"TLS 1.0", "TLS 1.1"}),
            ("Protocol = ALL,-SSLv3,-TLSv1,-TLSv1.1", set()),
            ("Protocol = ALL,-SSLv3,-TLSv1,-DTLSv1", {"TLS 1.1"}),
            ("Protocol = -SSLv3", set()),
        ):
            with self.subTest(text):
                found = names("openssl.cnf", "[tls]\n" + text)
                self.assertEqual({name for _, name in found}, expected)

    def test_defaults_are_hints(self):
        _, _, hints, _ = scan(
            "openssl.cnf", "[tls]\nCipherString = DEFAULT@SECLEVEL=2\nGroups=DEFAULT"
        )
        self.assertEqual(
            [h["name"] for h in hints],
            ["OpenSSL default cipher list", "OpenSSL default groups"],
        )

    def test_a_lowest_version_is_one_result(self):
        for text, note in (
            ("MinProtocol = SSLv3", catalog.NEWER_TOO),
            ("MinProtocol = TLSv1", catalog.NEWER_TOO),
            ("MinProtocol = TLSv1\nMaxProtocol = TLSv1.2", catalog.NEWER_TOO),
            ("MinProtocol = TLSv1\nMaxProtocol = TLSv1", None),
            ("MinProtocol = TLSv1.1", None),
            ("MinProtocol = TLSv1.2", None),
        ):
            with self.subTest(text):
                (entry,) = scan("openssl.cnf", "[tls]\n" + text)[1]
                self.assertEqual(entry["note"], note)

    def test_protocol_without_all_changes_the_default(self):
        for value, count in (("-SSLv3", 1), ("TLSv1.2", 1), ("-ALL,TLSv1.2", 0)):
            hints = scan("openssl.cnf", f"[tls]\nProtocol = {value}")[2]
            self.assertEqual(
                [h["name"] for h in hints],
                ["OpenSSL default protocol versions"] * count,
            )

    def test_a_database_file_with_the_same_ending(self):
        entries, hints, problem = scan("my.cnf", "[mysqld]\nport = 3306\n")[1:]
        self.assertEqual((entries, hints, problem), ([], [], "unsupported-language"))


class OpenSSH(unittest.TestCase):
    def test_settings_that_are_found(self):
        text = """
            KexAlgorithms diffie-hellman-group1-sha1,ecdh-sha2-nistp256
            Ciphers aes256-ctr,3des-cbc
            HostKeyAlgorithms ssh-ed25519,ssh-rsa
            RequiredRSASize 1024
            Match User old
              PubkeyAcceptedAlgorithms=ssh-dss
            """
        both = f"{VULNERABLE}+{OUTDATED}"
        found, entries, hints, problem = scan("etc/ssh/sshd_config", text)
        self.assertEqual(
            found,
            {
                (2, "DH", both, EXCHANGE),
                (2, "SHA-1", OUTDATED, EXCHANGE),
                (2, "ECDH", VULNERABLE, EXCHANGE),
                (3, "3DES", OUTDATED, EXCHANGE),
                (4, "Ed25519", VULNERABLE, SIGNATURE),
                (4, "RSA", both, SIGNATURE),
                (5, "RSA", both, SIGNATURE),
                (7, "DSA", both, SIGNATURE),
            },
        )
        self.assertEqual((hints, problem), ([], None))
        self.assertEqual({e["language"] for e in entries}, {"openssh"})

    def test_what_is_not_a_finding(self):
        modern = "KexAlgorithms mlkem768x25519-sha256\n"
        for text in (
            modern + "KexAlgorithms diffie-hellman-group1-sha1",
            modern + "# Ciphers 3des-cbc",
            modern + "Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com",
            modern + "MACs hmac-sha1,hmac-md5",
            modern + "HostKey /etc/ssh/ssh_host_rsa_key",
            modern + "Banner /etc/ssh/ssh-dss # Ciphers 3des-cbc",
            modern + "HostKeyAlgorithms ssh-mldsa44-ed25519",
            modern + "RequiredRSASize 3072",
        ):
            with self.subTest(text):
                found = scan("sshd_config", text)[0]
                self.assertEqual({classes for _, _, classes, _ in found}, {MODERN})

    def test_the_hash_of_a_fingerprint(self):
        text = "FingerprintHash md5\nFingerprintHash sha256"
        found = scan("sshd_config.d/a.conf", text)[0]
        self.assertEqual(found, {(1, "MD5", OUTDATED, "unknown")})
        text = "FingerprintHash sha256\nFingerprintHash md5"
        self.assertEqual(scan("sshd_config.d/a.conf", text)[0], set())

    def test_sntrup_is_not_a_nist_standard(self):
        text = "KexAlgorithms sntrup761x25519-sha512@openssh.com"
        found, entries, _, _ = scan("sshd_config", text)
        self.assertEqual(found, {(1, "sntrup761x25519-sha512", MODERN, EXCHANGE)})
        self.assertIn("not a NIST standard", entries[0]["note"])

    def test_lists_that_change_the_default(self):
        for value, expected in (
            ("+diffie-hellman-group14-sha256", {"DH"}),
            ("-diffie-hellman-group14-sha1", set()),
            ("^curve25519-sha256", {"X25519"}),
        ):
            found, _, hints, _ = scan("ssh_config", f"KexAlgorithms {value}")
            self.assertEqual({name for _, name, _, _ in found}, expected)
            self.assertEqual(
                [h["name"] for h in hints], ["OpenSSH default KexAlgorithms"]
            )

    def test_a_file_without_key_exchange_uses_the_default(self):
        hints = scan("sshd_config", "PermitRootLogin no\n")[2]
        self.assertEqual([h["name"] for h in hints], ["OpenSSH default KexAlgorithms"])
        self.assertEqual(scan("sshd_config.d/a.conf", "PermitRootLogin no\n")[2], [])

    def test_blocks_of_a_client(self):
        text = "Host a\n Ciphers 3des-cbc\nHost *\n Ciphers aes256-ctr\nHost b\n %s"
        text %= "Ciphers arcfour"
        self.assertEqual(names(".ssh/config", text), {(2, "3DES")})

    def test_patterns(self):
        text = "PubkeyAcceptedAlgorithms rsa-sha2-*,sk-*"
        self.assertEqual(
            names("sshd_config", text), {(1, "RSA"), (1, "Ed25519"), (1, "ECDSA")}
        )


class Lists(unittest.TestCase):
    def ciphers(self, text):
        listed = lists.ciphers(text)
        found = {n.algorithm for n in listed.found if catalog.classify(n[0], n[2])}
        return found, listed.default

    def test_openssl_cipher_lists(self):
        for text, expected, default in (
            ("RC4-SHA:!RC4", set(), False),
            ("!RC4:RC4-SHA", set(), False),
            ("RC4-SHA:-RC4:RC4-SHA", {"RSA", "RC4"}, False),
            ("EECDH+AESGCM:EDH+AESGCM", {"ECDH", "DH"}, False),
            ("ECDHE-RSA-AES128-SHA:+RC4:+3DES", {"ECDH", "RSA"}, False),
            ("kRSA+3DES:!3DES:ECDHE", {"ECDH"}, False),
            ("HIGH:!aNULL:!MD5:!3DES", set(), True),
            ("DEFAULT:!RC4", set(), True),
            ("ECDHE:HIGH:@STRENGTH", {"ECDH"}, True),
            ("PSK-AES128-GCM-SHA256", set(), False),
            ("NULL-SHA256", {"RSA", "NULL cipher"}, False),
            ("ECDHE-RSA-NULL-SHA", {"ECDH", "RSA", "NULL cipher"}, False),
            ("eNULL", {"NULL cipher"}, True),
            ("ALL:COMPLEMENTOFALL", {"NULL cipher"}, True),
            ("NULL-SHA:!eNULL", set(), False),
            ("ECDHE:!NULL", {"ECDH"}, False),
            ("HIGH:!aNULL:!eNULL", set(), True),
            ("AES256-GCM-SHA384", {"RSA"}, False),
            ("DHE-DSS-AES128-SHA", {"DH", "DSA"}, False),
            ("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", {"ECDH", "ECDSA"}, False),
            ("TLS_RSA_WITH_RC4_128_MD5", {"RSA", "RC4"}, False),
            ("TLS_AES_128_GCM_SHA256", set(), False),
            ("EXP-RC2-CBC-MD5", {"RSA", "RC2"}, False),
            ("LOW:!DES", set(), False),
            ("nothing-that-exists", {"unknown"}, False),
        ):
            with self.subTest(text):
                self.assertEqual(self.ciphers(text), (expected, default))

    def test_a_long_list_is_read_to_its_end(self):
        """Suites of one kind, more than any real list holds."""
        many = ":".join(["ECDHE-RSA-AES128-GCM-SHA256", "!MD5"] * 2000)
        self.assertEqual(self.ciphers(many), ({"ECDH", "RSA"}, False))
        self.assertEqual(
            self.ciphers(f"{many}:RC4-SHA"), ({"ECDH", "RSA", "RC4"}, False)
        )
        self.assertEqual(self.ciphers(f"{many}:-ECDHE"), (set(), False))
        self.assertTrue(lists.ciphers(many).complete)
        self.assertFalse(lists.ciphers(many + ":RC4" * 2000).complete)

    def test_patterns_mean_the_same_as_one_by_one(self):
        chosen = random.Random(7)
        known = (*lists.SSH_KEYS, *lists.SSH_EXCHANGES, *lists.SSH_CIPHERS)
        patterns = lists.Patterns(known)
        for _ in range(3000):
            text = "".join(
                chosen.choice(("*", "?", "", letter, letter, letter, letter))
                for letter in chosen.choice(known)
            )
            start, end = sorted(chosen.choices(range(len(text) + 1), k=2))
            text = text[:start] + chosen.choice(("*", "**", "?*", "")) + text[end:]
            bits = patterns.matching(text)
            found = [name for name, bit in patterns.names.items() if bits & bit]
            self.assertEqual(
                found, [name for name in known if fnmatchcase(name, text)], text
            )

    def test_groups(self):
        for text, expected, default in (
            (f"*{HYBRID}/*X25519:P-256", {HYBRID, "X25519", "ECDH"}, False),
            ("X25519:P-256:-X25519", {"ECDH"}, False),
            ("DEFAULT:-ffdhe2048", set(), True),
            ("?SecP256r1MLKEM768", {"SecP256r1MLKEM768"}, False),
            ("X25519Kyber768Draft00", {"Kyber"}, False),
            ("MLKEM1024", {"ML-KEM"}, False),
            ("ffdhe3072:sect283k1", {"DH", "ECDH"}, False),
            ("made-up-group", {"unknown"}, False),
        ):
            with self.subTest(text):
                listed = lists.groups(text)
                found = {named.algorithm for named in listed.found}
                self.assertEqual((found, listed.default), (expected, default))

    def test_a_fallback_beside_a_hybrid_says_so(self):
        found = {n.algorithm: n.note for n in lists.groups(f"{HYBRID}:X25519").found}
        self.assertEqual(found, {HYBRID: None, "X25519": catalog.FALLBACK})
        self.assertIsNone(lists.groups("X25519").found[0].note)

    def test_every_word_is_in_the_catalog(self):
        for names_, read in (
            (lists.SSH_KEYS, lists._ssh_key),
            (lists.SSH_EXCHANGES, lists.ssh_exchange),
            (lists.SSH_CIPHERS, lists._ssh_cipher),
        ):
            for name in names_:
                self.assertTrue(read(name), name)


class Rulings(unittest.TestCase):
    """What the contract says about files, defaults and lists that are not read in full."""

    def test_a_file_that_a_setting_names_is_a_hint(self):
        for path, text, name in (
            ("nginx.conf", "ssl_certificate rsa.pem;", "ssl_certificate"),
            ("nginx.conf", "server { ssl_certificate $x; }", "ssl_certificate"),
            ("httpd.conf", "SSLCertificateFile rsa.pem", "SSLCertificateFile"),
            ("ssh_config.d/a.conf", "IdentityFile ~/.ssh/id_rsa", "IdentityFile"),
            ("sshd_config.d/a.conf", "HostKey /etc/ssh_host_rsa_key", "HostKey"),
        ):
            with self.subTest(text):
                _, entries, hints, problem = scan(path, text)
                self.assertEqual((entries, problem), ([], None))
                self.assertEqual(
                    [(h["name"], h["kind"], h["note"]) for h in hints],
                    [(name, "loaded-key", servers.KEY_FILE)],
                )

    def test_a_default_says_that_the_version_decides(self):
        for path, text in (
            ("nginx.conf", "server { listen 443 ssl; }"),
            ("sshd_config", "Port 22"),
        ):
            (hint,) = scan(path, text)[2]
            self.assertEqual(
                (hint["kind"], hint["note"]), ("library-default", servers.INSTALLED)
            )

    def test_a_hybrid_in_another_setting_is_mentioned(self):
        text = f"ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\nssl_ecdh_curve {HYBRID}%s;"
        notes = {e["algorithm"]: e["note"] for e in scan("nginx.conf", text % "")[1]}
        self.assertEqual(notes["ECDH"], servers.BESIDE)
        self.assertIsNone(notes["RSA"])
        text %= ":X25519"
        notes = {e["algorithm"]: e["note"] for e in scan("nginx.conf", text)[1]}
        self.assertEqual(notes["X25519"], catalog.FALLBACK)

    def test_what_is_read_only_in_part_says_so(self):
        many = ":".join(f"P-256-{n}" for n in range(lists.MAX_WORDS)) + ":X25519"
        ssh = "a," * lists.MAX_WORDS + "3des-cbc"
        for path, text in (
            ("nginx.conf", f"ssl_ecdh_curve {many};"),
            ("nginx.conf", f"ssl_ciphers RC4-SHA:{many};"),
            ("sshd_config", f"Ciphers {ssh}"),
            ("openssl.cnf", f"[a]\nSignatureAlgorithms = {many}"),
            ("openssl.cnf", "[a]\n" * (servers.MAX_EVENTS + 1)),
            ("nginx.conf", "ssl_ciphers RC4-SHA;\n" * crypto_settings.MAX_USES),
        ):
            with self.subTest(text[:30]):
                self.assertEqual(scan(path, text)[3], "too-complex")
        long = "[a]\nMinProtocol = TLSv1\nx = " + "a" * (servers.MAX_LINE + 1)
        found, _, _, problem = scan("openssl.cnf", long)
        self.assertEqual((len(found), problem), (1, "broken-syntax"))

    def test_a_value_that_is_too_long_to_follow_is_unknown(self):
        value = "x" * servers.MAX_VALUE
        for path, text in (
            ("httpd.conf", f'Define A "{value}"\nSSLCipherSuite RC4-SHA:${{A}}'),
            ("openssl.cnf", f"[a]\nb = {value}\nCipherString = RC4-SHA:$b"),
        ):
            with self.subTest(path):
                self.assertEqual({n for _, n in names(path, text)}, {"unknown"})


class Together(unittest.TestCase):
    """Files of one scan that include each other."""

    def scan(self, files):
        analyses = {
            path: crypto_settings.analyze(path, text.encode())
            for path, text in files.items()
        }
        crypto_settings.connect(analyses)
        return {
            path: {use.algorithm for use in analysis.uses if use.classes()}
            for path, analysis in analyses.items()
        }

    def test_nginx(self):
        main = "http { ssl_protocols TLSv1; ssl_ecdh_curve X448; include %s; }"
        site = "server { listen 443 ssl; ssl_protocols TLSv1.3; }"
        result = self.scan(
            {"nginx/nginx.conf": main % "conf.d/*.conf", "nginx/conf.d/a.conf": site}
        )
        self.assertEqual(
            result, {"nginx/nginx.conf": {"X448"}, "nginx/conf.d/a.conf": set()}
        )
        # An include that is not in the directory can hold more servers.
        for pattern in ("other.d/*.conf", "conf.d/$name.conf"):
            result = self.scan(
                {"nginx/nginx.conf": main % pattern, "nginx/conf.d/a.conf": site}
            )
            self.assertEqual(result["nginx/nginx.conf"], {"X448", "TLS 1.0"})

    def test_openssh(self):
        files = {
            "ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\n"
            "KexAlgorithms diffie-hellman-group14-sha1\nCiphers 3des-cbc",
            "ssh/sshd_config.d/10-tls.conf": "KexAlgorithms mlkem768x25519-sha256",
        }
        self.assertEqual(
            self.scan(files),
            {
                "ssh/sshd_config": {"3DES"},
                "ssh/sshd_config.d/10-tls.conf": {"mlkem768x25519-sha256"},
            },
        )

    def test_the_default_of_openssh_needs_all_files(self):
        for part, expected in (("KexAlgorithms ecdh-sha2-nistp256", 0), ("Port 1", 1)):
            files = {
                "sshd_config": b"Include sshd_config.d/*.conf",
                "sshd_config.d/a.conf": part.encode(),
            }
            analyses = {p: crypto_settings.analyze(p, c) for p, c in files.items()}
            self.assertEqual(len(analyses["sshd_config"].hints), 1)
            crypto_settings.connect(analyses)
            self.assertEqual(len(analyses["sshd_config"].hints), expected)

    def test_apache_and_openssl(self):
        files = {
            "a/httpd.conf": "SSLProtocol TLSv1\nInclude conf/new.conf",
            "a/conf/new.conf": "SSLProtocol TLSv1.3",
            "o/openssl.cnf": "[tls]\nMinProtocol = TLSv1\n.include part.cnf",
            "o/part.cnf": "MinProtocol = TLSv1.2",
        }
        self.assertEqual(self.scan(files), dict.fromkeys(files, set()))

    def test_circles_end(self):
        files = {
            "nginx.conf": "ssl_protocols TLSv1; include a.conf;",
            "a.conf": "include b.conf;\nssl_ciphers RC4-SHA;",
            "b.conf": "include a.conf; include nginx.conf;",
        }
        result = self.scan(files)
        self.assertEqual(result["nginx.conf"], {"TLS 1.0"})
        self.assertEqual(result["a.conf"], {"RC4", "RSA"})

    def test_too_much_to_join_keeps_what_each_file_shows(self):
        files = {
            "nginx.conf": "include a.conf;\ninclude a.conf;\nssl_protocols TLSv1;",
            "a.conf": "ssl_protocols TLSv1.1;\n" + "listen 80;\n" * 9000,
        }
        expected = {"nginx.conf": {"TLS 1.0"}, "a.conf": {"TLS 1.1"}}
        self.assertEqual(self.scan(files), expected)
        with mock.patch.object(servers, "MAX_EVENTS", 10_000):
            self.assertEqual(self.scan(files), expected)

    def test_files_that_are_not_joined_say_so(self):
        files = {
            "nginx.conf": "ssl_protocols TLSv1;\ninclude conf.d/*.conf;",
            "conf.d/a.conf": "server { listen 443 ssl; ssl_protocols TLSv1.3; }",
            "conf.d/b.conf": "ssl_session_timeout 5m;\n" * 50,
        }

        def problems():
            found = {
                p: crypto_settings.analyze(p, t.encode()) for p, t in files.items()
            }
            crypto_settings.connect(found)
            return {path for path, one in found.items() if one.problem == "too-complex"}

        self.assertEqual(problems(), set())
        for module, limit, value in (
            (crypto_settings, "MAX_WORK", 1),
            (crypto_settings, "MAX_KEPT", 40),
            (servers, "MAX_COMPARED", 1),
            (servers, "MAX_INCLUDES", 0),
            (servers, "MAX_EVENTS", 52),
            (lists, "MAX_WORDS", 0),
        ):
            with self.subTest(limit), mock.patch.object(module, limit, value):
                self.assertEqual(problems(), {"nginx.conf"})
        with mock.patch.object(crypto_settings, "MAX_KEPT", 1):
            self.assertEqual(self.scan(files)["nginx.conf"], {"TLS 1.0"})

    def test_files_of_one_folder_can_include_each_other(self):
        files = {
            "conf/nginx.conf": "include *.x.conf;",
            "conf/a.x.conf": "ssl_protocols TLSv1;\ninclude *.x.conf;",
            "conf/b.x.conf": "ssl_ciphers RC4-SHA;\ninclude *.x.conf;",
        }
        found = self.scan(files)
        self.assertEqual(found["conf/b.x.conf"], {"RC4", "RSA"})

    def test_joining_files_is_bounded(self):
        many = {
            "nginx.conf": "ssl_protocols TLSv1;\n" + "include conf.d/*.conf;\n" * 9000,
            **{f"conf.d/{n}.conf": "listen 80;" for n in range(300)},
        }
        for text in ("listen 80;", "ssl_ciphers_ x;", "http { }"):
            files = many | {f"conf.d/{n}.conf": text for n in range(300)}
            start = time.perf_counter()
            self.assertEqual(self.scan(files)["nginx.conf"], {"TLS 1.0"})
            self.assertLess(time.perf_counter() - start, 10)

    def test_many_files_with_one_name_are_bounded(self):
        found = {f"d{n}/a.conf": [] for n in range(200)} | {"x/a.conf": []}
        nodes = [servers.Node("include", ["x/a.conf"], f"r{n}/b", 1, 1) for n in "12"]
        files = servers.Files(found)
        self.assertEqual([files.paths(node) for node in nodes], [["x/a.conf"]] * 2)
        with mock.patch.object(servers, "MAX_COMPARED", 600):
            files = servers.Files(found)
            self.assertEqual([files.paths(n) for n in nodes], [["x/a.conf"], []])

    def test_a_file_in_the_middle_is_not_read_as_the_first(self):
        files = {
            "sshd_config": "KexAlgorithms mlkem768x25519-sha256\nInclude b/1.conf",
            "b/1.conf": "KexAlgorithms diffie-hellman-group14-sha1\nInclude 2.conf",
            "b/2.conf": "KexAlgorithms diffie-hellman-group1-sha1\nPermitRootLogin no",
        }
        expected = {"sshd_config": {"mlkem768x25519-sha256"}, "b/1.conf": set()}
        self.assertEqual(self.scan(files), expected | {"b/2.conf": set()})

    def test_two_folders_with_the_same_name_are_not_guessed(self):
        site = "server { listen 443 ssl; ssl_protocols TLSv1.3; }"
        files = {
            "nginx.conf": "http { ssl_protocols TLSv1; include /etc/x/sites/*.conf; }",
            "one/sites/a.conf": site,
            "two/sites/a.conf": site,
        }
        self.assertEqual(self.scan(files)["nginx.conf"], {"TLS 1.0"})


class Manifests(unittest.TestCase):
    def hints(self, path, text):
        found, entries, hints, problem = scan(path, text)
        self.assertEqual((entries, problem), ([], None))
        self.assertLessEqual({h["kind"] for h in hints}, {"dependency"})
        return {(h["line"], h["name"]) for h in hints}

    def test_python(self):
        text = "# rsa\ncryptography==46.0\nrequests\nPyJWT[crypto]>=2\nrsa-tools\nmy-rsa\nrsa is old\n"
        expected = {(2, "cryptography"), (4, "pyjwt")}
        self.assertEqual(self.hints("requirements-dev.txt", text), expected)
        text = """
            [project]
            name = "rsa"
            description = "ecdsa"
            dependencies = [
              "paramiko>=3", # pynacl
            ]
            [tool.poetry.dependencies]
            ecdsa = "*"
            [tool.other]
            pynacl = "x"
            """
        self.assertEqual(
            self.hints("pyproject.toml", text), {(6, "paramiko"), (9, "ecdsa")}
        )
        text = '[[package]]\nname = "rsa"\n[package.metadata]\nname = "ecdsa"\n'
        self.assertEqual(self.hints("poetry.lock", text), {(2, "rsa")})
        text = json.dumps({"default": {"rsa": {}}, "_meta": {"ecdsa": {}}}, indent=1)
        self.assertEqual(self.hints("Pipfile.lock", text), {(3, "rsa")})

    def test_javascript(self):
        text = json.dumps(
            {
                "name": "elliptic",
                "keywords": ["jose", "node-forge"],
                "scripts": {"jsrsasign": "node-rsa"},
                "dependencies": {"jose": "^5", "elliptic-helper": "1"},
            },
            indent=1,
        )
        self.assertEqual({n for _, n in self.hints("package.json", text)}, {"jose"})
        text = json.dumps(
            {"packages": {"": {}, "node_modules/a/node_modules/@noble/curves": {}}}
        )
        self.assertEqual(self.hints("package-lock.json", text), {(1, "@noble/curves")})
        text = 'left@1:\n  dependencies:\n    jose "4"\n"@noble/hashes@^1":\n  x\n'
        self.assertEqual(self.hints("yarn.lock", text), {(4, "@noble/hashes")})
        text = "packages:\n\n  tweetnacl@1.0.3:\n    dev: true\nother:\n  jose@4:\n"
        self.assertEqual(self.hints("pnpm-lock.yaml", text), {(3, "tweetnacl")})

    def test_packages_that_encrypt_a_database(self):
        names = (
            *("@journeyapps/sqlcipher", "@signalapp/sqlcipher", "sqlcipher"),
            *("better-sqlite3-multiple-ciphers", "better-sqlite3-sqlcipher"),
            *("cordova-sqlcipher-adapter", "react-native-sqlcipher"),
            *("react-native-sqlcipher-2", "react-native-sqlcipher-storage"),
        )
        plain = ("better-sqlite3", "sqlite3", "sqlcipher-helper", "@other/sqlcipher")
        text = json.dumps({"dependencies": dict.fromkeys(names + plain, "1")}, indent=1)
        self.assertEqual(scan("package.json", text)[0], set())
        self.assertEqual({n for _, n in self.hints("package.json", text)}, set(names))
        text = "\n".join(f'"{name}@^1":\n  version "1"' for name in names + plain)
        self.assertEqual({n for _, n in self.hints("yarn.lock", text)}, set(names))

    def test_go_and_java(self):
        text = (
            "module golang.org/x/crypto\n// github.com/cloudflare/circl v1.6\n"
            "require github.com/golang-jwt/jwt/v5 v5.2.1\nrequire (\n"
            "\tfilippo.io/age v1.2.0 // indirect\n\tfilippo.io/agent v1.0.0\n)\n"
        )
        self.assertEqual(
            self.hints("go.mod", text),
            {(3, "github.com/golang-jwt/jwt"), (5, "filippo.io/age")},
        )
        inside = "<groupId>%s</groupId>\n<artifactId>%s</artifactId>"
        good = inside % ("org.bouncycastle", "bcprov-jdk18on")
        text = (
            f"<project>{inside % ('com.auth0', 'java-jwt')}\n"
            f"<!-- <dependency>{good}</dependency> -->\n"
            f"<dependency>{good}<exclusions><exclusion>"
            f"{inside % ('com.jcraft', 'jsch')}</exclusion></exclusions>"
            "</dependency></project>"
        )
        self.assertEqual(
            self.hints("pom.xml", text), {(5, "org.bouncycastle:bcprov-jdk18on")}
        )
        text = (
            '// implementation("com.jcraft:jsch:1")\n'
            'implementation("com.auth0:java-jwt:4.4")\n'
            'println("com.jcraft:jsch:1")\n'
            "api group: 'org.jasypt', name: 'jasypt', version: '1'\n"
        )
        expected = {(2, "com.auth0:java-jwt"), (4, "org.jasypt:jasypt")}
        self.assertEqual(self.hints("app/build.gradle.kts", text), expected)

    def test_broken_manifests(self):
        for path, text in (
            ("package.json", '{"dependencies": {"jose": "1"'),
            ("pyproject.toml", '[project]\ndependencies = "never closed'),
            ("pom.xml", "<project><dependency></project>"),
        ):
            with self.subTest(path):
                self.assertEqual(scan(path, text)[3], "broken-syntax")
        self.assertEqual(scan("package.json", "[" * 999)[3], "nested-too-deeply")

    def test_entities_are_not_expanded(self):
        text = '<!DOCTYPE a [<!ENTITY b "org.jasypt">]><a><dependency><groupId>&b;'
        text += "</groupId><artifactId>jasypt</artifactId></dependency></a>"
        self.assertEqual(scan("pom.xml", text)[2], [])

    def test_names_are_written_as_their_registry_does(self):
        for language, known in manifests.KNOWN.items():
            for name in known:
                self.assertEqual(manifests._named(language, name), known[name])


class Hostile(unittest.TestCase):
    def test_time_grows_with_the_size(self):
        size = 256 * 1024
        for path, pieces in {
            "nginx.conf": ("server{", "{{", '"\\"', "${", "a_by_lua_block{'\\'"),
            "httpd.conf": ("<If>\n", '"\\"', "Define a ${a}${a}\n", "\\\n"),
            "openssl.cnf": ("[", "a=$a$a\n", 'a="', "\\\n", "\\"),
            "sshd_config": ("Match a\n", 'Ciphers "', "KexAlgorithms *?*?*,"),
            "a.pem": ("-----BEGIN CERTIFICATE-----\n", "-----BEGIN ", "-"),
            "a.der": ("0\x7f", "0\0"),
            "a.pub": ("ssh-rsa AAAA", "ssh-rsa "),
            "package.json": ("[", '{"a":', '"\\"', '{"dependencies":{"a":1},'),
            "pom.xml": ("<a>", "<!--", "<", "<![CDATA["),
            "pyproject.toml": ("[", '"""', "a=[", "'''"),
            "build.gradle": ('"', "/*", "group:'a',"),
            "x.conf": ("ssl_", "location a", " "),
        }.items():
            for piece in pieces:
                with self.subTest(path, piece=piece):
                    content = (piece * (size // len(piece))).encode()
                    start = time.perf_counter()
                    crypto_scan.examine(path, content)
                    self.assertLess(time.perf_counter() - start, 5)

    def assert_in_proportion(self, path, small, large):
        """Eight times the size may take eight times the work, not sixty-four times."""

        def cost(content):
            start = time.process_time()
            crypto_settings.analyze(path, content)
            return time.process_time() - start

        gc.collect()
        gc.disable()
        self.addCleanup(gc.enable)
        # Other work on the computer can disturb one attempt.
        for _ in range(3):
            before = min(cost(small) for _ in range(3))
            after = min(cost(large) for _ in range(2))
            if after < 14 * max(before, 0.002):
                break
        gc.enable()
        self.assertLess(after, 14 * max(before, 0.002))

    def test_a_word_is_not_compared_with_each_other_word(self):
        parts = (
            ("KRSA", "KDHE", "ECDHE", "KECDHE", "KRSAPSK", "KDHEPSK", "KECDHEPSK"),
            ("ARSA", "DSS", "ECDSA", "APSK", "ASRP", "ANULL"),
            ("AES", "AES128", "AES256", "AESGCM", "3DES", "RC4", "CAMELLIA", "ARIA"),
            ("MD5", "SHA1", "SHA256", "SHA384", "HIGH", "MEDIUM"),
        )
        words = ["+".join(word) for word in itertools.product(*parts)][::2]
        self.assertGreater(len(words), 960)

        def content(count):
            marked = ("!" * (n % 2) + word for n, word in enumerate(words[:count]))
            return f"ssl_ciphers {':'.join(marked)};\n".encode() * 20

        self.assert_in_proportion("nginx.conf", content(120), content(960))

        def made_up(count):
            names = ":".join(f"RC4-X{n}:-RC4-X{n}" for n in range(count))
            return f"ssl_ciphers {names};\n".encode() * 20

        self.assert_in_proportion("nginx.conf", made_up(300), made_up(2400))

    def test_a_list_is_worked_out_once_for_all_files_that_include_it(self):
        read = mock.Mock(wraps=lists.ciphers)
        shared = "server { listen 1 ssl; ssl_ciphers RC4-SHA; }\n" * 5
        files = {f"site{n}.conf": "http {\ninclude x/tls.conf;\n}" for n in range(30)}
        files["x/tls.conf"] = shared
        changed = {"ssl_ciphers": (read, servers.CIPHERS)}
        with mock.patch.dict(servers.NGINX_SETTINGS, changed):
            analyses = {
                path: crypto_settings.analyze(path, text.encode())
                for path, text in files.items()
            }
            crypto_settings.connect(analyses)
        self.assertEqual(read.call_count, 5)
        self.assertEqual(
            {use.line for use in analyses["x/tls.conf"].uses}, {*range(1, 6)}
        )

    def test_no_pattern_of_a_file_is_compiled(self):
        text = "KexAlgorithms " + ",".join(f"*{n}?*" for n in range(500))
        with mock.patch("re._compiler.compile", wraps=re._compiler.compile) as compiled:
            crypto_settings.analyze("sshd_config", text.encode())
        # Only fixed expressions of BlackScope itself, once each.
        self.assertLess(compiled.call_count, 20)

    def test_work_does_not_multiply(self):
        long = "a" * 40
        server = "server{listen 1 ssl;}"
        host = "<VirtualHost a>\nSSLEngine on\n</VirtualHost>\n"
        # The two repeated pieces fill half of the file each.
        for name, path, start, first, between, second in (
            ("names", "pyproject.toml", "[project]\n", "a.", "a=[", "'x',"),
            ("tables", "pyproject.toml", "[", "a.", "a]\n", "b=1\n"),
            ("table", "poetry.lock", "[[", long, "]]\n", "b='x'\n"),
            (
                "groups",
                "pyproject.toml",
                "[project.optional-dependencies]\n",
                long,
                "=[",
                "'x',",
            ),
            ("word", "build.gradle", "", long, " ", "'a:b' "),
            ("group", "build.gradle", "group:'", long, "',", "name:'b',"),
            ("nginx", "nginx.conf", "http{", "ssl_ciphers DHE;", "", server),
            ("command", "nginx.conf", "http{", "ssl_conf_command a b;", "", server),
            (
                "condition",
                "httpd.conf",
                "SSLProtocol TLSv1.3\n<If a>\n",
                "SSLCipherSuite a\n",
                "</If>\n",
                host,
            ),
            ("section", "httpd.conf", "<a", " ", "", " x"),
            ("comment", "openssl.cnf", "", "#\\\n", "", "#\\\n"),
            ("setting", "openssl.cnf", "a", " ", "", " "),
            ("spaces", "a.pub", "ssh-rsa", " ", "", " "),
            ("json", "package.json", '{"a":' * 150, " ", "", '{"a":1,'),
        ):

            def content(size, parts=(start, first, between, second)):
                start, first, between, second = parts
                half = size // 2
                text = start + first * (half // len(first))
                return (text + between + second * (half // len(second))).encode()

            with self.subTest(name):
                small, large = content(1 << 16), content(1 << 19)
                self.assert_in_proportion(path, small, large)

    def test_variables_cannot_multiply_a_file(self):
        value = "P-256:" * 600
        for path, text in (
            (
                "httpd.conf",
                f"Define a '{value}'\n"
                + "<Location a>\nSSLOpenSSLConfCmd Groups ${a}\n</Location>\n" * 400,
            ),
            (
                "openssl.cnf",
                f"a={value}\n"
                + "".join(f"[{n}]\nGroups=$default::a\n" for n in range(400)),
            ),
        ):
            with self.subTest(path):
                found, _, _, problem = scan(path, text)
                self.assertEqual(problem, "too-complex")
                known = sum(name == "ECDH" for _, name, _, _ in found)
                self.assertEqual(known, servers.MAX_GROWN // len(value))
                self.assertEqual(len(found), 400)

    def test_a_long_value_counts_for_more_than_one_directive(self):
        counts = []
        for size in (10, 16_000):
            nodes, _ = servers.parse_nginx(
                servers.Text("nginx.conf", f"ssl_ciphers {'a' * size};")
            )
            counts.append(servers.nginx(nodes).count)
        self.assertEqual(counts, [1, 1001])

    def test_undecodable_bytes(self):
        text = "ssl_protocols TLSv1; # \xff\xfe\n".encode("latin-1")
        self.assertEqual(names("nginx.conf", text), {(1, "TLS 1.0")})
        text = "ssl_protocols TLSv1;\r\nssl_ciphers RC4-SHA;".encode("utf-16")
        self.assertIn((2, "RC4"), names("nginx.conf", text))
        self.assertEqual(scan("a.pem", b"\0" * 5000)[3], "broken-syntax")

    def test_only_fixed_text_comes_back(self):
        marker = "fictional-marker"
        for path, text in (
            ("nginx.conf", f"ssl_ciphers {marker}; ssl_ecdh_curve {marker};"),
            ("sshd_config", f"KexAlgorithms {marker}\nCiphers 3des-cbc,{marker}"),
            ("openssl.cnf", f"[{marker}]\nMinProtocol = TLSv1\nGroups = {marker}"),
            ("httpd.conf", f"SSLProtocol all {marker}\nSSLCipherSuite {marker}"),
            ("requirements.txt", f"{marker}\nrsa=={marker}"),
        ):
            with self.subTest(path):
                self.assertNotIn(marker, repr(scan(path, text)))


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl program")
class RealFiles(unittest.TestCase):
    """Files that OpenSSL itself writes, made in a private folder and thrown away."""

    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def openssl(self, *arguments):
        done = subprocess.run(
            ["openssl", *arguments], cwd=self.folder, capture_output=True, timeout=60
        )
        return done.returncode == 0

    def test_keys_and_certificates(self):
        for name, purpose, *options in (
            ("RSA", "unknown", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"),
            ("ECDSA", "unknown", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"),
            ("Ed25519", SIGNATURE, "ED25519"),
            ("ML-DSA", SIGNATURE, "ML-DSA-65"),
            ("SLH-DSA", SIGNATURE, "SLH-DSA-SHA2-128f"),
        ):
            with self.subTest(name):
                if not self.openssl("genpkey", "-algorithm", *options, "-out", "a.key"):
                    self.skipTest(f"this OpenSSL has no {name}")
                for form in ("PEM", "DER"):
                    same = "-key", "a.key", "-subj", "/CN=host.example"
                    out = "-outform", form, "-out"
                    self.assertTrue(self.openssl("req", "-x509", *same, *out, "a.crt"))
                    self.assertTrue(self.openssl("req", "-new", *same, *out, "a.csr"))
                    self.openssl("pkey", "-in", "a.key", "-pubout", *out, "b.pem")
                    self.openssl("pkey", "-in", "a.key", *out, "c.pem")
                    key = "EC" if name == "ECDSA" else name
                    for path, expected in (
                        ("a.crt", (name, "certificate")),
                        ("a.csr", (name, "certificate")),
                        ("b.pem", (key, purpose)),
                        ("c.pem", (key, purpose)),
                    ):
                        content = (self.folder / path).read_bytes()
                        (entry,) = scan(path, content)[1]
                        self.assertEqual(
                            (entry["algorithm"], entry["purpose"]), expected
                        )


if __name__ == "__main__":
    unittest.main()
