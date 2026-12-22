"""What the cryptography libraries of Java mean: JCA and JCE, TLS, Bouncy Castle, JWT.

Each rule reads one call. Names are the full names of the library. Algorithm names from
the file are only looked up in crypto_catalog and in the tables here.
"""

import re
from dataclasses import dataclass, field, replace

from . import crypto_catalog as catalog
from .crypto_analysis import COMPLEX, DEFAULT, LOADED_KEY
from .crypto_catalog import CERTIFICATE, EXCHANGE, SIGNATURE, UNKNOWN, Named
from .crypto_flow import (
    ANY_OBJECT,
    ENOUGH,
    Attr,
    Lit,
    Many,
    Name,
    Ref,
    Rules,
    Seq,
    Thing,
    Type,
    fixed,
    merged,
    options,
    result,
    unseen,
)
from .crypto_java_syntax import CONCAT, HANDED, LISTED, QUIET, TYPED

HIDDEN = "The algorithm name is not visible in this file."
UNFAMILIAR = "The algorithm name is not one that this scan knows."
OTHER_KEM = "A post-quantum algorithm, but not one of the NIST standards in this scan."
XDH = "The code asks for XDH, which stands for X25519 or X448."
DTLS = "DTLS 1.0 is built on TLS 1.1."
# Stands for a part of a text that is not known. No algorithm name contains it.
GAP = "\0"
LOADED = "key of a type that is not visible"
TLS_DEFAULT = "TLS settings of the library"
MAX_TEXT = 4096
MAX_CHOICES = 16
MAX_ITEMS = 1000

MAP = "java.util.Map"
KEY, PAIR = "java.security.Key", "java.security.KeyPair"
SPEC = "java.security.spec.AlgorithmParameterSpec"
SYMMETRIC = "symmetric"
GENERATOR = "java.security.KeyPairGenerator"
BC = "org.bouncycastle"
SIGNER, SIGNERS = f"{BC}.operator.ContentSigner", f"{BC}.operator.ContentSignerBuilder"
ISSUER = f"{BC}.cert.X509v3CertificateBuilder"
AUTHORITY = f"{BC}.asn1.x509.BasicConstraints"
ENGINE, WRAPPED = f"{BC}.crypto.AsymmetricBlockCipher", f"{BC}.crypto.engine"
JWT, PARSER = "io.jsonwebtoken.JwtBuilder", "io.jsonwebtoken.JwtParserBuilder"
NIMBUS = "com.nimbusds.jose"
JOSE4J = "org.jose4j"
CODEC = "org.apache.commons.codec.digest"

# Object identifiers that the JDK accepts in place of a name (sun.security.util.KnownOIDs).
OIDS = {
    "1.2.840.113549.1.1": "RSA",
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.2": "MD2withRSA",
    "1.2.840.113549.1.1.4": "MD5withRSA",
    "1.2.840.113549.1.1.5": "SHA1withRSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "SHA256withRSA",
    "1.2.840.113549.1.1.12": "SHA384withRSA",
    "1.2.840.113549.1.1.13": "SHA512withRSA",
    "1.2.840.113549.1.1.14": "SHA224withRSA",
    "1.3.14.3.2.29": "SHA1withRSA",
    "1.2.840.10040.4.1": "DSA",
    "1.2.840.10040.4.3": "SHA1withDSA",
    "1.3.14.3.2.12": "DSA",
    "1.3.14.3.2.13": "SHA1withDSA",
    "1.3.14.3.2.27": "SHA1withDSA",
    "2.16.840.1.101.3.4.3.1": "SHA224withDSA",
    "2.16.840.1.101.3.4.3.2": "SHA256withDSA",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10045.4.1": "SHA1withECDSA",
    "1.2.840.10045.4.3.1": "SHA224withECDSA",
    "1.2.840.10045.4.3.2": "SHA256withECDSA",
    "1.2.840.10045.4.3.3": "SHA384withECDSA",
    "1.2.840.10045.4.3.4": "SHA512withECDSA",
    "1.2.840.113549.1.3.1": "DH",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.2.840.113549.1.9.16.3.17": "HSS/LMS",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
    "1.2.840.113549.2.2": "MD2",
    "1.2.840.113549.2.5": "MD5",
    "1.3.14.3.2.26": "SHA-1",
    "2.16.840.1.101.3.4.2.1": "SHA-256",
    "2.16.840.1.101.3.4.2.2": "SHA-384",
    "2.16.840.1.101.3.4.2.3": "SHA-512",
    "1.2.840.113549.3.4": "RC4",
    "1.2.840.113549.1.5.3": "PBEWithMD5AndDES",
    "1.2.840.113549.1.5.12": "PBKDF2WithHmacSHA1",
    "1.2.840.113549.1.12.1.3": "PBEWithSHA1AndDESede",
    "1.2.840.113549.1.12.1.6": "PBEWithSHA1AndRC2_40",
    "2.16.840.1.101.3.4.1": "AES",
    **{
        f"2.16.840.1.101.3.4.1.{base + step}": f"AES/{mode}/NoPadding"
        for base in (0, 20, 40)
        for step, mode in ((1, "ECB"), (2, "CBC"), (3, "OFB"), (4, "CFB"), (6, "GCM"))
    },
}
MODES = frozenset(
    "ECB CBC GCM CTR CFB OFB CCM KW KWP CTS PCBC XTS EAX OCB SIV GCM-SIV".split()
)
# Ciphers inside a password-based scheme, longest names first.
PASSWORD_CIPHERS = (
    ("tripledes", "3DES"),
    ("desede", "3DES"),
    ("3des", "3DES"),
    ("des", "DES"),
    ("rc2", "RC2"),
    ("rc4", "RC4"),
    ("aes", "AES"),
    ("twofish", "Twofish"),
    ("blowfish", "Blowfish"),
    ("cast5", "CAST5"),
    ("idea", "IDEA"),
)
OTHER_POST_QUANTUM = re.compile(
    r"(?:falcon|fndsa|hqc|bike|frodokem|cmce|ntru|ntruplus|ntrulprime|sntruprime|saber|"
    r"smaugt|haetae|mayo|snova|uov|qruov|faest|sdith|sqisign|aimer|mqom)[a-z0-9]*"
)
# How the names of Tink's key templates begin.
TINK_KEYS = (
    ("ECDSA_", Named("ECDSA", SIGNATURE)),
    ("ED25519", Named("Ed25519", SIGNATURE)),
    ("RSA_SSA_", Named("RSA", SIGNATURE)),
    ("ECIES_", Named("ECDH", EXCHANGE)),
    ("DHKEM_", Named("ECDH", EXCHANGE)),
    ("HPKE_", Named("ECDH", EXCHANGE)),
    ("ML_DSA_", Named("ML-DSA", SIGNATURE)),
    ("SLH_DSA_", Named("SLH-DSA", SIGNATURE)),
    ("HMAC_", Named("HMAC")),
    ("AES256_CMAC", Named("CMAC")),
    ("AES", Named("AES", EXCHANGE)),
    ("XAES", Named("AES", EXCHANGE)),
    ("CHACHA20", Named("ChaCha20", EXCHANGE)),
    ("XCHACHA20", Named("ChaCha20", EXCHANGE)),
)
# What an elliptic key pair generator makes when it only gets a size.
CURVE_SIZES = {n: f"P-{n}" for n in (192, 224, 256, 384, 521)}
FINITE = ("RSA", "DSA", "DH", "ElGamal")
# Calls on different paths that set up one generator.
MAX_SETTINGS = 64


# Names. Each function takes a text of the file and returns a Named or None.


def _plain_name(text):
    """The text, or the name behind an object identifier."""
    text = text.strip()
    number = text[4:] if text[:4].upper() == "OID." else text
    return OIDS.get(number, text)


def _other(text):
    if OTHER_POST_QUANTUM.fullmatch(catalog.plain(text)):
        return Named(UNKNOWN, note=OTHER_KEM)
    return None


def read_hash(text):
    found = None if GAP in text else catalog.digest(_plain_name(text))
    return Named(found) if found else None


def read_password_cipher(name):
    """PBEWithMD5AndDES and similar: the cipher after the last "and"."""
    if not name.startswith("pbe"):
        return None
    if name in ("pbe", "pbes2"):
        return Named("DES", EXCHANGE) if name == "pbe" else None
    last = name.rpartition("and")[2]
    for part, algorithm in PASSWORD_CIPHERS:
        if part in last:
            return Named(algorithm, EXCHANGE)
    return None


def read_cipher(text):
    """A transformation such as RSA/ECB/PKCS1Padding. Only its first part must be known."""
    first, *rest = [part.strip() for part in _plain_name(text).split("/")]
    if GAP in first or not first:
        return None
    name = catalog.plain(first)
    if name in ("rsa", "elgamal"):
        return Named({"rsa": "RSA", "elgamal": "ElGamal"}[name], EXCHANGE)
    if name.startswith("ecies"):
        return Named("ECDH", EXCHANGE)
    if name.startswith("dhies"):
        return Named("DH", EXCHANGE)
    if name.startswith("sm2"):
        return Named("EC", EXCHANGE, {"curve": "SM2"})
    if name.startswith("pbe"):
        return read_password_cipher(name)
    if known := catalog.cipher(first):
        mode = rest[0].upper() if rest else ""
        return Named(known, EXCHANGE, {"mode": mode} if mode in MODES else {})
    return catalog.post_quantum(first) or _other(first)


def read_signature(text):
    if GAP in text:
        return None
    text = _plain_name(text)
    name = catalog.plain(text)
    # Both the JDK and Bouncy Castle take these short names for the SHA-1 version.
    if name in ("dsa", "dss", "shadsa", "sha1dsa", "shawithdsa", "dsawithsha1"):
        return Named("DSA", SIGNATURE, {"signature_hash": "SHA-1"})
    if name in ("ecdsa", "ecdsawithsha1"):
        return Named("ECDSA", SIGNATURE, {"signature_hash": "SHA-1"})
    if name in ("rawdsa",):
        return Named("DSA", SIGNATURE)
    if name in ("rsa", "rawrsa", "rawrsapss", "rawrsassapss", "sslrsa"):
        return Named("RSA", SIGNATURE)
    if name == "md5andsha1withrsa":
        return Named("RSA", SIGNATURE, {"signature_hash": "MD5"})
    if match := re.fullmatch(
        r"(ripemd[0-9]+|rmd[0-9]+|sm3|sha[0-9]+|shake[0-9]+|none)with"
        r"(rsa|plainecdsa|cvcecdsa|ecnr|ecddsa|detecdsa|ecdsa|sm2)[a-z0-9]*",
        name,
    ):
        algorithm = {"rsa": "RSA", "sm2": "EC"}.get(match[2], "ECDSA")
        more = {"signature_hash": h} if (h := catalog.digest(match[1])) else {}
        if match[2] == "sm2":
            more["curve"] = "SM2"
        return Named(algorithm, SIGNATURE, more)
    if re.fullmatch(r"(?:sha[0-9]+|shake[0-9]+)with(?:lms|hss|xmss|slhdsa).*", name):
        return catalog.post_quantum(name.partition("with")[2])
    found = catalog.signature(text)
    return found if found and found.purpose == SIGNATURE else _other(text)


def read_key(text):
    """The kind of a key pair, as KeyPairGenerator and KeyFactory name it."""
    if GAP in text:
        return None
    text = _plain_name(text)
    name = catalog.plain(text)
    if name in ("ellipticcurve", "ecdhc", "ecmqv"):
        return Named("EC") if name == "ellipticcurve" else Named("ECDH", EXCHANGE)
    if name == "xdh":
        return Named("X25519", EXCHANGE, note=XDH)
    if name == "pss":
        return Named("RSA", SIGNATURE)
    return catalog.key(text) or _other(text)


def read_agreement(text):
    if GAP in text:
        return None
    text = _plain_name(text)
    name = catalog.plain(text)
    if name.startswith(("ecdh", "eccdh", "ecmqv", "eckaeg")):
        return Named("ECDH", EXCHANGE)
    if name.startswith(("dh", "mqv")):
        return Named("DH", EXCHANGE)
    for known, algorithm in (("x25519", "X25519"), ("x448", "X448")):
        if name.startswith(known) and "mlkem" not in name:
            return Named(algorithm, EXCHANGE)
    found = read_key(text)
    return found if found and found.purpose == EXCHANGE else None


def read_kem(text):
    if GAP not in text and catalog.plain(text).startswith("dhkem"):
        return Named("ECDH", EXCHANGE)
    found = None if GAP in text else catalog.post_quantum(_plain_name(text))
    return found or (None if GAP in text else _other(text))


def read_mac(text):
    if GAP in text and not text[:4].casefold() == "hmac":
        return None
    name = catalog.plain(_plain_name(text))
    if name.startswith(("hmac", "pbewithhmac", "pbmac", "sslmac")):
        weak = re.match(r"(?:pbewith)?hmac(?:md[245]|sha1?)(?![0-9])", name)
        return Named("HMAC", note=catalog.WEAK_MAC if weak else None)
    if "cmac" in name:
        return Named("CMAC")
    if name.startswith("poly1305"):
        return Named("Poly1305")
    for part, algorithm in PASSWORD_CIPHERS:
        if name.startswith(part) or name.startswith("aesgmac"):
            return Named("AES" if name.startswith("aes") else algorithm)
    return None


def read_secret(text):
    """SecretKeyFactory and KeyGenerator: a cipher, a password hash or HMAC."""
    if GAP in text and "/" not in text.partition(GAP)[0]:
        start = catalog.plain(text.partition(GAP)[0])
        if not start.startswith(("pbkdf2with", "hmac")):
            return None
    name = catalog.plain(_plain_name(text))
    if name.startswith("pbkdf2"):
        return Named("PBKDF2")
    if name.startswith("scrypt"):
        return Named("scrypt")
    if name.startswith("hmac"):
        return read_mac(text)
    return read_cipher(text)


def read_kdf(text):
    name = "" if GAP in text else catalog.plain(text)
    return Named("HKDF") if name.startswith("hkdf") else None


def read_xml(text):
    """An algorithm of XML signatures: rsa-sha256 behind the # of its address."""
    name = catalog.plain(text.rpartition("#")[2])
    if match := re.fullmatch("(sha[0-9]+)rsamgf1", name):
        name = f"{match[1]}withrsa"
    if name.startswith("hmac"):
        return read_mac(name)
    return read_signature(name.removeprefix("eddsa")) if GAP not in text else None


def read_tink(text):
    """A key template of Tink, such as ECDSA_P256 or ECIES_P256_HKDF_HMAC_..."""
    name = text.removeprefix("JWT_")
    if match := re.match("[RPEH]S(?:256|384|512)", name):
        return catalog.jose(match[0])
    for start, known in TINK_KEYS:
        if name.startswith(start):
            break
    else:
        return None
    if known.algorithm == "ML-DSA":
        return catalog.post_quantum(name[:9])
    size = re.search("_(2048|3072|4096)_", name)
    curve = re.search("_(P256|P384|P521|X25519|XWING)", name)
    if known.algorithm == "RSA" and size:
        return known._replace(parameters={"key_bits": int(size[1])})
    if known.algorithm in ("ECDSA", "ECDH") and curve:
        if curve[1] == "X25519":
            return Named("X25519", EXCHANGE)
        if curve[1] == "XWING":
            return catalog.post_quantum("X-Wing")
        return known._replace(parameters={"curve": catalog.curve(curve[1])})
    return known


def read_jose(text):
    return None if GAP in text else catalog.jose(text)


# Helpers


def used_for(asked, purpose, values=None):
    """Tell the calls that made these keys what the keys are used for."""
    found = []
    for value in asked.args if values is None else values:
        for option in options(value):
            if isinstance(option, Thing) and option.kind in (KEY, PAIR, WRAPPED):
                found.append(option)
                for use in option.uses:
                    use.purposes.add(purpose)
    return found


def names(asked, value):
    """Texts and the names of known constants."""
    return [*asked.texts(value), *asked.names(value)]


def whole(value):
    """The first number, not the smallest: later arguments are something else."""
    return next(
        (
            o.value
            for o in options(value)
            if isinstance(o, Lit) and type(o.value) is int
        ),
        None,
    )


def smallest(asked, value):
    """The smallest size a value can be. Say so if some of them were left out."""
    asked.flow.cut(value)
    return asked.number(value)


def make(kind, uses):
    """The object that a call returns, or None if no rule looks at it."""
    return (
        Thing(kind, uses[0].algorithm if uses else None, tuple(uses)) if kind else None
    )


def instance(kind, read, purpose=None, *, index=0):
    """Type.getInstance(name): the name decides."""

    def rule(asked):
        texts = names(asked, asked.value(index))
        found = [
            read(text)
            or Named(UNKNOWN, purpose, note=HIDDEN if GAP in text else UNFAMILIAR)
            for text in texts
        ]
        found = catalog.distinct(found) or [Named(UNKNOWN, purpose, note=HIDDEN)]
        return make(kind, [asked.found(named) for named in found])

    return rule


def _key_factory(asked):
    """A key that is loaded. Without a visible kind there is nothing to report yet."""
    if not any(read_key(text) for text in names(asked, asked.value(0))):
        asked.hint(LOADED, LOADED_KEY)
        return Thing("java.security.KeyFactory")
    return instance("java.security.KeyFactory", read_key)(asked)


def loads(asked):
    asked.hint(LOADED, LOADED_KEY)
    return Thing(KEY)


def same(kind):
    """The result carries on what is known about the object."""

    def rule(asked):
        owner = asked.owner
        if not isinstance(owner, Thing):
            return Thing(kind)
        return Thing(kind, owner.algorithm, owner.uses, owner.data)

    return rule


def describe(text):
    """What the name of a curve or parameter set says about a key."""
    if curve := catalog.curve(text):
        return {"curve": curve}
    named = catalog.post_quantum(text) or catalog.key(text)
    if named and named.algorithm not in ("RSA", "EC", "DH", "DSA"):
        return {"algorithm": named.algorithm, **named.parameters}
    return {}


def _fitting(data, use):
    """What a setting says, without sizes that came with the name of another algorithm.

    A helper such as make(name, size) gets both in one call.
    """
    if use.caller is None or "sizes" not in data:
        return data
    others = data["siblings"](use.caller) - {id(use.caller)}
    if not others:
        return data
    kept = [
        o for o in options(data["sizes"]) if id(getattr(o, "place", 0)) not in others
    ]
    data = {k: v for k, v in data.items() if k not in ("key_bits", "curve")}
    sizes = [o.value for o in kept if isinstance(o, Lit) and type(o.value) is int]
    if sizes and (min(sizes) < ENOUGH or not unseen(merged(*kept))):
        data |= _sized(min(sizes))
    return data


def _sized(size):
    curve = {"curve": CURVE_SIZES[size]} if size in CURVE_SIZES else {}
    return {"key_bits": size, **curve}


def settle(uses, found, dropped=()):
    """Give a key the size, curve or set that it was set to. Of several, the weakest."""
    every = found
    for use in uses:
        found = [_fitting(data, use) for data in every]
        for name, known, rank in (
            ("key_bits", FINITE, None),
            ("curve", ("EC", "ECDSA", "ECDH"), catalog.CURVE_BITS.get),
        ):
            if use.algorithm in known:
                values = [data[name] for data in found if name in data]
                if values:
                    use.parameters[name] = min(values, key=rank)
                elif any(name in data for data in dropped):
                    use.parameters.pop(name, None)
        for data in found:
            wanted = data.get("algorithm")
            if wanted == use.algorithm and "set" in data:
                use.parameters["set"] = data["set"]
            for family in (("X25519", "X448"), ("EdDSA", "Ed25519", "Ed448")):
                if use.algorithm in family and wanted in family:
                    use.algorithm, use.note = wanted, None


def spec(asked, value):
    """A size, or an object that describes a key."""
    data = {}
    size = smallest(asked, value)
    if size is not None:
        data = _sized(size)
        if isinstance(value, Many):
            data |= {"sizes": value, "siblings": asked.flow.siblings}
        return data
    for option in options(value):
        if isinstance(option, Thing) and option.kind == SPEC:
            data = option.data | data
    for text in asked.names(value):
        data = describe(text) | data
    return data


@dataclass(slots=True, eq=False)
class Setting:
    """One call that sets up a generator, and the paths it is on."""

    data: dict
    paths: list
    # The value may belong to another object of the same class.
    unsure: bool = False
    used: bool = False

    def before(self, paths):
        """Whether code on these paths always runs after this call."""
        return len(paths) <= len(self.paths) and all(
            a is b for a, b in zip(paths, self.paths, strict=False)
        )


def initialize(asked):
    """A later call replaces an earlier one, unless a path or a key still has it."""
    owner, flow = asked.owner, asked.flow
    if isinstance(owner, Thing) and asked.args:
        paths = [flow.scopes[flow.base], *flow.changes]
        data = spec(asked, asked.args[0])
        new = Setting(data, paths, asked.unsure or data.get("unsure", False))
        now, kept, dropped = options(owner.data.get("now")), [], []
        for old in owner.data.get("settings", ()):
            gone = not old.used and old.before(paths)
            # A path that returned without a use is of no matter, if no field has it.
            gone = gone and (old in now or _only_here(flow, owner))
            (dropped if gone else kept).append(old)
        if len(kept) >= MAX_SETTINGS:
            flow.problem = COMPLEX
            return owner
        owner.data["settings"] = [*kept, new]
        flow._put(owner.data, "now", new)
        _settle(flow, owner, dropped)
    return owner


def _settle(flow, owner, dropped=()):
    """Give the uses of a generator what its settings say, and say if one is unsure."""
    settings, noted = owner.data["settings"], owner.data.get("noted")
    for use in owner.uses if noted else ():
        use.note = (use.note or "").removesuffix(ANY_OBJECT).rstrip() or None
    settle(owner.uses, [s.data for s in settings], [s.data for s in dropped])
    for use in owner.uses:
        # The same call can run on several paths, and make a generator on each.
        sizes = flow.sizes.setdefault(id(use), {})
        sizes[id(owner)] = owner, use.parameters.get("key_bits")
        least = min((s for _, s in sizes.values() if s), default=None)
        if least is not None:
            use.parameters["key_bits"] = least
    owner.data["noted"] = any(setting.unsure for setting in settings)
    for use in owner.uses if owner.data["noted"] else ():
        if not (use.note or "").endswith(ANY_OBJECT):
            use.note = f"{use.note} {ANY_OBJECT}" if use.note else ANY_OBJECT


def _only_here(flow, thing):
    """Whether a variable of this function has the object, and no field."""
    flow.steps += sum(map(len, flow.scopes))
    here = [
        any(thing in options(value) for value in scope.values())
        for scope in flow.scopes
    ]
    outside = any(here[: flow.base]) or "kept" in thing.data
    return any(here) and not outside


def generators(flow, value):
    """The generators that are in a value, also in lists and maps."""
    found, seen, waiting = [], set(), [value]
    while waiting:
        for option in options(waiting.pop()):
            if id(option) in seen:
                continue
            seen.add(id(option))
            if isinstance(option, Seq):
                waiting += option.values
            elif isinstance(option, Thing) and option.kind == GENERATOR:
                found.append(option)
            elif isinstance(option, Thing) and option.kind == MAP:
                waiting += option.data.values()
    flow.steps += len(seen)
    return found


def handed(flow, owner):
    """A key is made, or something else gets the generator: its settings count now."""
    fresh = [s for s in options(owner.data.get("now")) if not s.used]
    known = owner.data.get("settings", ())
    for setting in fresh:
        setting.used = True
    if missing := [s for s in fresh if s not in known]:
        owner.data["settings"] = [*known, *missing]
        _settle(flow, owner)


def generates(asked):
    if isinstance(asked.owner, Thing):
        handed(asked.flow, asked.owner)
    return same(PAIR)(asked)


def named_spec(asked):
    for text in names(asked, asked.value(0)):
        if data := describe(text):
            return Thing(SPEC, data=data | {"unsure": asked.unsure})
    return Thing(SPEC)


def sized_spec(index):
    def rule(asked):
        size = smallest(asked, asked.value(index))
        data = {"key_bits": size, "unsure": asked.unsure}
        if isinstance(asked.value(index), Many):
            data |= {"sizes": asked.value(index), "siblings": asked.flow.siblings}
        return Thing(SPEC, data=data if size else {})

    return rule


def _spec_size(asked):
    """KeyGenParameterSpec.Builder of Android, which names what it sets."""
    if isinstance(asked.owner, Thing):
        asked.owner.data.update(spec(asked, asked.value(0)))
    return asked.owner


def _finite_spec(asked):
    """DHParameterSpec(p, g): the length of the prime, if it is written out."""
    for option in options(asked.value(0)):
        if isinstance(option, Thing) and "bits" in option.data:
            return Thing(SPEC, data={"key_bits": option.data["bits"]})
    return Thing(SPEC)


def _big_integer(asked):
    base = whole(asked.value(1)) or 10
    for text in asked.texts(asked.value(0)):
        if len(text) < MAX_TEXT and base in (10, 16):
            digits = re.fullmatch("[0-9]+" if base == 10 else "[0-9a-fA-F]+", text)
            if digits:
                return Thing("number", data={"bits": int(text, base).bit_length()})
    return None


def uses_key(purpose):
    """initSign, init and similar: a later call on the object shows the purpose."""

    def rule(asked):
        used_for(asked, purpose)
        return asked.owner

    return rule


# Helpers of the reader


def _typed(asked):
    """A value, or if it is not known an object of its declared type."""
    _taken(asked)
    value = asked.args[0]
    # A key of any type can get its type here, such as by a cast.
    known = [
        o
        for o in options(value)
        if not (isinstance(o, Lit) and o.value is None)
        and not (isinstance(o, Thing) and o.kind == KEY and not (o.algorithm or o.uses))
    ]
    if known:
        return value
    for option in options(asked.args[1]):
        if isinstance(option, Type):
            return option
        if isinstance(option, Ref) and option.name in OBJECTS:
            kind, algorithm = OBJECTS[option.name]
            return Thing(kind, algorithm, typed=True)
    return value


def _quiet(asked):
    _taken(asked)
    return asked.args[0] if asked.args else None


def _handed(asked):
    """Type::method. Who calls it later is not followed, so this place counts."""
    _taken(asked)
    for option in options(asked.value(0)):
        if isinstance(option, Ref) and option.name in RULES.bare:
            asked.api = option.name
            asked.found(RULES.bare[option.name])


def _taken(asked):
    """Constants that this only passes on are reported where they are used."""
    for value in asked.args:
        asked.flow.taken.update((id(o), o) for o in options(value))


@dataclass(slots=True, frozen=True, eq=False)
class Made(Lit):
    """A text or number that was put together. It equals a Made with the same value.

    places: how often each place in the code has had a part in it.
    """

    places: dict = field(default_factory=dict)


def _pieces(asked, value):
    """The texts and numbers a value can be, with a gap for anything else."""
    found = [
        option
        if isinstance(option, Lit) and type(option.value) in (str, int)
        else Lit(GAP)
        for option in options(value) or (None,)
    ]
    if any(isinstance(piece.value, str) for piece in found):
        asked.read(value)
    return found


def _again(asked, parts):
    """Leave a gap for what this place has made longer twice, as in s = s + "_".

    Without this a text or number grows for as long as anyone looks.
    """
    here = id(asked.node)
    adds = [any(piece.value not in ("", 0) for piece in part) for part in parts]
    longer, gap = sum(adds), Made(GAP, places={here: 2})
    return [
        [
            gap
            if longer > own and isinstance(p, Made) and p.places.get(here, 0) > 1
            else p
            for p in part
        ]
        for own, part in zip(adds, parts, strict=True)
    ]


def _places(asked, parts):
    """The places of all parts, and this one."""
    found, here = {}, id(asked.node)
    for piece in (piece for part in parts for piece in part):
        if isinstance(piece, Made) and len(found) < MAX_CHOICES:
            for place, count in piece.places.items():
                found[place] = max(count, found.get(place, 0))
    return found | {here: found.get(here, 0) + 1}


def _joined(asked, parts):
    """Every text that the parts can form together, in order."""
    found, parts = [""], _again(asked, parts)
    for part in parts:
        found = [f"{old}{new.value}" for old in found for new in part]
        if len(found) > MAX_CHOICES:
            # If a rule reads this, what was left out is an unknown algorithm.
            found[MAX_CHOICES:] = [GAP]
        if max(map(len, found)) > MAX_TEXT:
            return None
    places = _places(asked, parts)
    found = [re.sub(f"{GAP}+", GAP, text) for text in found]
    # The place that passed a part to this function stays the place to report.
    value = merged(*[Made(text, asked.passed, places=places) for text in found])
    return replace(value, picked=asked.picked) if isinstance(value, Many) else value


def _concat(asked):
    """a + b, for numbers and for texts. An unknown part leaves a gap."""
    _taken(asked)
    parts = [_pieces(asked, value) for value in asked.args]
    if all(len(part) == 1 and type(part[0].value) is int for part in parts):
        parts = _again(asked, parts)
        if any(part[0].value == GAP for part in parts):
            return None
        total = min(sum(part[0].value for part in parts), 1 << 32)
        return Made(total, places=_places(asked, parts))
    pieces = [piece.value for part in parts for piece in part]
    if any(isinstance(text, str) and text != GAP for text in pieces):
        return _joined(asked, parts)
    return None


def _on_text(change):
    """A method of String that gives another text."""

    def rule(asked):
        owner = asked.owner
        if not (isinstance(owner, Lit) and isinstance(owner.value, str)):
            return None
        # A language given to toUpperCase changes nothing in algorithm names.
        args = [] if change in (str.upper, str.lower) else asked.args
        texts = [next(iter(asked.texts(value)), None) for value in args]
        if None in texts:
            return None
        try:
            changed = change(owner.value, *texts)
        except TypeError:
            return None
        place = owner.place or asked.passed
        places = owner.places if isinstance(owner, Made) else {}
        made = Made(changed, place, places=places)
        return made if len(changed) <= MAX_TEXT else None

    return rule


def _format(asked):
    """String.format and formatted with %s and %d only."""
    values, template = asked.args, None
    if isinstance(asked.owner, Lit):
        template = asked.owner.value
    else:
        for index in (0, 1):
            texts = asked.texts(asked.value(index))
            if texts:
                template, values = texts[0], asked.args[index + 1 :]
                break
    if not isinstance(template, str) or len(template) > MAX_TEXT:
        return None
    pieces = re.split("%[sd]", template)
    if "%" in "".join(pieces) or len(pieces) - 1 != len(values):
        return None
    parts = [[Lit(pieces[0])]]
    for value, piece in zip(values, pieces[1:], strict=True):
        parts += (_pieces(asked, value), [Lit(piece)])
    return _joined(asked, parts)


def _value_of(asked):
    return asked.args[0] if asked.args else None


def _join_texts(asked):
    parts = []
    for value in asked.args[1:]:
        items = value.values if isinstance(value, Seq) else [value]
        for item in items:
            parts += (_pieces(asked, asked.args[0]), _pieces(asked, item))
    return _joined(asked, parts[1:]) if parts else None


def _mentioned(asked, first=0, step=1):
    """What a list or table names is a hint until something uses it."""
    _taken(asked)
    for value, node in [*zip(asked.args, asked.node.args, strict=False)][first::step]:
        asked.flow._mention(value, node)


def _list(asked):
    _mentioned(asked)
    return Seq(list(asked.args))


def _listed(asked):
    """A copy of the list that a method was called on, if it is a known one."""
    lists = [o for o in options(asked.value(0)) if isinstance(o, Seq)]
    return merged(*[Seq(list(o.values), dict(o.places)) for o in lists])


def _new_list(asked):
    """An empty list or set, or a copy of another one."""
    copied = [o for o in options(asked.value(0)) if isinstance(o, Seq)]
    found = [value for o in copied for value in o.values]
    if len(found) > MAX_ITEMS:
        asked.flow.problem = COMPLEX
    return Seq(found[:MAX_ITEMS])


def _known_lists(asked):
    """The lists of this file that a method is called on, if a plain name holds them."""
    base = asked.node.func.base if isinstance(asked.node.func, Attr) else None
    if isinstance(base, Name) or (
        isinstance(base, Attr) and isinstance(base.base, Name)
    ):
        return [o for o in options(asked.flow.value(base)) if isinstance(o, Seq)]
    return []


def _add(asked):
    """add(value) and add(place, value). Which entries were there before can depend on
    a condition."""
    _mentioned(asked)
    for known in _known_lists(asked):
        asked.flow.grow(known, asked.args[-1:], len(asked.args) > 1)
        if known.added > MAX_ITEMS:
            asked.flow.problem = COMPLEX


def _add_all(asked):
    """addAll(list) and addAll(place, list)"""
    more = asked.flow.listed(asked.value(len(asked.args) - 1))
    for known in _known_lists(asked):
        asked.flow.grow(known, more, len(asked.args) > 1)


def _set(asked):
    place = whole(asked.value(0))
    for known in _known_lists(asked):
        if len(asked.args) == 2:
            known.values = [
                merged(value, asked.args[1]) if place in (None, index) else value
                for index, value in enumerate(known.values)
            ]


def _get(asked):
    """A known position gives its value. Any other is a choice made at run time."""
    lists, place = _known_lists(asked), whole(asked.value(0))
    if place is not None:
        known = [o for o in lists if place < len(o.values) or o.own is not None]
        return merged(*[o.values[min(place, len(o.values) - 1)] for o in known])
    found = merged(*[value for o in lists for value in o.values])
    return replace(found, picked=True) if isinstance(found, Many) else found


def _put(table, name, value):
    """Add one row. A key that is not text is only found by a run-time choice."""
    text = next((o.value for o in options(name) if isinstance(o, Lit)), None)
    rows = table.data
    if text in rows:
        rows[text] = merged(rows[text], value)
    else:
        rows[len(rows) if text is None else text] = value


def _map(asked):
    """Map.of(key, value, ...) and an empty map that is filled later."""
    table = Thing(MAP)
    if asked.api.endswith(".of"):
        _mentioned(asked, 1, 2)
        for index in range(0, len(asked.args) - 1, 2):
            _put(table, asked.args[index], asked.args[index + 1])
    elif asked.api.endswith(".ofEntries"):
        for value in asked.args:
            for option in options(value):
                if isinstance(option, Thing) and option.kind == "entry":
                    _put(table, *option.data["pair"])
    return table


def _entry(asked):
    _mentioned(asked, 1)
    pair = asked.value(0), asked.value(1)
    return Thing("entry", data={"pair": pair}) if len(asked.args) == 2 else None


def _map_put(asked):
    _mentioned(asked, 1)
    if isinstance(asked.owner, Thing) and len(asked.args) > 1:
        _put(asked.owner, *asked.args[:2])


def _map_get(asked):
    """A known key gives its value. Any other key is a choice made at run time."""
    if not isinstance(asked.owner, Thing):
        return None
    rows, wanted = asked.owner.data, asked.texts(asked.value(0))
    if wanted:
        return merged(*[rows.get(text) for text in wanted])
    found = merged(*rows.values(), *asked.args[1:])
    return replace(found, picked=True) if isinstance(found, Many) else found


# TLS


def _version(asked, text):
    """Report an outdated version. For others the library chooses the key exchange."""
    plain = catalog.plain(text)
    known = catalog.version(text)
    if plain in ("dtlsv1", "dtlsv10"):
        asked.report("TLS 1.1", note=DTLS)
    elif known and catalog.ALGORITHMS[known][0]:
        asked.report(known)
    elif known or plain in ("tls", "ssl", "default", "dtls", "dtlsv12", "dtlsv13"):
        # The JDK takes "SSL" as another name for "TLS".
        asked.hint(TLS_DEFAULT, DEFAULT)
    else:
        return False
    return True


def _tls_context(asked):
    for text in names(asked, asked.value(0)) or [GAP]:
        if not _version(asked, text):
            asked.report(UNKNOWN, EXCHANGE, note=HIDDEN if GAP in text else UNFAMILIAR)
    return Thing("javax.net.ssl.SSLContext")


def _tls_default(asked):
    asked.hint(TLS_DEFAULT, DEFAULT)
    return Thing("javax.net.ssl.SSLContext")


def _protocols(asked, index=0):
    for text in dict.fromkeys(
        part for text in names(asked, asked.value(index)) for part in text.split(",")
    ):
        _version(asked, text)


def _suites(asked, index=0):
    for named in catalog.suites(":".join(asked.texts(asked.value(index)))):
        asked.found(named)


def _groups(asked, index=0):
    if asked.given(index):
        texts = asked.texts(asked.value(index))
        found = catalog.groups(":".join(texts)) if texts else None
        for named in found or [Named(UNKNOWN, EXCHANGE, note=HIDDEN)]:
            asked.found(named)


def _known_groups(asked):
    for named in catalog.groups(":".join(asked.texts(asked.value(0)))):
        asked.found(named)


def _on_any(rule):
    """A setting of the JDK on an object whose class is not visible."""

    def named(asked):
        asked.api = f"javax.net.ssl.*.{asked.api}"
        rule(asked)

    return named


def _tls_parameters(asked):
    _suites(asked, 0)
    _protocols(asked, 1)
    return Thing("javax.net.ssl.SSLParameters")


SETTINGS = {
    "https.protocols": _protocols,
    "jdk.tls.client.protocols": _protocols,
    "jdk.tls.server.protocols": _protocols,
    "https.cipherSuites": _suites,
    "jdk.tls.client.cipherSuites": _suites,
    "jdk.tls.server.cipherSuites": _suites,
    "jdk.tls.namedGroups": _groups,
}


def _property(asked):
    """System.setProperty for the settings of TLS."""
    for text in asked.texts(asked.value(0)):
        for name, rule in SETTINGS.items():
            if text.casefold() == name.casefold():
                asked.api = name
                rule(asked, 1)


# Bouncy Castle


def _digest_object(algorithm):
    def rule(asked):
        use = asked.found(Named(algorithm), loose=True)
        return Thing(f"{BC}.crypto.Digest", algorithm, (use,))

    return rule


def _engine(algorithm):
    """A block cipher. What it is put into can say more about it."""

    def rule(asked):
        use = asked.found(Named(algorithm), loose=True)
        return Thing(f"{BC}.crypto.BlockCipher", algorithm, (use,))

    return rule


def _rsa_engine(asked):
    use = asked.found(Named("RSA"), loose=True)
    return Thing(WRAPPED, "RSA", (use,))


def _encoding(asked):
    """OAEP and PKCS #1 around an engine: this is encryption."""
    for value in asked.args[1:]:
        asked.hashes(value=value)
    used_for(asked, EXCHANGE, asked.args[:1])
    return asked.args[0] if asked.args else None


def signer(algorithm, *, curve=None):
    """A signer. It takes in the engine and the hash functions it is made of."""

    def rule(asked):
        found = [h for value in asked.args for h in asked.hashes(value=value)]
        hashed = sorted(
            (h for h in found if h in catalog.HASHES.values()),
            key=lambda name: name not in catalog.WEAK_HASHES,
        )
        use = asked.found(
            Named(algorithm, SIGNATURE, {"curve": curve} if curve else {})
        )
        if hashed:
            use.parameters["signature_hash"] = hashed[0]
        return Thing(f"{BC}.crypto.Signer", algorithm, (use,))

    return rule


def _hashed_signer(asked):
    """DSADigestSigner(signer, digest): the hash belongs to the signer inside."""
    hashed = [h for value in asked.args[1:] for h in asked.hashes(value=value)]
    for option in options(asked.value(0)):
        if isinstance(option, Thing):
            for use in option.uses:
                if hashed:
                    use.parameters["signature_hash"] = hashed[0]
            return option
    return None


def _agreement(algorithm, **more):
    def rule(asked):
        use = asked.found(Named(algorithm, EXCHANGE, more))
        return Thing(f"{BC}.crypto.BasicAgreement", algorithm, (use,))

    return rule


def takes_parts(algorithm):
    """A MAC or key derivation. Hash functions and ciphers inside are part of it."""

    def rule(asked):
        found = [h for value in asked.args for h in asked.hashes(value=value)]
        if algorithm == "HMAC":
            asked.mac(algorithm, found)
        else:
            asked.report(algorithm)

    return rule


def _bc_generator(algorithm, purpose=None):
    def rule(asked):
        use = asked.report(algorithm, purpose)
        return Thing(GENERATOR, algorithm, (use,))

    return rule


def _authority(asked):
    """BasicConstraints(true) or a path length marks a certificate authority."""
    marked = any(
        isinstance(o, Lit) and (o.value is True or type(o.value) is int)
        for o in options(asked.value(0))
    )
    return Thing(AUTHORITY) if marked else None


def _issuer(asked):
    used_for(asked, CERTIFICATE)
    return Thing(ISSUER)


def _extension(asked):
    for value in asked.args:
        for option in options(value):
            if isinstance(option, Thing) and option.kind == AUTHORITY:
                asked.owner.data["long_lived"] = True
    return asked.owner


def _issued(asked):
    """A certificate, request or revocation list is signed with this signer."""
    for value in asked.args:
        for option in options(value):
            if isinstance(option, Thing) and option.kind == SIGNER:
                known = _issues(option)
                for key in option.data.get("keys", ()):
                    for use in key.uses:
                        if not known:
                            use.purposes.discard(SIGNATURE)
                        use.purposes.add(CERTIFICATE)
                for use in option.uses:
                    use.purposes.add(CERTIFICATE)
                    use.purpose = CERTIFICATE
                    if isinstance(asked.owner, Thing) and asked.owner.data.get(
                        "long_lived"
                    ):
                        use.parameters["long_lived"] = True


def _issues(signer):
    """Did the first pass see that this signer signs a certificate?"""
    return any(CERTIFICATE in use.purposes for use in signer.uses)


def _content_signer(asked):
    signer = same(SIGNER)(asked)
    keys = used_for(asked, CERTIFICATE if _issues(signer) else SIGNATURE)
    signer.data = signer.data | {"keys": keys}
    return signer


def _recipient(purpose):
    """A message for the holder of a key, whose type only the key can show."""

    def rule(asked):
        if not asked.near(*used_for(asked, purpose)):
            asked.report(UNKNOWN, purpose, note=HIDDEN)

    return rule


def _identifier(asked):
    """DefaultSignatureAlgorithmIdentifierFinder().find("SHA256withRSA")"""
    for text in asked.texts(asked.value(0)):
        if named := read_signature(text):
            return Thing("identifier", data=dict(named.parameters))
    return None


def _bc_signer(algorithm):
    def rule(asked):
        hashed = None
        for option in options(asked.value(0)):
            if isinstance(option, Thing):
                hashed = hashed or option.data.get("signature_hash")
        use = asked.report(algorithm, SIGNATURE, signature_hash=hashed)
        return Thing(SIGNERS, algorithm, (use,))

    return rule


# JSON Web Tokens


def jose(purpose, *places, kind=None, texts=True):
    """A call that names the algorithm of a token."""

    def rule(asked):
        values = [asked.value(p) for p in places] if places else asked.args
        found = []
        for value in values:
            texts_ = names(asked, value) if texts else asked.names(value)
            found += [named for text in texts_ if (named := read_jose(text))]
        found = catalog.distinct(found)
        if not found and places and asked.given(places[0]):
            if any(isinstance(o, Thing) for o in options(values[0])):
                return Thing(kind) if kind else None
            found = [Named(UNKNOWN, purpose, note=HIDDEN)]
        return make(kind, [asked.found(named) for named in found])

    return rule


def _signed_token(asked):
    """signWith(key, algorithm), signWith(algorithm, key) or signWith(key)."""
    keys = used_for(asked, SIGNATURE)
    found = _token_names(asked)
    if not found and isinstance(asked.owner, Thing):
        found = _by_key(asked, keys, SIGNATURE)
    for named in catalog.distinct(found):
        asked.found(named)
    return asked.owner


def _token_names(asked):
    """What the arguments name. Which object a key belongs to does not matter then."""
    found = []
    for value in asked.args:
        before = asked.unsure
        some = [named for t in asked.names(value) if (named := read_jose(t))]
        asked.unsure = asked.unsure if some else before
        found += some
    return found


def _by_key(asked, keys, purpose):
    """Without a named algorithm the key decides."""
    if asked.near(*keys):
        return []
    curved, symmetric = ("ECDSA", "HMAC") if purpose == SIGNATURE else ("ECDH", "AES")
    found = [
        Named(symmetric)
        if key.algorithm == SYMMETRIC
        else read_key("XDH")
        if key.algorithm == "XDH"
        else Named(UNKNOWN, purpose, note=HIDDEN)
        if key.algorithm == UNKNOWN
        else Named(curved if key.algorithm == "EC" else key.algorithm, purpose)
        for key in keys
        if key.algorithm
    ]
    if found:
        return found
    before = asked.unsure
    if not keys and asked.texts(asked.value(0)):
        asked.unsure = before  # every text is a key for HMAC
        return [Named("HMAC")]
    return [Named(UNKNOWN, purpose, note=HIDDEN)]


def _checked_token(purpose):
    """verifyWith(key), setSigningKey(key) and decryptWith(key)."""

    def rule(asked):
        keys = used_for(asked, purpose)
        for named in _by_key(asked, keys, purpose):
            asked.found(named)
        return asked.owner

    return rule


def _encrypted_token(asked):
    keys = used_for(asked, EXCHANGE)
    found = _token_names(asked)
    if not found and isinstance(asked.owner, Thing):
        found = _by_key(asked, keys, EXCHANGE)
    for named in catalog.distinct(found):
        asked.found(named)
    return asked.owner


def _token_key(asked):
    """Keys.keyPairFor(SignatureAlgorithm.ES256) and Jwts.SIG.ES256.keyPair()"""
    texts = names(asked, asked.value(0)) if asked.args else []
    if not asked.args and isinstance(asked.owner, Lit):
        texts = [asked.owner.value]
    found = [named for text in texts if (named := read_jose(text))]
    return make(PAIR, [asked.found(named) for named in found])


def _token_pair(name):
    def rule(asked):
        named = read_jose(name)
        return make(PAIR, [asked.found(named)])

    return rule


def _key_object(algorithm, purpose):
    """A signer, verifier or encrypter that takes a key."""

    def rule(asked):
        used_for(asked, purpose)
        use = asked.found(Named(algorithm, purpose), loose=True)
        return Thing(f"{NIMBUS}.provider", algorithm, (use,))

    return rule


def _token(asked):
    """A token knows its header, which names the algorithm."""
    for option in options(asked.value(0)):
        if isinstance(option, Thing):
            return Thing(f"{NIMBUS}.JWSObject", option.algorithm, option.uses)
    return Thing(f"{NIMBUS}.JWSObject")


def _provided(asked):
    """token.sign(signer): the header has already named the algorithm."""
    owner = asked.owner
    for option in options(asked.value(0)):
        if (
            isinstance(owner, Thing)
            and isinstance(option, Thing)
            and option.algorithm in {use.algorithm for use in owner.uses}
        ):
            asked.names(asked.value(0))


def _parsed(asked):
    """JWSAlgorithm.parse("RS256") and Curve.parse("P-256")"""
    return asked.value(0)


def sized_key(algorithm, kind, purpose=None):
    def rule(asked):
        use = asked.report(algorithm, purpose, key_bits=smallest(asked, asked.value(0)))
        return Thing(kind, algorithm, (use,))

    return rule


def curve_key(kind, default="EC"):
    """A key for a curve that is given as text or as a known constant."""

    def rule(asked):
        for text in names(asked, asked.value(0)):
            data = describe(text)
            if "algorithm" in data:
                note = XDH if text == "XDH" else None
                return make(kind, [asked.report(data["algorithm"], note=note)])
            if data:
                return make(kind, [asked.report("EC", curve=data["curve"])])
        note = HIDDEN if default == UNKNOWN else None
        return make(kind, [asked.report(default, note=note)])

    return rule


def _constraints(first):
    """An allow list of algorithms. A block list uses none of them."""

    def rule(asked):
        kinds = [o.name for o in options(asked.value(0)) if isinstance(o, Ref)]
        if any(name.endswith(("BLOCK", "BLACKLIST")) for name in kinds):
            return None
        found = []
        for value in asked.args[first:]:
            for text in names(asked, value):
                found += [named] if (named := read_jose(text)) else []
        for named in catalog.distinct(found):
            asked.found(named)
        return asked.owner

    return rule


def _old_certificate(asked):
    """X509V3CertificateGenerator.setSignatureAlgorithm of old versions."""
    for text in asked.texts(asked.value(0)) or [GAP]:
        named = read_signature(text) or Named(UNKNOWN, note=HIDDEN)
        asked.found(named._replace(purpose=CERTIFICATE))


def _made_pair(algorithm, size):
    def rule(asked):
        more = {"key_bits": size} if algorithm == "RSA" else {"curve": f"P-{size}"}
        return make(PAIR, [asked.found(Named(algorithm, SIGNATURE, more))])

    return rule


TEXT = {
    "trim": str.strip,
    "strip": str.strip,
    "intern": str,
    "toString": str,
    "toUpperCase": str.upper,
    "toLowerCase": str.lower,
    "concat": str.__add__,
    "replace": str.replace,
}


def mac(hashed):
    return lambda asked: asked.mac("HMAC", [hashed])


def _xml_digest(asked):
    for text in names(asked, asked.value(0)) or [GAP]:
        named = read_hash(text.rpartition("#")[2]) or Named(UNKNOWN, note=HIDDEN)
        asked.found(named._replace(purpose=SIGNATURE))


# Tables: full names of the libraries


def _constants(owner, known):
    return {f"{owner}.{name}": text for name, text in known.items()}


SIGNED = {
    name: name
    for name in (
        *(
            f"{kind}{size}"
            for kind in ("HS", "RS", "PS", "ES")
            for size in (256, 384, 512)
        ),
        *("ES256K", "EdDSA", "Ed25519", "Ed448"),
    )
}
WRAPS = {
    "RSA1_5": "RSA1_5",
    "RSA_OAEP": "RSA-OAEP",
    **{f"RSA_OAEP_{size}": f"RSA-OAEP-{size}" for size in (256, 384, 512)},
    **{
        f"ECDH_{kind}{'_' + key if key else ''}": f"ECDH-{kind}{'+' + key if key else ''}"
        for kind in ("ES", "1PU")
        for key in ("", "A128KW", "A192KW", "A256KW")
    },
    **{
        f"A{size}{kind}": f"A{size}{kind}"
        for size in (128, 192, 256)
        for kind in ("KW", "GCMKW")
    },
    "PBES2_HS256_A128KW": "PBES2-HS256+A128KW",
    "PBES2_HS384_A192KW": "PBES2-HS384+A192KW",
    "PBES2_HS512_A256KW": "PBES2-HS512+A256KW",
    "DIR": "dir",
    "DIRECT": "dir",
}
CONTENTS = {
    **{f"A{size}GCM": f"A{size}GCM" for size in (128, 192, 256)},
    "A128CBC_HS256": "A128CBC-HS256",
    "A192CBC_HS384": "A192CBC-HS384",
    "A256CBC_HS512": "A256CBC-HS512",
}
SPRING = "org.springframework.security.oauth2"
TOKEN_NAMES = {
    **_constants("io.jsonwebtoken.SignatureAlgorithm", SIGNED),
    **_constants("io.jsonwebtoken.Jwts.SIG", SIGNED),
    **_constants("io.jsonwebtoken.Jwts.KEY", WRAPS),
    **_constants("io.jsonwebtoken.Jwts.ENC", CONTENTS),
    **_constants(f"{NIMBUS}.JWSAlgorithm", SIGNED),
    **_constants(f"{NIMBUS}.JWEAlgorithm", WRAPS),
    **_constants(f"{NIMBUS}.EncryptionMethod", CONTENTS),
    f"{NIMBUS}.JWSAlgorithm.Family.RSA": "RS256",
    f"{NIMBUS}.JWSAlgorithm.Family.EC": "ES256",
    f"{NIMBUS}.JWSAlgorithm.Family.ED": "EdDSA",
    f"{NIMBUS}.JWSAlgorithm.Family.HMAC_SHA": "HS256",
    **_constants(f"{SPRING}.jose.jws.SignatureAlgorithm", SIGNED),
    **_constants(f"{SPRING}.jose.jws.JwsAlgorithms", SIGNED),
    **_constants(f"{SPRING}.jose.jws.MacAlgorithm", SIGNED),
    **_constants(f"{JOSE4J}.jwe.KeyManagementAlgorithmIdentifiers", WRAPS),
    **_constants(
        f"{JOSE4J}.jws.AlgorithmIdentifiers",
        {
            **{f"HMAC_SHA{size}": f"HS{size}" for size in (256, 384, 512)},
            **{f"RSA_USING_SHA{size}": f"RS{size}" for size in (256, 384, 512)},
            **{f"RSA_PSS_USING_SHA{size}": f"PS{size}" for size in (256, 384, 512)},
            "ECDSA_USING_P256_CURVE_AND_SHA256": "ES256",
            "ECDSA_USING_P384_CURVE_AND_SHA384": "ES384",
            "ECDSA_USING_P521_CURVE_AND_SHA512": "ES512",
            "ECDSA_USING_SECP256K1_CURVE_AND_SHA256": "ES256K",
            "EDDSA": "EdDSA",
        },
    ),
}
SETS = (
    "ml_kem_512",
    "ml_kem_768",
    "ml_kem_1024",
    "ml_dsa_44",
    "ml_dsa_65",
    "ml_dsa_87",
)
TINK = "com.google.crypto.tink"
TINK_NAMES = {
    f"{TINK}.{owner}.{name}": name
    for owners, known in (
        (
            (
                "signature.SignatureKeyTemplates",
                "signature.PredefinedSignatureParameters",
            ),
            (
                *(f"ECDSA_{c}" for c in ("P256", "P384", "P521")),
                *(f"ECDSA_{c}_IEEE_P1363" for c in ("P256", "P384", "P521")),
                *("ECDSA_P256_NO_PREFIX", "ECDSA_P256_IEEE_P1363_WITHOUT_PREFIX"),
                *("ED25519", "ED25519WithRawOutput", "RSA_SSA_PKCS1_3072_SHA256_F4"),
                "RSA_SSA_PKCS1_3072_SHA256_F4_WITHOUT_PREFIX",
                "RSA_SSA_PKCS1_4096_SHA512_F4",
                "RSA_SSA_PSS_3072_SHA256_SHA256_32_F4",
                "RSA_SSA_PSS_4096_SHA512_SHA512_64_F4",
                *("ML_DSA_65", "ML_DSA_65_NO_PREFIX"),
                *("SLH_DSA_SHA2_128S", "SLH_DSA_SHA2_128S_NO_PREFIX"),
            ),
        ),
        (
            ("hybrid.HybridKeyTemplates", "hybrid.PredefinedHybridParameters"),
            (
                "ECIES_P256_HKDF_HMAC_SHA256_AES128_GCM",
                "ECIES_P256_HKDF_HMAC_SHA256_AES128_GCM_COMPRESSED_WITHOUT_PREFIX",
                "ECIES_P256_HKDF_HMAC_SHA256_AES128_CTR_HMAC_SHA256",
                "HPKE_X25519_HKDF_SHA256_AES_128_GCM",
                "HPKE_P256_HKDF_SHA256_AES_128_GCM",
                "HPKE_XWING_HKDF_SHA256_CHACHA20_POLY1305",
            ),
        ),
    )
    for owner in owners
    for name in known
}
ANDROID = {
    "RSA": "RSA",
    "EC": "EC",
    "AES": "AES",
    "3DES": "DESede",
    **{f"HMAC_SHA{n}": f"HmacSHA{n}" for n in (1, 224, 256, 384, 512)},
    **{"ML_DSA": "ML-DSA", "ML_DSA_65": "ML-DSA-65", "ML_DSA_87": "ML-DSA-87"},
}
XML = "javax.xml.crypto.dsig"
CMS = f"{BC}.cms.CMSAlgorithm"
NAMES = {
    **TOKEN_NAMES,
    **TINK_NAMES,
    **_constants(
        f"{XML}.SignatureMethod",
        {
            **{
                f"{kind}_SHA{size}": f"{kind}-SHA{size}"
                for kind in ("RSA", "ECDSA", "HMAC", "DSA")
                for size in (1, 224, 256, 384, 512)
            },
            **{
                f"SHA{size}_RSA_MGF1": f"sha{size}-rsa-MGF1"
                for size in (1, 224, 256, 384, 512)
            },
            **{"RSA_PSS": "rsa-pss", "ED25519": "Ed25519", "ED448": "Ed448"},
        },
    ),
    **_constants(
        f"{XML}.DigestMethod",
        {
            **{f"SHA{size}": f"SHA-{size}" for size in (1, 224, 256, 384, 512)},
            **{f"SHA3_{size}": f"SHA3-{size}" for size in (224, 256, 384, 512)},
            "RIPEMD160": "RIPEMD160",
        },
    ),
    **{
        f"android.security.keystore.KeyProperties.KEY_ALGORITHM_{name}": text
        for name, text in ANDROID.items()
    },
    **_constants(
        CMS,
        {
            **{"DES_CBC": "DES/CBC", "DES_EDE3_CBC": "DESede/CBC"},
            **{f"{n}_CBC": f"{n}/CBC" for n in ("RC2", "IDEA", "CAST5", "SEED", "SM4")},
            **{
                f"AES{size}_{mode}": f"AES/{mode}"
                for size in (128, 192, 256)
                for mode in ("CBC", "CCM", "GCM")
            },
            **{f"CAMELLIA{size}_CBC": "Camellia/CBC" for size in (128, 192, 256)},
            "ChaCha20Poly1305": "ChaCha20-Poly1305",
            **{
                f"{kind}_SHA{size}KDF": "ECDH"
                for kind in ("ECDH", "ECCDH", "ECMQV")
                for size in (1, 224, 256, 384, 512)
            },
            **{f"ECDH_HKDF_SHA{size}": "ECDH" for size in (256, 384, 512)},
        },
    ),
    **{
        f"{CODEC}.HmacAlgorithms.HMAC_{name}": f"Hmac{name.replace('_', '')}"
        for name in ("MD5", *(f"SHA_{n}" for n in (1, 224, 256, 384, 512)))
    },
    **{
        f"java.security.spec.NamedParameterSpec.{name.upper()}": name.replace("_", "-")
        for name in ("X25519", "X448", "Ed25519", "Ed448", *SETS)
    },
    **{
        f"{BC}.jcajce.spec.ML{name[3:6].upper()}ParameterSpec.{name}": name.replace(
            "_", "-"
        )
        for name in SETS
    },
    **_constants(
        "org.apache.commons.codec.digest.MessageDigestAlgorithms",
        {
            **{"MD2": "MD2", "MD5": "MD5", "SHA_1": "SHA-1"},
            **{f"SHA_{n}": f"SHA-{n}" for n in ("224", "256", "384", "512")},
            **{f"SHA3_{n}": f"SHA3-{n}" for n in ("224", "256", "384", "512")},
        },
    ),
    **_constants(
        f"{NIMBUS}.jwk.Curve",
        {
            **{"P_256": "P-256", "P_384": "P-384", "P_521": "P-521"},
            **{"SECP256K1": "secp256k1", "P_256K": "secp256k1"},
            **{name: name for name in ("Ed25519", "Ed448", "X25519", "X448")},
        },
    ),
    **_constants(
        f"{JOSE4J}.keys.EllipticCurves",
        {
            **{f"P{n}": f"P-{n}" for n in (256, 384, 521)},
            **{f"P_{n}": f"P-{n}" for n in (256, 384, 521)},
            **{"SECP256K1": "secp256k1", "SECP_256K1": "secp256k1"},
        },
    ),
}

JCA = {
    "java.security.MessageDigest": instance("java.security.MessageDigest", read_hash),
    "java.security.Signature": instance(
        "java.security.Signature", read_signature, SIGNATURE
    ),
    GENERATOR: instance(GENERATOR, read_key),
    "java.security.AlgorithmParameterGenerator": instance(GENERATOR, read_key),
    "java.security.KeyFactory": _key_factory,
    "java.security.KeyStore": result("java.security.KeyStore"),
    "java.security.cert.CertificateFactory": result(
        "java.security.cert.CertificateFactory"
    ),
    "javax.crypto.Cipher": instance("javax.crypto.Cipher", read_cipher, EXCHANGE),
    "javax.crypto.KeyAgreement": instance(
        "javax.crypto.KeyAgreement", read_agreement, EXCHANGE
    ),
    "javax.crypto.KEM": instance("javax.crypto.KEM", read_kem, EXCHANGE),
    "javax.crypto.Mac": instance("javax.crypto.Mac", read_mac),
    "javax.crypto.SecretKeyFactory": instance(
        "javax.crypto.SecretKeyFactory", read_secret
    ),
    "javax.crypto.KeyGenerator": instance("javax.crypto.KeyGenerator", read_secret),
    "javax.crypto.KDF": instance("javax.crypto.KDF", read_kdf),
    "javax.net.ssl.SSLContext": _tls_context,
}
# Bouncy Castle: class name without its ending, and what it is.
DIGESTS = {
    **{name: catalog.digest(name) for name in ("MD2", "MD4", "MD5", "SHA1", "SHA224")},
    **{name: catalog.digest(name) for name in ("SHA256", "SHA384", "SHA512", "SHA3")},
    **{"SHA512t": "SHA-2", "SHAKE": "SHA-3", "Keccak": "SHA-3", "SM3": "SM3"},
    **{"RIPEMD160": "RIPEMD-160", "Blake2b": "BLAKE2", "Blake2s": "BLAKE2"},
    "Blake3": "BLAKE3",
}
ENGINES = {
    **{"DES": "DES", "DESede": "3DES", "DESedeWrap": "3DES", "RC2": "RC2"},
    **{"RC2Wrap": "RC2", "RC4": "RC4", "Blowfish": "Blowfish", "CAST5": "CAST5"},
    **{"IDEA": "IDEA", "AES": "AES", "AESFast": "AES", "AESLight": "AES"},
    **{"AESWrap": "AES", "Rijndael": "AES", "ChaCha": "ChaCha20"},
    **{"ChaCha7539": "ChaCha20", "XChaCha20": "ChaCha20", "Salsa20": "Salsa20"},
    **{"XSalsa20": "Salsa20", "Camellia": "Camellia", "ARIA": "ARIA", "SEED": "SEED"},
    **{"SM4": "SM4", "Twofish": "Twofish", "Serpent": "Serpent"},
}
SIGNERS_BC = {
    **{"DSA": "DSA", "ECDSA": "ECDSA", "RSADigest": "RSA", "PSS": "RSA"},
    **{"X931": "RSA", "ISO9796d2": "RSA", "ISO9796d2PSS": "RSA", "ECNR": "ECDSA"},
    **{"Ed25519": "Ed25519", "Ed25519ctx": "Ed25519", "Ed25519ph": "Ed25519"},
    **{"Ed448": "Ed448", "Ed448ph": "Ed448", "MLDSA": "ML-DSA", "HashMLDSA": "ML-DSA"},
    **{"SLHDSA": "SLH-DSA", "HashSLHDSA": "SLH-DSA", "LMS": "LMS", "HSS": "LMS"},
    **{"XMSS": "XMSS", "XMSSMT": "XMSS"},
}
AGREEMENTS = {
    **dict.fromkeys(("DH", "DHBasic", "DHUnified", "MQVBasic"), "DH"),
    **dict.fromkeys(
        ("ECDHBasic", "ECDHCBasic", "ECDHRaw", "ECDHCRaw", "ECDHCStaged"), "ECDH"
    ),
    **dict.fromkeys(("ECDHCUnified", "ECMQVBasic", "ECMQVRaw", "ECVKO"), "ECDH"),
    **{"X25519": "X25519", "X448": "X448"},
}
GENERATORS = {
    **{"RSA": "RSA", "DSA": "DSA", "DH": "DH", "DHBasic": "DH", "ElGamal": "ElGamal"},
    **{"EC": "EC", "Ed25519": "Ed25519", "Ed448": "Ed448", "X25519": "X25519"},
    **{"X448": "X448", "MLKEM": "ML-KEM", "MLDSA": "ML-DSA", "SLHDSA": "SLH-DSA"},
    **{"LMS": "LMS", "HSS": "LMS", "XMSS": "XMSS", "XMSSMT": "XMSS"},
}
KEMS = {
    **{"MLKEM": "ML-KEM", "RSAKEM": "RSA", "ECIESKEM": "ECDH"},
}
# Packages in which versions 1.77 to 1.87 keep their post-quantum classes.
PQC = {
    **{f"mlkem.MLKEM{end}": "ML-KEM" for end in ("Generator", "Extractor")},
    "mlkem.MLKEMKeyPairGenerator": "ML-KEM",
    **{f"mldsa.{name}": "ML-DSA" for name in ("MLDSASigner", "HashMLDSASigner")},
    "mldsa.MLDSAKeyPairGenerator": "ML-DSA",
    **{f"slhdsa.{name}": "SLH-DSA" for name in ("SLHDSASigner", "HashSLHDSASigner")},
    "slhdsa.SLHDSAKeyPairGenerator": "SLH-DSA",
    **{f"lms.{name}": "LMS" for name in ("LMSSigner", "HSSSigner")},
    **{f"lms.{name}KeyPairGenerator": "LMS" for name in ("LMS", "HSS")},
    **{f"xmss.{name}": "XMSS" for name in ("XMSSSigner", "XMSSMTSigner")},
    **{f"xmss.{name}KeyPairGenerator": "XMSS" for name in ("XMSS", "XMSSMT")},
    **{
        f"crystals.kyber.Kyber{end}": "Kyber"
        for end in ("KEMGenerator", "KEMExtractor", "KeyPairGenerator")
    },
    **{
        f"crystals.dilithium.Dilithium{end}": "Dilithium"
        for end in ("Signer", "KeyPairGenerator")
    },
    **{
        f"sphincsplus.SPHINCSPlus{end}": "SPHINCS+"
        for end in ("Signer", "KeyPairGenerator")
    },
}
LIGHT = f"{BC}.crypto"
FIXED = {
    **{f"{BC}.pqc.crypto.{name}": algorithm for name, algorithm in PQC.items()},
    **{f"{LIGHT}.engines.{name}Engine": a for name, a in ENGINES.items()},
    **{f"{LIGHT}.digests.{name}Digest": a for name, a in DIGESTS.items()},
    **{f"{LIGHT}.signers.{name}Signer": a for name, a in SIGNERS_BC.items()},
    **{f"{LIGHT}.agreement.{name}Agreement": a for name, a in AGREEMENTS.items()},
    **{
        f"{LIGHT}.generators.{name}KeyPairGenerator": a
        for name, a in GENERATORS.items()
    },
}
ISSUERS = (
    *(f"{BC}.cert.X509v{n}CertificateBuilder" for n in (1, 3)),
    *(f"{BC}.cert.jcajce.JcaX509v{n}CertificateBuilder" for n in (1, 3)),
    *(f"{BC}.cert.bc.BcX509v{n}CertificateBuilder" for n in (1, 3)),
    *(f"{BC}.cert.X509v2CRLBuilder", f"{BC}.cert.jcajce.JcaX509v2CRLBuilder"),
    f"{BC}.pkcs.PKCS10CertificationRequestBuilder",
    f"{BC}.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder",
    f"{BC}.pkcs.bc.BcPKCS10CertificationRequestBuilder",
)
HASHERS = {
    **{"md2": "MD2", "md5": "MD5", "sha": "SHA-1", "sha1": "SHA-1"},
    **{f"sha{n}": "SHA-2" for n in ("256", "384", "512", "512_224", "512_256")},
    **{f"sha3_{n}": "SHA-3" for n in (224, 256, 384, 512)},
}
HASH_CALLS = {
    **{
        f"{CODEC}.DigestUtils.{n}{end}": a
        for n, a in HASHERS.items()
        for end in ("", "Hex")
    },
    **{f"{CODEC}.DigestUtils.get{n.capitalize()}Digest": a for n, a in HASHERS.items()},
    "com.google.common.hash.Hashing.md5": "MD5",
    "com.google.common.hash.Hashing.sha1": "SHA-1",
    **{f"com.google.common.hash.Hashing.sha{n}": "SHA-2" for n in (256, 384, 512)},
    **{
        f"org.springframework.util.DigestUtils.{name}": "MD5"
        for name in ("md5Digest", "md5DigestAsHex", "appendMd5DigestAsHex")
    },
}
SPRING_PASSWORDS = "org.springframework.security.crypto"  # noqa: S105
FUSION = "io.fusionauth.jwt"
FUSION_CALLS = {
    **{
        f"{FUSION}.{package}.{name}.newSHA{size}Signer": (algorithm, SIGNATURE)
        for package, name, algorithm in (
            ("rsa", "RSASigner", "RSA"),
            ("rsa", "RSAPSSSigner", "RSA"),
            ("ec", "ECSigner", "ECDSA"),
            ("hmac", "HMACSigner", "HMAC"),
        )
        for size in (256, 384, 512)
    },
    **{
        f"{FUSION}.{name}.new{kind}": (algorithm, SIGNATURE)
        for name, kind, algorithm in (
            ("rsa.RSAVerifier", "Verifier", "RSA"),
            ("rsa.RSAPSSVerifier", "Verifier", "RSA"),
            ("ec.ECVerifier", "Verifier", "ECDSA"),
            ("hmac.HMACVerifier", "Verifier", "HMAC"),
            ("ed.EdDSASigner", "Signer", "EdDSA"),
            ("ed.EdDSAVerifier", "Verifier", "EdDSA"),
        )
    },
}
TOKEN_KEYS = {
    **dict.fromkeys(("RSASSASigner", "RSASSAVerifier"), ("RSA", SIGNATURE)),
    **dict.fromkeys(("ECDSASigner", "ECDSAVerifier"), ("ECDSA", SIGNATURE)),
    **dict.fromkeys(("Ed25519Signer", "Ed25519Verifier"), ("Ed25519", SIGNATURE)),
    **dict.fromkeys(("MACSigner", "MACVerifier"), ("HMAC", None)),
    **dict.fromkeys(("RSAEncrypter", "RSADecrypter"), ("RSA", EXCHANGE)),
    **dict.fromkeys(("ECDHEncrypter", "ECDHDecrypter"), ("ECDH", EXCHANGE)),
    **dict.fromkeys(("ECDH1PUEncrypter", "ECDH1PUDecrypter"), ("ECDH", EXCHANGE)),
    **dict.fromkeys(("X25519Encrypter", "X25519Decrypter"), ("X25519", EXCHANGE)),
    **dict.fromkeys(("AESEncrypter", "AESDecrypter"), ("AES", EXCHANGE)),
    **dict.fromkeys(("DirectEncrypter", "DirectDecrypter"), ("AES", EXCHANGE)),
}
AUTH0 = "com.auth0.jwt.algorithms.Algorithm"
SOCKETS = ("SSLSocket", "SSLServerSocket", "SSLEngine")


class Calls(dict):
    """Rules by full name. A method of the file can have the same name as one of a
    library; crypto_java_syntax then adds "()" and the number of arguments."""

    def get(self, name, default=None):
        known, sign, _ = name.partition("()")
        rule = super().get(known, default)
        if not sign or rule is None:
            return rule

        def renamed(asked):
            asked.api = known
            return rule(asked)

        return renamed


CALLS = Calls(
    {
        TYPED: _typed,
        CONCAT: _concat,
        QUIET: _quiet,
        LISTED: _listed,
        HANDED: _handed,
        # Text
        **{f"text.{name}": _on_text(change) for name, change in TEXT.items()},
        "text.formatted": _format,
        "java.lang.String.format": _format,
        "java.lang.String.valueOf": _value_of,
        "java.lang.String.join": _join_texts,
        "java.math.BigInteger": _big_integer,
        **{
            f"java.util.{name}": _list
            for name in (
                "List.of",
                "Set.of",
                "Arrays.asList",
                "Collections.singletonList",
            )
        },
        "java.util.EnumSet.of": _list,
        **{
            f"java.util.{name}": _new_list
            for name in (
                *("ArrayList", "LinkedList", "Vector"),
                *("HashSet", "LinkedHashSet", "TreeSet"),
            )
        },
        **{
            f"java.util.{name}": _map
            for name in (
                *("Map.of", "Map.ofEntries", "HashMap", "LinkedHashMap", "TreeMap"),
                *("EnumMap", "concurrent.ConcurrentHashMap"),
            )
        },
        "java.util.Map.entry": _entry,
        **{f"{MAP}.{name}": _map_put for name in ("put", "putIfAbsent")},
        **{f"{MAP}.{name}": _map_get for name in ("get", "getOrDefault")},
        # JCA and JCE
        **{f"{name}.getInstance": rule for name, rule in JCA.items()},
        f"{GENERATOR}.initialize": initialize,
        f"{GENERATOR}.init": initialize,
        f"{GENERATOR}.generateKeyPair": generates,
        f"{GENERATOR}.genKeyPair": generates,
        f"{GENERATOR}.generateParameters": same(SPEC),
        **{f"{PAIR}.{name}": same(KEY) for name in ("getPrivate", "getPublic")},
        **{
            f"java.security.KeyFactory.{name}": same(KEY)
            for name in ("generatePrivate", "generatePublic", "translateKey")
        },
        "java.security.Signature.initSign": uses_key(SIGNATURE),
        "java.security.Signature.initVerify": uses_key(SIGNATURE),
        "javax.crypto.Cipher.init": uses_key(EXCHANGE),
        "javax.crypto.KeyAgreement.init": uses_key(EXCHANGE),
        "javax.crypto.KeyAgreement.doPhase": uses_key(EXCHANGE),
        "javax.crypto.KEM.newEncapsulator": uses_key(EXCHANGE),
        "javax.crypto.KEM.newDecapsulator": uses_key(EXCHANGE),
        "java.security.KeyStore.getKey": loads,
        "java.security.KeyStore.getCertificate": loads,
        "java.security.cert.CertificateFactory.generateCertificate": loads,
        "java.security.spec.ECGenParameterSpec": named_spec,
        "java.security.spec.NamedParameterSpec": named_spec,
        "java.security.spec.RSAKeyGenParameterSpec": sized_spec(0),
        "java.security.spec.DSAGenParameterSpec": sized_spec(0),
        "javax.crypto.spec.DHGenParameterSpec": sized_spec(0),
        "javax.crypto.spec.DHParameterSpec": _finite_spec,
        "android.security.keystore.KeyGenParameterSpec.Builder": result(SPEC),
        f"{SPEC}.setKeySize": _spec_size,
        f"{SPEC}.setAlgorithmParameterSpec": _spec_size,
        # TLS
        "javax.net.ssl.SSLContext.getDefault": _tls_default,
        "javax.net.ssl.SSLContext.createSSLEngine": result("javax.net.ssl.SSLEngine"),
        **{
            f"javax.net.ssl.{name}": result("javax.net.ssl.SSLParameters")
            for name in (
                "SSLContext.getDefaultSSLParameters",
                "SSLContext.getSupportedSSLParameters",
                *(f"{socket}.getSSLParameters" for socket in SOCKETS),
            )
        },
        **{
            f"javax.net.ssl.{name}.setEnabled{what}": rule
            for name in SOCKETS
            for what, rule in (("Protocols", _protocols), ("CipherSuites", _suites))
        },
        "javax.net.ssl.SSLParameters": _tls_parameters,
        "javax.net.ssl.SSLParameters.setProtocols": _protocols,
        "javax.net.ssl.SSLParameters.setCipherSuites": _suites,
        "javax.net.ssl.SSLParameters.setNamedGroups": _groups,
        "java.lang.System.setProperty": _property,
        # Bouncy Castle
        **{f"{LIGHT}.digests.{n}Digest": _digest_object(a) for n, a in DIGESTS.items()},
        **{f"{LIGHT}.engines.{n}Engine": _engine(a) for n, a in ENGINES.items()},
        **{f"{LIGHT}.signers.{n}Signer": signer(a) for n, a in SIGNERS_BC.items()},
        **{
            f"{LIGHT}.agreement.{n}Agreement": _agreement(a)
            for n, a in AGREEMENTS.items()
        },
        **{
            f"{LIGHT}.generators.{n}KeyPairGenerator": _bc_generator(a)
            for n, a in GENERATORS.items()
        },
        **{
            f"{LIGHT}.kems.{n}{end}": _agreement(a)
            for n, a in KEMS.items()
            for end in ("Generator", "Extractor")
        },
        **{
            f"{BC}.pqc.crypto.{name}": _bc_generator(algorithm)
            if name.endswith("KeyPairGenerator")
            else fixed(algorithm)
            for name, algorithm in PQC.items()
        },
        **{
            f"{LIGHT}.engines.{name}Engine": _rsa_engine
            for name in ("RSA", "RSABlinded", "RSABlinding")
        },
        f"{LIGHT}.engines.ElGamalEngine": _agreement("ElGamal"),
        f"{LIGHT}.engines.SM2Engine": _agreement("EC", curve="SM2"),
        f"{LIGHT}.agreement.SM2KeyExchange": _agreement("EC", curve="SM2"),
        f"{LIGHT}.signers.SM2Signer": signer("EC", curve="SM2"),
        f"{LIGHT}.signers.DSADigestSigner": _hashed_signer,
        f"{LIGHT}.signers.GenericSigner": _hashed_signer,
        **{
            f"{LIGHT}.encodings.{name}Encoding": _encoding
            for name in ("OAEP", "PKCS1", "ISO9796d1")
        },
        f"{LIGHT}.macs.HMac": takes_parts("HMAC"),
        f"{LIGHT}.macs.CMac": takes_parts("CMAC"),
        f"{LIGHT}.macs.Poly1305": takes_parts("Poly1305"),
        f"{LIGHT}.generators.PKCS5S2ParametersGenerator": takes_parts("PBKDF2"),
        f"{LIGHT}.generators.HKDFBytesGenerator": takes_parts("HKDF"),
        **{
            f"{LIGHT}.generators.{name}": takes_parts("Key derivation")
            for name in (
                "KDF1BytesGenerator",
                "KDF2BytesGenerator",
                "MGF1BytesGenerator",
            )
        },
        f"{LIGHT}.generators.SCrypt.generate": fixed("scrypt"),
        f"{LIGHT}.generators.BCrypt.generate": fixed("bcrypt"),
        f"{LIGHT}.generators.OpenBSDBCrypt.generate": fixed("bcrypt"),
        f"{LIGHT}.generators.OpenBSDBCrypt.checkPassword": fixed("bcrypt"),
        f"{LIGHT}.generators.Argon2BytesGenerator": fixed("Argon2"),
        f"{LIGHT}.params.RSAKeyGenerationParameters": sized_spec(2),
        f"{LIGHT}.generators.DSAParametersGenerator": _bc_generator("DSA"),
        f"{LIGHT}.generators.DHParametersGenerator": _bc_generator("DH"),
        f"{LIGHT}.Signer.init": uses_key(SIGNATURE),
        f"{LIGHT}.BasicAgreement.init": uses_key(EXCHANGE),
        f"{BC}.jce.spec.ECNamedCurveGenParameterSpec": named_spec,
        f"{BC}.jce.ECNamedCurveTable.getParameterSpec": named_spec,
        f"{BC}.asn1.x9.ECNamedCurveTable.getByName": named_spec,
        f"{LIGHT}.ec.CustomNamedCurves.getByName": named_spec,
        **{name: _issuer for name in ISSUERS},
        f"{ISSUER}.addExtension": _extension,
        f"{ISSUER}.build": _issued,
        f"{BC}.asn1.x509.BasicConstraints": _authority,
        f"{BC}.operator.jcajce.JcaContentSignerBuilder": instance(
            SIGNERS, read_signature, SIGNATURE
        ),
        **{
            f"{BC}.operator.bc.Bc{name}ContentSignerBuilder": _bc_signer(algorithm)
            for name, algorithm in (
                ("RSA", "RSA"),
                ("DSA", "DSA"),
                ("EC", "ECDSA"),
                ("EdEC", "EdDSA"),
                ("HssLms", "LMS"),
            )
        },
        f"{SIGNERS}.build": _content_signer,
        f"{BC}.operator.DefaultSignatureAlgorithmIdentifierFinder": result("finder"),
        "finder.find": _identifier,
        f"{BC}.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder": result("cms.signer"),
        "cms.signer.build": instance(None, read_signature, SIGNATURE),
        **{
            f"{BC}.cms.{name}CMSContentEncryptorBuilder": instance(
                None, read_cipher, EXCHANGE
            )
            for name in ("jcajce.Jce", "bc.Bc")
        },
        f"{BC}.cms.jcajce.JceKeyTransRecipientInfoGenerator": _recipient(EXCHANGE),
        f"{BC}.cms.jcajce.JceKeyTransEnvelopedRecipient": _recipient(EXCHANGE),
        f"{BC}.cms.jcajce.JceKeyAgreeRecipientInfoGenerator": instance(
            None, read_agreement, EXCHANGE
        ),
        **{
            f"{BC}.x509.X509V{n}CertificateGenerator": result("certificate generator")
            for n in (1, 3)
        },
        "certificate generator.setSignatureAlgorithm": _old_certificate,
        f"{BC}.openssl.jcajce.JcaPEMKeyConverter": result("pem converter"),
        **{
            f"pem converter.{name}": loads
            for name in ("getKeyPair", "getPrivateKey", "getPublicKey")
        },
        # Hash functions and passwords in common libraries
        **{name: fixed(algorithm) for name, algorithm in HASH_CALLS.items()},
        f"{CODEC}.DigestUtils": instance(None, read_hash),
        f"{CODEC}.DigestUtils.getDigest": instance(None, read_hash),
        f"{CODEC}.HmacUtils": instance(None, read_mac),
        f"{CODEC}.HmacUtils.getInitializedMac": instance(None, read_mac),
        **{
            f"{CODEC}.HmacUtils.{name}": mac(HASHERS[hashed])
            for hashed in ("md5", "sha1", "sha256", "sha384", "sha512")
            for name in (
                f"getHmac{hashed.capitalize()}",
                f"hmac{hashed.capitalize()}",
                f"hmac{hashed.capitalize()}Hex",
            )
        },
        "com.google.common.hash.Hashing.hmacMd5": mac("MD5"),
        "com.google.common.hash.Hashing.hmacSha1": mac("SHA-1"),
        "com.google.common.hash.Hashing.hmacSha256": mac("SHA-2"),
        "com.google.common.hash.Hashing.hmacSha512": mac("SHA-2"),
        **{
            f"{SPRING_PASSWORDS}.{name}PasswordEncoder": fixed(algorithm)
            for name, algorithm in (
                ("bcrypt.BCrypt", "bcrypt"),
                ("argon2.Argon2", "Argon2"),
                ("scrypt.SCrypt", "scrypt"),
                ("password.Pbkdf2", "PBKDF2"),
                ("password.LdapSha", "SHA-1"),
                ("password.Md4", "MD4"),
                ("password.Standard", "SHA-2"),
            )
        },
        f"{SPRING_PASSWORDS}.password.MessageDigestPasswordEncoder": instance(
            None, read_hash
        ),
        # XML signatures
        f"{XML}.XMLSignatureFactory.getInstance": result(f"{XML}.XMLSignatureFactory"),
        f"{XML}.XMLSignatureFactory.newSignatureMethod": instance(
            None, read_xml, SIGNATURE
        ),
        f"{XML}.XMLSignatureFactory.newDigestMethod": _xml_digest,
        # Tink
        f"{TINK}.KeyTemplates.get": instance(None, read_tink),
        # jjwt
        "io.jsonwebtoken.Jwts.builder": result(JWT),
        "io.jsonwebtoken.Jwts.parser": result(PARSER),
        "io.jsonwebtoken.Jwts.parserBuilder": result(PARSER),
        f"{JWT}.signWith": _signed_token,
        f"{JWT}.encryptWith": _encrypted_token,
        f"{PARSER}.verifyWith": _checked_token(SIGNATURE),
        f"{PARSER}.setSigningKey": _checked_token(SIGNATURE),
        f"{PARSER}.decryptWith": _checked_token(EXCHANGE),
        "io.jsonwebtoken.security.Keys.keyPairFor": _token_key,
        "io.jsonwebtoken.security.Keys.secretKeyFor": _token_key,
        "io.jsonwebtoken.security.Keys.hmacShaKeyFor": fixed("HMAC", thing=KEY),
        **{
            f"io.jsonwebtoken.Jwts.SIG.{name}.key{end}": _token_pair(name)
            for name in SIGNED
            for end in ("", "Pair")
        },
        # java-jwt
        **{
            f"{AUTH0}.{kind}{size}{end}": _key_object(algorithm, SIGNATURE)
            for kind, algorithm in (("RSA", "RSA"), ("ECDSA", "ECDSA"))
            for size in ("256", "384", "512", "256K")
            for end in ("", "PSS")
        },
        **{f"{AUTH0}.HMAC{size}": fixed("HMAC") for size in (256, 384, 512)},
        # Nimbus JOSE + JWT
        **{
            f"{NIMBUS}.{name}{end}": jose(purpose, 0, kind=f"{NIMBUS}.Header")
            for name, purpose in (("JWSHeader", SIGNATURE), ("JWEHeader", EXCHANGE))
            for end in ("", ".Builder")
        },
        **{
            f"{NIMBUS}.crypto.{n}": _key_object(*made) for n, made in TOKEN_KEYS.items()
        },
        f"{NIMBUS}.JWSObject": _token,
        f"{NIMBUS}.JWEObject": _token,
        "com.nimbusds.jwt.SignedJWT": _token,
        "com.nimbusds.jwt.EncryptedJWT": _token,
        f"{NIMBUS}.JWSObject.sign": _provided,
        f"{NIMBUS}.JWSObject.encrypt": _provided,
        f"{NIMBUS}.JWSAlgorithm.parse": _parsed,
        f"{NIMBUS}.JWEAlgorithm.parse": _parsed,
        f"{NIMBUS}.jwk.Curve.parse": _parsed,
        f"{NIMBUS}.proc.JWSVerificationKeySelector": jose(SIGNATURE, 0),
        f"{NIMBUS}.proc.JWSAlgorithmFamilyJWSKeySelector": jose(SIGNATURE, 0),
        f"{NIMBUS}.proc.JWEDecryptionKeySelector": jose(EXCHANGE, 0),
        f"{NIMBUS}.jwk.gen.RSAKeyGenerator": sized_key("RSA", GENERATOR),
        f"{NIMBUS}.jwk.gen.ECKeyGenerator": curve_key(GENERATOR),
        f"{NIMBUS}.jwk.gen.OctetKeyPairGenerator": curve_key(GENERATOR, UNKNOWN),
        f"{GENERATOR}.generate": same(KEY),
        # jose4j
        f"{JOSE4J}.jws.JsonWebSignature": result(f"{JOSE4J}.jws.JsonWebSignature"),
        f"{JOSE4J}.jwe.JsonWebEncryption": result(f"{JOSE4J}.jwe.JsonWebEncryption"),
        f"{JOSE4J}.jws.JsonWebSignature.setAlgorithmHeaderValue": jose(SIGNATURE, 0),
        f"{JOSE4J}.jwe.JsonWebEncryption.setAlgorithmHeaderValue": jose(EXCHANGE, 0),
        f"{JOSE4J}.jws.JsonWebSignature.setKey": uses_key(SIGNATURE),
        f"{JOSE4J}.jwe.JsonWebEncryption.setKey": uses_key(EXCHANGE),
        f"{JOSE4J}.jwk.RsaJwkGenerator.generateJwk": sized_key("RSA", KEY),
        f"{JOSE4J}.jwk.EcJwkGenerator.generateJwk": curve_key(KEY),
        f"{JOSE4J}.jwk.OkpJwkGenerator.generateJwk": curve_key(KEY, UNKNOWN),
        f"{JOSE4J}.jwa.AlgorithmConstraints": _constraints(1),
        f"{JOSE4J}.jwt.consumer.JwtConsumerBuilder": result(
            f"{JOSE4J}.jwt.consumer.JwtConsumerBuilder"
        ),
        **{
            f"{JOSE4J}.jwt.consumer.JwtConsumerBuilder.set{kind}AlgorithmConstraints": (
                _constraints(1)
            )
            for kind in ("Jws", "Jwe")
        },
        # FusionAuth and Spring Security
        **{name: fixed(*made) for name, made in FUSION_CALLS.items()},
        **{
            f"{FUSION}.JWTUtils.generate{size}_{kind}KeyPair": _made_pair(
                algorithm, size
            )
            for kind, algorithm, sizes in (
                ("RSA", "RSA", (2048, 3072, 4096)),
                ("RSAPSS", "RSA", (2048, 3072, 4096)),
                ("EC", "ECDSA", (256, 384, 521)),
            )
            for size in sizes
        },
        f"{SPRING}.jwt.JwsHeader.with": jose(SIGNATURE, 0),
        **{
            f"{SPRING}.jwt.Nimbus{kind}JwtDecoder.with{made}": result(
                f"{SPRING}.decoder"
            )
            for kind in ("", "Reactive")
            for made in ("JwkSetUri", "IssuerLocation")
        },
        f"{SPRING}.decoder.jwsAlgorithm": jose(SIGNATURE, 0, kind=f"{SPRING}.decoder"),
        **{
            f"{SPRING}.jwt.Nimbus{kind}JwtDecoder.withPublicKey": fixed(
                "RSA", SIGNATURE
            )
            for kind in ("", "Reactive")
        },
    }
)
# Types whose objects matter when only their declaration is visible.
KEY_TYPES = {
    **dict.fromkeys(
        ("RSAPublicKey", "RSAPrivateKey", "RSAPrivateCrtKey", "RSAKey"), "RSA"
    ),
    **dict.fromkeys(("ECPublicKey", "ECPrivateKey", "ECKey"), "EC"),
    **dict.fromkeys(("DSAPublicKey", "DSAPrivateKey"), "DSA"),
    **dict.fromkeys(("EdECPublicKey", "EdECPrivateKey"), "EdDSA"),
    **dict.fromkeys(("XECPublicKey", "XECPrivateKey"), "XDH"),
}
OBJECTS = {
    **{
        name: (name, None)
        for name in (
            *("java.security.Signature", "java.security.KeyFactory", GENERATOR, PAIR),
            *("java.security.KeyStore", "java.security.cert.CertificateFactory"),
            *("javax.crypto.Cipher", "javax.crypto.KeyAgreement", "javax.crypto.KEM"),
            *("javax.net.ssl.SSLContext", "javax.net.ssl.SSLParameters", JWT, PARSER),
            f"{XML}.XMLSignatureFactory",
            *(f"javax.net.ssl.{socket}" for socket in SOCKETS),
            f"{JOSE4J}.jws.JsonWebSignature",
            f"{JOSE4J}.jwe.JsonWebEncryption",
            f"{JOSE4J}.jwt.consumer.JwtConsumerBuilder",
        )
    },
    **dict.fromkeys(
        (KEY, "java.security.PublicKey", "java.security.PrivateKey"), (KEY, None)
    ),
    "java.security.cert.X509Certificate": (KEY, None),
    "javax.crypto.SecretKey": (KEY, SYMMETRIC),
    **{f"java.security.interfaces.{n}": (KEY, a) for n, a in KEY_TYPES.items()},
    "javax.crypto.interfaces.DHPublicKey": (KEY, "DH"),
    "javax.crypto.interfaces.DHPrivateKey": (KEY, "DH"),
    **{name: (ISSUER, None) for name in ISSUERS},
    f"{NIMBUS}.JWSObject": (f"{NIMBUS}.JWSObject", None),
    "com.nimbusds.jwt.SignedJWT": (f"{NIMBUS}.JWSObject", None),
}
KNOWN = frozenset(name.rpartition(".")[2] for name in OBJECTS)

LIBRARIES = (
    *JCA,
    "javax.net.ssl",
    *(BC, "io.jsonwebtoken", "com.nimbusds", "com.auth0.jwt", JOSE4J, FUSION),
    *(TINK, f"{CODEC}.DigestUtils", XML),
)
RULES = Rules(
    calls=CALLS,
    names=NAMES,
    bare={
        **{
            name: named
            for name, text in TOKEN_NAMES.items()
            if (named := read_jose(text))
        },
        **{name: read_tink(text) for name, text in TINK_NAMES.items()},
        **{name: Named(algorithm) for name, algorithm in HASH_CALLS.items()},
        **{name: Named(algorithm) for name, algorithm in FIXED.items()},
        **{f"{name}.getInstance": Named(UNKNOWN, note=HIDDEN) for name in JCA},
    },
    libraries=LIBRARIES,
    methods=Calls(
        {
            "signWith": _signed_token,
            "encryptWith": _encrypted_token,
            "add": _add,
            "addAll": _add_all,
            "set": _set,
            "get": _get,
            # Names of the JDK. The text must be known, because the object is not.
            "setEnabledProtocols": _on_any(_protocols),
            "setProtocols": _on_any(_protocols),
            "setEnabledCipherSuites": _on_any(_suites),
            "setCipherSuites": _on_any(_suites),
            "setNamedGroups": _on_any(_known_groups),
        }
    ),
    fluent=(
        *(KEY, PAIR, JWT, PARSER, ISSUER, SIGNERS, GENERATOR, f"{NIMBUS}.Header"),
        SPEC,
        *(
            f"{SPRING}.decoder",
            f"{JOSE4J}.jwt.consumer.JwtConsumerBuilder",
            "cms.signer",
        ),
        "pem converter",
    ),
    builtins={
        **{name: name for name in (TYPED, CONCAT, QUIET, HANDED, LISTED)},
        **{name: name for name in ("java", "javax", "org", "com", "io")},
        "String": "java.lang.String",
        "System": "java.lang.System",
    },
    own=("this",),
    constructors=("<init>(){count}",),
    implicit=True,
    assigns_outward=True,
)


def _packages():
    """Which names stand directly below which other name, for imports with a star."""
    found = {}
    for full in (*CALLS, *NAMES, *OBJECTS, *LIBRARIES):
        parts = full.split(".")
        for index in range(1, len(parts)):
            found.setdefault(".".join(parts[:index]), {})[parts[index]] = None
    return {package: tuple(names) for package, names in found.items()}


PACKAGES = _packages()
