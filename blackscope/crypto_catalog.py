"""Names of cryptographic algorithms, and what the scan contract says about each.

Everything a scan report can say about an algorithm comes from this file. Text from
scanned code is only looked up here and never passed on.
"""

import re
from typing import NamedTuple

VULNERABLE = "quantum-vulnerable"
OUTDATED = "outdated"
POST_QUANTUM = "post-quantum"
UNKNOWN = "unknown"
CLASSES = (VULNERABLE, OUTDATED, POST_QUANTUM, UNKNOWN)
EXCHANGE = "key-exchange-or-encryption"
SIGNATURE = "signature"
CERTIFICATE = "certificate"
PURPOSES = (EXCHANGE, SIGNATURE, CERTIFICATE, UNKNOWN)
DRAFT = "A version from before the final standard. Move to the final ML-KEM or ML-DSA."
NOT_NIST = "Post-quantum, but not a NIST standard. mlkem768x25519 is built on one."
FALLBACK = "It may be a fallback for older clients. Keep the hybrid first, and remove this when clients allow it."
BOTH = "The same setting also allows it for signatures."
NEWER_TOO = (
    "This is the lowest version. Newer versions that are outdated are allowed as well."
)
UNMARKED = "The author may not mean this for security. The code does not say so."
WEAK_MAC = "HMAC with this hash is not a finding. New designs use SHA-2."
NOT_SECURITY = "The code marks this use as not for security."

# name: (classes, purpose if the algorithm has only one)
ALGORITHMS = {
    "RSA": ((VULNERABLE,), None),
    "DSA": ((VULNERABLE,), SIGNATURE),
    "DH": ((VULNERABLE,), EXCHANGE),
    "ElGamal": ((VULNERABLE,), EXCHANGE),
    "EC": ((VULNERABLE,), None),
    "ECDH": ((VULNERABLE,), EXCHANGE),
    "ECDSA": ((VULNERABLE,), SIGNATURE),
    "Ed25519": ((VULNERABLE,), SIGNATURE),
    "Ed448": ((VULNERABLE,), SIGNATURE),
    "EdDSA": ((VULNERABLE,), SIGNATURE),
    "X25519": ((VULNERABLE,), EXCHANGE),
    "X448": ((VULNERABLE,), EXCHANGE),
    "MD2": ((OUTDATED,), None),
    "MD4": ((OUTDATED,), None),
    "MD5": ((OUTDATED,), None),
    "SHA-1": ((OUTDATED,), None),
    **dict.fromkeys(
        (
            *("DES", "3DES", "RC2", "RC4", "Blowfish", "CAST5", "IDEA"),
            *("GOST 28147-89", "Skipjack", "MISTY1", "KASUMI", "XTEA"),
            *("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1", "NULL cipher"),
        ),
        ((OUTDATED,), EXCHANGE),
    ),
    **dict.fromkeys(
        (
            *("ML-KEM", "Kyber", "X25519MLKEM768", "SecP256r1MLKEM768"),
            *("SecP384r1MLKEM1024", "mlkem768x25519-sha256"),
            *("mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"),
            *("MLKEM768-X25519", "MLKEM768-P256", "MLKEM1024-P384", "X-Wing"),
            *("sntrup761x25519", "sntrup761x25519-sha512", "ML-KEM hybrid"),
        ),
        ((POST_QUANTUM,), EXCHANGE),
    ),
    **dict.fromkeys(
        (
            *("ML-DSA", "SLH-DSA", "LMS", "XMSS", "Dilithium", "SPHINCS+"),
            "ML-DSA hybrid",
        ),
        ((POST_QUANTUM,), SIGNATURE),
    ),
    UNKNOWN: ((UNKNOWN,), None),
    **dict.fromkeys(
        (
            *("AES", "ChaCha20", "Salsa20", "Camellia", "ARIA", "SEED", "SM4"),
            *("Twofish", "Serpent", "Fernet", "TLS 1.2", "TLS 1.3", "TLS"),
        ),
        ((), EXCHANGE),
    ),
    **dict.fromkeys(
        (
            *("SHA-2", "SHA-3", "BLAKE2", "BLAKE3", "RIPEMD-160", "SM3"),
            *("MD5, not for security", "SHA-1, not for security"),
            *("HMAC", "CMAC", "Poly1305", "HKDF", "Key derivation"),
            *("PBKDF2", "scrypt", "bcrypt", "Argon2", "Password hashing"),
        ),
        ((), None),
    ),
}
DRAFTS = ("Kyber", "Dilithium", "SPHINCS+")
SMALLEST = {"RSA": 2048, "DSA": 2048, "DH": 2048, "ElGamal": 2048}
WEAK_HASHES = ("MD2", "MD4", "MD5", "SHA-1")


class Named(NamedTuple):
    """An algorithm that a name stands for."""

    algorithm: str
    purpose: str | None = None
    parameters: dict = {}  # noqa: RUF012
    note: str | None = None


def classify(algorithm, parameters):
    """The contract's classes. An empty result belongs in the inventory only."""
    classes = list(ALGORITHMS[algorithm][0])
    bits = parameters.get("key_bits")
    weak = bits is not None and bits < SMALLEST.get(algorithm, 0)
    curve = CURVE_BITS.get(parameters.get("curve"), 256)
    if weak or curve < 224 or parameters.get("signature_hash") in WEAK_HASHES:
        classes.append(OUTDATED)
    return list(dict.fromkeys(classes))


def note(algorithm, purpose=None):
    if algorithm in DRAFTS:
        return DRAFT
    if algorithm in WEAK_HASHES and purpose is None:
        return UNMARKED
    return NOT_NIST if algorithm.startswith("sntrup761x25519") else None


def plain(text):
    return re.sub(r"[^a-z0-9]", "", text.casefold())


HASHES = {
    "md2": "MD2",
    "md4": "MD4",
    "md5": "MD5",
    **dict.fromkeys(("sha", "sha1", "sha160"), "SHA-1"),
    **dict.fromkeys(
        (
            *("sha2", "sha224", "sha256", "sha384", "sha512"),
            *("sha512224", "sha512256", "sha512t224", "sha512t256"),
        ),
        "SHA-2",
    ),
    **dict.fromkeys(
        (
            *("sha3", "sha3224", "sha3256", "sha3384", "sha3512"),
            *("shake128", "shake256", "keccak", "keccak256", "keccak512"),
        ),
        "SHA-3",
    ),
    **dict.fromkeys(
        (
            *("blake2", "blake2b", "blake2s", "blake2b256", "blake2b384"),
            *("blake2b512", "blake2s256", "blake2bp", "blake2sp"),
        ),
        "BLAKE2",
    ),
    "blake3": "BLAKE3",
    **dict.fromkeys(("ripemd160", "rmd160", "ripemd"), "RIPEMD-160"),
    "sm3": "SM3",
}


def digest(text):
    """A hash function, or None. md5-sha1 and similar pairs are not needed."""
    return HASHES.get(plain(text))


CIPHERS = (
    ("DES", r"des(?![-_]?ede|3|x)(?:[-_/].*)?"),
    (
        "3DES",
        r"(?:3des|des3|des[-_]?ede3?|tripledes|tdea|tdes|desx)(?:[-_/].*|cbc|wrap)?",
    ),
    ("RC4", r"(?:rc4|arc4|arcfour|a?rc4-drop|arcfour(?:128|256))(?:[-_/].*)?"),
    ("RC2", r"(?:rc2|arc2)(?:[-_/].*)?"),
    ("Blowfish", r"(?:bf|blowfish)(?:[-_/].*)?"),
    ("CAST5", r"cast(?:5|-?128)?(?:[-_/].*)?"),
    ("IDEA", r"idea(?:[-_/].*)?"),
    ("GOST 28147-89", r"gost(?:28147|89)?(?:[-_/].*)?"),
    ("Skipjack", r"skipjack(?:[-_/].*)?"),
    ("MISTY1", r"misty1(?:[-_/].*)?"),
    ("KASUMI", r"kasumi(?:[-_/].*)?"),
    ("XTEA", r"x?tea(?:[-_/].*)?"),
    ("AES", r"(?:id-)?aes.*|rijndael.*|a(?:128|192|256)(?:gcm|kw|cbc|ctr).*"),
    ("ChaCha20", r"x?chacha20?.*"),
    ("Salsa20", r"x?salsa20.*"),
    ("Camellia", r"camellia.*"),
    ("ARIA", r"aria.*"),
    ("SEED", r"seed(?:[-_/].*)?"),
    ("SM4", r"sm4.*"),
    ("Twofish", r"twofish.*"),
    ("Serpent", r"serpent.*"),
)


def cipher(text):
    """A symmetric cipher name in OpenSSL, Java or library spelling, or None."""
    text = text.casefold()[:80]
    for algorithm, pattern in CIPHERS:
        if re.fullmatch(pattern, text):
            return algorithm
    return None


CURVES = {
    "P-192": ("p192", "secp192r1", "prime192v1", "nistp192", "nist192p"),
    "P-224": ("p224", "secp224r1", "nistp224", "nist224p"),
    "P-256": ("p256", "secp256r1", "prime256v1", "nistp256", "nist256p"),
    "P-384": ("p384", "secp384r1", "nistp384", "nist384p", "ansip384r1"),
    "P-521": ("p521", "secp521r1", "nistp521", "nist521p", "ansip521r1"),
    "secp256k1": ("secp256k1", "k256"),
    "secp224k1": ("secp224k1",),
    "secp192k1": ("secp192k1",),
    "secp160r1": ("secp160r1", "secp160k1", "secp160r2"),
    "brainpoolP256r1": ("brainpoolp256r1", "brainpoolp256r1tls13", "brainpoolp256t1"),
    "brainpoolP384r1": ("brainpoolp384r1", "brainpoolp384r1tls13", "brainpoolp384t1"),
    "brainpoolP512r1": ("brainpoolp512r1", "brainpoolp512r1tls13", "brainpoolp512t1"),
    "SM2": ("sm2", "sm2p256v1", "curvesm2"),
}
CURVE_NAMES = {alias: name for name, known in CURVES.items() for alias in known}
CURVE_BITS = {
    name: int(re.search("[0-9]{3}", name)[0]) if name != "SM2" else 256
    for name in CURVES
}


def curve(text):
    return CURVE_NAMES.get(plain(text))


HYBRIDS = {
    "x25519mlkem768": "X25519MLKEM768",
    "secp256r1mlkem768": "SecP256r1MLKEM768",
    "p256mlkem768": "SecP256r1MLKEM768",
    "secp384r1mlkem1024": "SecP384r1MLKEM1024",
    "p384mlkem1024": "SecP384r1MLKEM1024",
    "mlkem768x25519sha256": "mlkem768x25519-sha256",
    "mlkem768nistp256sha256": "mlkem768nistp256-sha256",
    "mlkem1024nistp384sha384": "mlkem1024nistp384-sha384",
    "sntrup761x25519sha512": "sntrup761x25519-sha512",
    "mlkem768x25519": "MLKEM768-X25519",
    "mlkem768p256": "MLKEM768-P256",
    "mlkem1024p384": "MLKEM1024-P384",
    "xwing": "X-Wing",
}


def post_quantum(text):
    """A post-quantum algorithm or hybrid by its name, or None."""
    name = plain(text.removesuffix("@openssh.com"))
    if name in HYBRIDS:
        return Named(HYBRIDS[name], EXCHANGE, note=note(HYBRIDS[name]))
    if match := re.fullmatch(r"(?:idalg)?mlkem(512|768|1024)?", name):
        return Named("ML-KEM", EXCHANGE, _set("ML-KEM", match[1]))
    if match := re.fullmatch(r"(?:id)?(?:hash)?mldsa(44|65|87)?(?:withsha512)?", name):
        return Named("ML-DSA", SIGNATURE, _set("ML-DSA", match[1]))
    if re.fullmatch(r"(?:id)?(?:hash)?slhdsa[a-z0-9]*", name):
        return Named("SLH-DSA", SIGNATURE)
    if "mlkem" in name and re.fullmatch("[a-z0-9]{8,40}", name):
        return Named("ML-KEM hybrid", EXCHANGE)
    if name.startswith("mldsa") or re.fullmatch(
        "[a-z0-9]{0,20}mldsa(44|65|87)[a-z0-9]{0,20}", name
    ):
        return Named("ML-DSA hybrid", SIGNATURE)
    if "kyber" in name:
        return Named("Kyber", EXCHANGE, note=DRAFT)
    if name.startswith("dilithium"):
        return Named("Dilithium", SIGNATURE, note=DRAFT)
    if name.startswith("sphincs"):
        return Named("SPHINCS+", SIGNATURE, note=DRAFT)
    if name.startswith("xmss"):
        return Named("XMSS", SIGNATURE)
    if re.fullmatch("(?:hss)?(?:lms)[a-z0-9]*|hss", name):
        return Named("LMS", SIGNATURE)
    return None


def _set(family, number):
    return {"set": f"{family}-{number}"} if number else {}


def group(text):
    """A key exchange group of TLS, or None. OpenSSL's list marks are ignored."""
    text = text.strip().lstrip("*?+")
    name = plain(text)
    if found := post_quantum(text):
        return found if found.purpose == EXCHANGE else None
    if name in ("x25519", "curve25519"):
        return Named("X25519", EXCHANGE)
    if name in ("x448", "curve448"):
        return Named("X448", EXCHANGE)
    if match := re.fullmatch("ffdhe([0-9]{4})", name):
        return Named("DH", EXCHANGE, {"key_bits": int(match[1])})
    if known := curve(text):
        return Named("ECDH", EXCHANGE, {"curve": known})
    return None


def groups(text):
    """Read a list of groups such as X25519MLKEM768:X25519, or None if unclear."""
    parts = [part for part in re.split(r"[:,/\s]+", text) if part.strip("*?+-")]
    found = [group(part) for part in parts if not part.startswith("-")]
    return offered([item for item in found if item])


def offered(found):
    """One setting offers several algorithms. Beside a hybrid, others are fallbacks."""
    found = distinct(found)
    if not any(ALGORITHMS[f.algorithm][0] == (POST_QUANTUM,) for f in found):
        return found
    return [
        f._replace(note=f.note or FALLBACK)
        if VULNERABLE in ALGORITHMS[f.algorithm][0]
        else f
        for f in found
    ]


def _count(item):
    return len(classify(item.algorithm, item.parameters))


def distinct(found):
    """The first of each algorithm, preferring one whose parameters are weak."""
    result = {}
    for item in found:
        old = result.get(item.algorithm)
        if old is None or _count(item) > _count(old):
            result[item.algorithm] = item
    return list(result.values())


def jose(text):
    """An algorithm name of JSON Web Signature or Encryption, or None."""
    name = text.strip()
    if match := re.fullmatch("([RPEH])S(256K?|384|512)", name):
        return {
            "R": Named("RSA", SIGNATURE),
            "P": Named("RSA", SIGNATURE),
            "E": Named("ECDSA", SIGNATURE),
            "H": Named("HMAC"),
        }[match[1]]
    if re.fullmatch(r"RSA1_5|RSA-OAEP(?:-(?:256|384|512))?", name):
        return Named("RSA", EXCHANGE)
    if re.fullmatch(r"ECDH-(?:ES|1PU)(?:\+[A-Z0-9]+)?", name):
        return Named("ECDH", EXCHANGE)
    if name in ("EdDSA", "Ed25519", "Ed448"):
        return Named(name, SIGNATURE)
    if re.fullmatch(
        r"A(?:128|192|256)(?:KW|GCM|GCMKW|CBC-HS(?:256|384|512))|dir", name
    ):
        return Named("AES", EXCHANGE)
    if name.startswith("PBES2-"):
        return Named("PBKDF2")
    return post_quantum(name)


def signature(text):
    """A signature scheme such as SHA256withRSA, RSA-SHA1 or Ed25519, or None."""
    name = plain(text)
    if name in ("ed25519", "ed448", "eddsa"):
        proper = {"ed25519": "Ed25519", "ed448": "Ed448", "eddsa": "EdDSA"}[name]
        return Named(proper, SIGNATURE)
    if name in ("rsapss", "rsassapss", "rsassapkcs1v15"):
        return Named("RSA", SIGNATURE)
    for pattern in (
        r"(?P<hash>none|md[245]|sha[0-9]+)with(?P<key>rsa|dsa|ecdsa)[a-z0-9]*",
        r"(?P<key>rsa|dsa|ecdsa)(?:pss)?(?:with)?(?P<hash>md[245]|ripemd160|sha[0-9]+)",
        r"id(?P<key>rsassa|dsa)with(?P<hash>sha[0-9]+)",
    ):
        if match := re.fullmatch(pattern, name):
            key = {"rsa": "RSA", "rsassa": "RSA", "dsa": "DSA", "ecdsa": "ECDSA"}
            hashed = digest(match["hash"])
            return Named(
                key[match["key"]],
                SIGNATURE,
                {"signature_hash": hashed} if hashed else {},
            )
    return post_quantum(text)


KEYS = {
    "rsa": "RSA",
    "rsapss": "RSA",
    "rsassapss": "RSA",
    "dsa": "DSA",
    "dss": "DSA",
    "dh": "DH",
    "diffiehellman": "DH",
    "elgamal": "ElGamal",
    "ec": "EC",
    "ecdsa": "ECDSA",
    "ecdh": "ECDH",
    "ed25519": "Ed25519",
    "ed448": "Ed448",
    "eddsa": "EdDSA",
    "okp": "EdDSA",
    "x25519": "X25519",
    "x448": "X448",
    "xdh": "X25519",
}


def key(text):
    """The kind of an asymmetric key, or None."""
    name = plain(text)
    if name in KEYS:
        algorithm = KEYS[name]
        fixed = {"rsapss": SIGNATURE, "rsassapss": SIGNATURE}.get(name)
        return Named(algorithm, fixed or ALGORITHMS[algorithm][1])
    return post_quantum(text)


def ssh_key(text):
    """The kind of an OpenSSH key or signature by its name, or None."""
    text = text.removesuffix("@openssh.com").removesuffix("-cert-v01").casefold()
    if text == "ssh-rsa":
        return Named("RSA", SIGNATURE, {"signature_hash": "SHA-1"})
    if text in ("rsa-sha2-256", "rsa-sha2-512"):
        return Named("RSA", SIGNATURE, {"signature_hash": "SHA-2"})
    if text in ("ssh-dss", "ssh-dsa"):
        return Named("DSA", SIGNATURE, {"key_bits": 1024, "signature_hash": "SHA-1"})
    if text.startswith(("ecdsa-sha2-", "sk-ecdsa-sha2-")):
        known = curve(text.rpartition("-")[2])
        return Named("ECDSA", SIGNATURE, {"curve": known} if known else {})
    if text in ("ssh-ed25519", "sk-ssh-ed25519"):
        return Named("Ed25519", SIGNATURE)
    if text == "ssh-ed448":
        return Named("Ed448", SIGNATURE)
    found = post_quantum(text.removeprefix("ssh-"))
    return found if found and found.purpose == SIGNATURE else None


VERSIONS = {
    **dict.fromkeys(("sslv2", "ssl2", "ssl20"), "SSL 2.0"),
    **dict.fromkeys(("sslv3", "ssl3", "ssl30"), "SSL 3.0"),
    **dict.fromkeys(("tlsv1", "tls1", "tls10", "tlsv10"), "TLS 1.0"),
    **dict.fromkeys(("tlsv11", "tls11"), "TLS 1.1"),
    **dict.fromkeys(("tlsv12", "tls12"), "TLS 1.2"),
    **dict.fromkeys(("tlsv13", "tls13"), "TLS 1.3"),
}
ORDER = ("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3")


def version(text):
    """A protocol version of TLS or SSL, or None."""
    return VERSIONS.get(plain(text))


def spoken(text):
    """An algorithm that needs a change, if this whole text is a common name of it."""
    if len(text) > 40:
        return None
    if digest(text) in WEAK_HASHES:
        return digest(text)
    named = signature(text) or jose(text)
    algorithm = named.algorithm if named else cipher(text)
    if algorithm and {VULNERABLE, OUTDATED} & set(ALGORITHMS[algorithm][0]):
        return algorithm
    return None


def names_one(text):
    """Whether this whole text is a common name of any algorithm, curve or version."""
    if len(text) > 100:
        return False
    readers = digest, signature, jose, cipher, key, curve, group, post_quantum, version
    return any(read(text) for read in readers) or bool(suites(text))


PLAIN_SUITE = re.compile(
    r"(?:AES(?:128|256)?|CAMELLIA(?:128|256)?|ARIA(?:128|256)|DES-CBC3?|RC4|SEED|IDEA-CBC|NULL)"
    r"-(?:GCM-|CCM8?-?|CBC-)?(?:(?:SHA|MD5)[0-9]*)?"
)


# What an exclusion such as !kRSA takes out of a TLS cipher list for good.
EXCLUDED = {
    "KRSA": [("RSA", EXCHANGE)],
    "ARSA": [("RSA", SIGNATURE)],
    "RSA": [("RSA", EXCHANGE), ("RSA", SIGNATURE)],
    **dict.fromkeys(("ECDSA", "AECDSA"), [("ECDSA", SIGNATURE)]),
    **dict.fromkeys(("DSS", "ADSS"), [("DSA", SIGNATURE)]),
    **dict.fromkeys(("DH", "KDHE", "KEDH", "DHE", "EDH"), [("DH", EXCHANGE)]),
    **dict.fromkeys(("ECDH", "KECDHE", "ECDHE", "EECDH"), [("ECDH", EXCHANGE)]),
}


def suites(text):
    """What an explicit TLS cipher list allows. Exclusions are left out.

    A plain word such as HIGH or DEFAULT depends on the library, so it says nothing.
    TLS 1.3 suites say nothing about the key exchange or the signature.
    """
    found, signed, removed, gone = [], [], set(), set()
    for part in re.split(r"[:, ;\s]+", text):
        if part[:1] in ("!", "-"):
            word = part[1:].upper()
            removed.add("NULL cipher" if word in ("NULL", "ENULL") else cipher(word))
            if part[0] == "!":
                gone.update(EXCLUDED.get(word, ()))
        if not part or part[0] in "!-+@":
            continue
        name = part.upper().replace("_", "-")
        if len(name) > 80:
            continue
        words = set(re.split("[-+]", name))
        if "ANULL" in words:
            continue
        if words & {"NULL", "ENULL"}:
            found.append(Named("NULL cipher", EXCHANGE))
        if words & {"RC4", "ARCFOUR"}:
            found.append(Named("RC4", EXCHANGE))
        if "3DES" in words or "DES-CBC3" in name:
            found.append(Named("3DES", EXCHANGE))
        elif words & {"DES", "DES40"}:
            found.append(Named("DES", EXCHANGE))
        if "RC2" in words:
            found.append(Named("RC2", EXCHANGE))
        if "IDEA" in words:
            found.append(Named("IDEA", EXCHANGE))
        agreed = True
        if words & {"ECDHE", "ECDH", "EECDH", "KEECDH", "KECDHE", "AECDH"}:
            found.append(Named("ECDH", EXCHANGE))
        elif words & {"DHE", "EDH", "DH", "KDHE", "KEDH", "ADH"}:
            found.append(Named("DH", EXCHANGE))
        else:
            agreed = False
        if "ARSA" in words or agreed and "RSA" in words or "ECDHE-ARIA" in name:
            signed.append(Named("RSA", SIGNATURE))
        elif words & {"KRSA", "RSA"} or PLAIN_SUITE.fullmatch(name):
            found.append(Named("RSA", EXCHANGE))
        if words & {"ECDSA", "AECDSA"}:
            signed.append(Named("ECDSA", SIGNATURE))
        if words & {"DSS", "ADSS"}:
            signed.append(Named("DSA", SIGNATURE))
    found = [f for f in found if (f.algorithm, f.purpose) not in gone]
    signed = [f for f in signed if (f.algorithm, f.purpose) not in gone]
    if signed and any(f.algorithm == "RSA" for f in found):
        if any(f.algorithm == "RSA" for f in signed):
            found = [
                f._replace(note=BOTH) if f.algorithm == "RSA" else f for f in found
            ]
    return distinct([f for f in (*found, *signed) if f.algorithm not in removed])
