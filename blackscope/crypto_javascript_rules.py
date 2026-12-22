"""What the cryptography libraries of JavaScript and TypeScript mean.

Every name in a report comes from this file or from the catalog. The facts are from the
documentation of Node.js, Web Crypto and each library, checked on 2026-12-22.
"""

import re
from dataclasses import replace

from . import crypto_catalog as catalog
from .crypto_analysis import DEFAULT, LOADED_KEY, PROGRAM
from .crypto_catalog import (
    ALGORITHMS,
    CERTIFICATE,
    EXCHANGE,
    SIGNATURE,
    UNKNOWN,
    WEAK_HASHES,
    Named,
)
from .crypto_flow import (
    Asked,
    Attr,
    Lit,
    Local,
    Ref,
    Rows,
    Rules,
    Seq,
    Thing,
    bound,
    joined,
    merged,
    options,
)

OTHER_NAME = "The code names an algorithm that BlackScope does not know."
BY_KEY = "The call accepts every algorithm that fits the key, because none is named."
OUTSIDE = "The code names a default, but a setting from outside can replace it."
SCHNORR = "A Schnorr signature on an elliptic curve."
FALCON = "Falcon, whose NIST standard is not final."
MODP = {"1": 768, "2": 1024, "5": 1536, "14": 2048, "15": 3072, "16": 4096}
MODP |= {"17": 6144, "18": 8192}
NODE_KEY, WEB_KEY = "crypto.KeyObject", "crypto.CryptoKey"
SECRET, BYTES = "crypto.Secret", "bytes"
INSIDE = object()  # what a rule keeps in an object. No code can read or write it.
PEM = re.compile(r"\s*-----BEGIN (RSA|EC|DSA|DH) (?:PRIVATE KEY|PUBLIC KEY|PARAMETERS)")
OPENSSL = re.compile(r"\s*(?:\S*/)?openssl(?:\.exe)?(?:\s|$)")


class Partly:
    """A text whose end is not known, such as `aes-${size}-gcm`."""

    __slots__ = ("start",)

    def __init__(self, start):
        self.start = start


# Reading arguments


def rows_in(value):
    return [option for option in options(value) if isinstance(option, Rows)]


def row(value, name):
    """A field of an options object and the place of its name."""
    found = [o.values[name] for o in rows_in(value) if name in o.values]
    return joined(found) if found else (None, None)


def has(value, name):
    return any(isinstance(o, Rows) and name in o.values for o in options(value))


def visible(value):
    """Whether the value is an object that is written in the file."""
    return any(isinstance(option, Rows) for option in options(value))


def starts(value):
    return [option.start for option in options(value) if isinstance(option, Partly)]


def outside(value):
    """Whether a setting of the process can replace what the code names."""
    return any(
        isinstance(option, Ref) and option.name.startswith("process.")
        for option in options(value)
    )


def named_by(asked, value, read, beginnings=()):
    """What the texts of a value stand for, and a note if that is not certain."""
    found, strange = [], False
    for text in asked.texts(value):
        known = read(text)
        if known:
            found += known if isinstance(known, list) else [known]
        else:
            strange = True
    for start in starts(value):
        known = next((n for s, n in beginnings if start.casefold().startswith(s)), None)
        found += [known] if known else []
        strange = strange or not known
    findings = any(ALGORITHMS[item.algorithm][0] for item in found)
    if found and not findings and outside(value):
        return [Named(UNKNOWN, found[0].purpose, {}, OUTSIDE)]
    if strange and not findings:
        return [Named(UNKNOWN, None, {}, OTHER_NAME if not found else None)]
    return catalog.distinct(found)


def hash_name(text):
    """A hash function, also when it is named as part of a signature."""
    if known := catalog.digest(text):
        return Named(known)
    if text.casefold() in ("md5-sha1", "ssl3-md5"):
        return Named("MD5")
    signature = catalog.signature(text)
    known = signature and signature.parameters.get("signature_hash")
    return Named(known) if known else None


HASH_STARTS = (("sha3-", Named("SHA-3")), ("blake2", Named("BLAKE2")))


def hash_names(asked, value):
    """Named hash functions of a value: texts, {name: text} and library objects."""
    inner = row(value, "name")[0]
    found = named_by(asked, value if inner is None else inner, hash_name, HASH_STARTS)
    return found + [Named(name) for name in asked.names(value)]


def hashes(asked, value):
    known = [item.algorithm for item in hash_names(asked, value)]
    return [name for name in known if name != UNKNOWN]


# Keys


def used_for(thing, purpose):
    """Tell the call that decided about a key what the key is used for."""
    for use in thing.uses if isinstance(thing, Thing) else ():
        use.purposes.add(purpose)
        if use.algorithm in WEAK_HASHES:
            use.note = None


def keys_in(value, depth=0):
    """Key objects and key texts in an argument, also inside {key: ...}."""
    found = []
    for option in options(value):
        if isinstance(option, Thing) and option.kind.endswith(("Key", "KeyObject")):
            found.append(option)
        elif isinstance(option, Rows) and depth < 3:
            found += keys_in(row(option, "key")[0], depth + 1)
            found += jwk(option)
        elif isinstance(option, Lit) and isinstance(option.value, str):
            if match := PEM.match(option.value):
                found.append(Thing(NODE_KEY, match[1]))
    return found


def jwk(option):
    """The kind of a JSON Web Key that is written in the file."""
    for name in ("asymmetricKeyType", "kty"):
        for value in options(row(option, name)[0]):
            text = value.value if isinstance(value, Lit) else None
            if isinstance(text, str) and (known := catalog.key(text)):
                if known.algorithm == "EdDSA":
                    curve = next(iter(options(row(option, "crv")[0])), None)
                    text = curve.value if isinstance(curve, Lit) else None
                    named = catalog.key(text) if isinstance(text, str) else None
                    known = named or known
                return [Thing(NODE_KEY, known.algorithm)]
    return []


def operate(asked, value, purpose, *, algorithm=None, hashed=(), note=None, place=None):
    """Sign, decrypt or agree with a key.

    The key says what the algorithm is, if the file shows how it was made. Then only
    the purpose is new. Otherwise this call is the one that decides.
    """
    keys = [key for key in keys_in(value) if key.algorithm]
    weak = next((name for name in hashed if name in WEAK_HASHES), None)
    for key in keys:
        used_for(key, purpose)
    if asked.near(*keys):
        if weak:
            asked.report(weak, purpose, place=place)
        return None
    if keys:
        algorithm = keys[0].algorithm
    if algorithm in ("HMAC", "AES", "ChaCha20"):
        return asked.report(algorithm, place=place)
    return asked.report(
        algorithm or UNKNOWN,
        purpose,
        signature_hash=weak or next(iter(hashed), None),
        note=None if algorithm else note,
        place=place,
    )


def pair(kind, use):
    """Two keys that one call made."""
    key = Thing(kind, use.algorithm, (use,))
    names = ("privateKey", "publicKey", "secretKey")
    return Thing(f"{kind} pair", use.algorithm, (use,), dict.fromkeys(names, key))


def call_back(asked, *values):
    """Hand results to a function that was given as the last argument."""
    for value in asked.args[-1:]:
        for option in options(value):
            if isinstance(option, Local):
                asked.flow.give(option, values)


def bits(asked, value, *names):
    for name in names:
        number = asked.number(row(value, name)[0])
        if number is not None:
            return number
    return None


def curve_of(asked, value):
    known = (catalog.curve(text) for text in asked.texts(value))
    return next((name for name in known if name), None)


def new_key(asked, named, details, *, kind=NODE_KEY, purpose=None):
    """Report a key of a known kind, with its size or curve."""
    size = bits(asked, details, "modulusLength", "primeLength", "rsaBits", "bits")
    if named.algorithm == "DH" and size is None:
        size = group_bits(asked, row(details, "groupName")[0])
    curve = None
    for name in ("namedCurve", "curve", "crv"):
        curve = curve or curve_of(asked, row(details, name)[0])
    extra = {
        "key_bits": size if named.algorithm in ("RSA", "DSA", "DH") else None,
        "curve": curve if named.algorithm in ("EC", "ECDSA", "ECDH") else None,
    }
    parameters = named.parameters | {k: v for k, v in extra.items() if v is not None}
    return asked.found(
        named._replace(parameters=parameters, purpose=named.purpose or purpose)
    )


def group_bits(asked, value):
    for text in asked.texts(value):
        if match := re.fullmatch(r"modp([0-9]{1,2})", text):
            return MODP.get(match[1])
        if match := re.fullmatch(r"ffdhe([0-9]{4})", text):
            return int(match[1])
    return None


# node:crypto


def report_all(asked, found, purpose=None):
    return [
        asked.found(item._replace(purpose=item.purpose or purpose)) for item in found
    ]


def hash_by_name(index=0, *, default=None, option=None, thing="crypto.Hash"):
    """A hash function that is named by a text."""

    def rule(asked):
        value = asked.value(index)
        if option:
            value = row(value, option)[0] if has(value, option) else None
        found = hash_names(asked, value)
        if not found:
            missing = option and not (
                asked.given(index) and not visible(asked.value(index))
            )
            use = default if default and (missing or not asked.given(index)) else None
            found = [Named(use or UNKNOWN)]
        report_all(asked, found)
        return Thing(thing)

    return rule


def mac(algorithm, *places):
    """HMAC and key derivation. The hash function inside is part of them."""

    def rule(asked):
        found = []
        for index in places:
            found += hashes(asked, asked.value(index))
        asked.mac(algorithm, found)
        return Thing("crypto.Hmac")

    return rule


CIPHER_STARTS = (
    ("aes-", Named("AES")),
    ("aes", Named("AES")),
    ("chacha20", Named("ChaCha20")),
    ("camellia-", Named("Camellia")),
    ("aria-", Named("ARIA")),
    ("sm4-", Named("SM4")),
    ("des-ede", Named("3DES")),
    ("bf-", Named("Blowfish")),
    ("rc4", Named("RC4")),
    ("rc2-", Named("RC2")),
)


def cipher_name(text):
    known = catalog.cipher(text)
    return Named(known) if known else None


def cipher(index=0):
    def rule(asked):
        found = named_by(asked, asked.value(index), cipher_name, CIPHER_STARTS)
        report_all(asked, found or [Named(UNKNOWN)], EXCHANGE)

    return rule


KEY_STARTS = (("ml-kem-", Named("ML-KEM", EXCHANGE)), ("ml-dsa-", Named("ML-DSA")))
KEY_STARTS += (("slh-dsa-", Named("SLH-DSA")), ("rsa", Named("RSA")))


def make_keys(asked):
    """generateKeyPair and generateKeyPairSync."""
    found = named_by(asked, asked.value(0), catalog.key, KEY_STARTS)
    keys = [
        pair(NODE_KEY, new_key(asked, named, asked.value(1)))
        for named in found or [Named(UNKNOWN)]
    ]
    first = keys[0].data
    call_back(asked, None, first["publicKey"], first["privateKey"])
    return keys[0]


def load_key(asked):
    """createPrivateKey and createPublicKey. Only a visible kind of key counts."""
    keys = keys_in(asked.value(0))
    if not keys:
        asked.hint("crypto", LOADED_KEY)
        return Thing(NODE_KEY)
    if keys[0].uses or not keys[0].algorithm:
        return keys[0]
    use = asked.report(keys[0].algorithm)
    return Thing(NODE_KEY, keys[0].algorithm, (use,))


def scheme(asked, value, key):
    """The signature algorithm that a digest name or a key option gives away."""
    found = [k for text in asked.texts(value) if (k := catalog.signature(text))]
    if found:
        return found[0].algorithm
    return "RSA" if has(key, "padding") or has(key, "saltLength") else None


def sign(asked):
    """crypto.sign and crypto.verify."""
    key = asked.value(2)
    operate(
        asked,
        key,
        SIGNATURE,
        algorithm=scheme(asked, asked.value(0), key),
        hashed=hashes(asked, asked.value(0)),
    )


def signer(asked):
    """createSign and createVerify. The key comes later, with sign or verify."""
    hashed = hashes(asked, asked.value(0))
    algorithm = scheme(asked, asked.value(0), None)
    weak = next((name for name in hashed if name in WEAK_HASHES), None)
    use = asked.report(
        algorithm or UNKNOWN, SIGNATURE, signature_hash=weak or next(iter(hashed), None)
    )
    data = {INSIDE: (asked.api, hashed, asked.node)}
    return Thing("crypto.Sign", algorithm, (use,), data)


def finish_signature(asked):
    owner = asked.owner
    if not isinstance(owner, Thing) or INSIDE not in owner.data:
        operate(asked, asked.value(0), SIGNATURE)
        return
    key = asked.value(0)
    known = [k for k in keys_in(key) if k.algorithm]
    algorithm = scheme(asked, None, key) if owner.algorithm is None else None
    if not known and not algorithm:
        return
    asked.api, hashed, place = owner.data[INSIDE]
    found = operate(
        asked,
        key,
        SIGNATURE,
        algorithm=algorithm or owner.algorithm,
        hashed=hashed,
        place=place,
    )
    for use in owner.uses:
        if use is not found:
            asked.absorb(use, True)


def same(asked):
    return asked.owner


def agree(asked):
    """diffieHellman({privateKey, publicKey})."""
    options_ = asked.value(0)
    value = row(options_, "privateKey")[0]
    if not [k for k in keys_in(value) if k.algorithm]:
        value = row(options_, "publicKey")[0]
    operate(asked, value, EXCHANGE)


def with_key(purpose, index=0, *, algorithm=None):
    """An operation whose key is the argument at index."""

    def rule(asked):
        value = asked.value(index)
        for name in ("oaepHash", "mgf1Hash"):
            asked.read(row(value, name)[0])  # part of the padding, not a use
        operate(asked, value, purpose, algorithm=algorithm)

    return rule


def curve_exchange(asked):
    use = asked.report("ECDH", EXCHANGE, curve=curve_of(asked, asked.value(0)))
    return Thing("crypto.ECDH", "ECDH", (use,))


def group_exchange(asked):
    """createDiffieHellman(size) and getDiffieHellman(name)."""
    size = asked.number(asked.value(0)) or group_bits(asked, asked.value(0))
    use = asked.report("DH", EXCHANGE, key_bits=size)
    return Thing("crypto.DiffieHellman", "DH", (use,))


def issue(asked):
    """generateX509Certificate({signature: {key, digest}})."""
    details = row(asked.value(0), "signature")[0]
    keys = [key for key in keys_in(row(details, "key")[0]) if key.algorithm]
    for key in keys:
        used_for(key, CERTIFICATE)
    hashed = hashes(asked, row(details, "digest")[0])
    asked.signed(certified(keys), CERTIFICATE, hashed)


def certified(keys):
    algorithm = keys[0].algorithm if keys else UNKNOWN
    return "ECDSA" if algorithm == "EC" else algorithm


def loaded(name):
    def rule(asked):
        asked.hint(name, LOADED_KEY)

    return rule


def nothing(asked):
    """A use of the library that says nothing about an algorithm."""
    asked.flow.reach(asked.api)


def built_in(asked):
    """A hash function given to a mask or key derivation is no use of its own."""
    asked.names(asked.value(0))


def program(asked):
    """A started program. Only the openssl program matters."""
    value = asked.value(0)
    if any(OPENSSL.match(text) for text in [*asked.texts(value), *starts(value)]):
        asked.hint("openssl", PROGRAM)


# Web Crypto

WEB_NAMES = {
    "rsassapkcs1v15": Named("RSA", SIGNATURE),
    "rsapss": Named("RSA", SIGNATURE),
    "rsaoaep": Named("RSA", EXCHANGE),
    "rsaespkcs1v15": Named("RSA", EXCHANGE),
    "ecdsa": Named("ECDSA", SIGNATURE),
    "ecdh": Named("ECDH", EXCHANGE),
    "hmac": Named("HMAC"),
    "pbkdf2": Named("PBKDF2"),
    "hkdf": Named("HKDF"),
    "argon2d": Named("Argon2"),
    "argon2i": Named("Argon2"),
    "argon2id": Named("Argon2"),
    "nodeed25519": Named("Ed25519", SIGNATURE),
    "nodeed448": Named("Ed448", SIGNATURE),
}


def web_name(text):
    known = WEB_NAMES.get(catalog.plain(text))
    if known or text.casefold().startswith("aes"):
        return known or Named("AES")
    return catalog.key(text) or cipher_name(text)


def web_algorithm(asked, value):
    """The algorithm argument: a text, or an object with a name."""
    inner = row(value, "name")[0]
    return named_by(
        asked,
        value if inner is None else inner,
        web_name,
        (("aes-", Named("AES")), *KEY_STARTS[:3]),
    )


def web_details(asked, named, value):
    """The size, curve and weak hash function of a key."""
    hashed = hashes(asked, row(value, "hash")[0])
    named = new_named(asked, named, value)
    if named.algorithm in ("HMAC", "PBKDF2", "HKDF"):
        return asked.mac(named.algorithm, hashed)
    if named.purpose == SIGNATURE and hashed:
        weak = next((name for name in hashed if name in WEAK_HASHES), hashed[0])
        named.parameters["signature_hash"] = weak
    return asked.found(named)


def new_named(asked, named, value):
    parameters = dict(named.parameters)
    if named.algorithm == "RSA":
        size = bits(asked, value, "modulusLength")
        parameters |= {"key_bits": size} if size is not None else {}
    elif named.algorithm in ("ECDSA", "ECDH"):
        curve = curve_of(asked, row(value, "namedCurve")[0])
        parameters |= {"curve": curve} if curve else {}
    return named._replace(parameters=parameters)


def web_generate(asked):
    value = asked.value(0)
    found = web_algorithm(asked, value) or [Named(UNKNOWN)]
    return pair(WEB_KEY, [web_details(asked, named, value) for named in found][0])


def web_import(asked, index=2):
    value = asked.value(index)
    found = web_algorithm(asked, value)
    if not found or found[0].algorithm == UNKNOWN:
        asked.hint("crypto", LOADED_KEY)
        return Thing(WEB_KEY)
    use = [web_details(asked, named, value) for named in found][0]
    return Thing(WEB_KEY, use.algorithm, (use,))


def web_use(purpose, algorithm_index, key_index):
    """sign, encrypt, deriveKey and others with an algorithm and a key."""

    def rule(asked):
        value = asked.value(algorithm_index)
        found = web_algorithm(asked, value)
        keys = [k for k in keys_in(asked.value(key_index)) if k.algorithm and k.uses]
        hashed = hashes(asked, row(value, "hash")[0])
        for key in keys:
            used_for(key, purpose)
        if asked.near(*keys):
            weak = [name for name in hashed if name in WEAK_HASHES]
            if weak and purpose == SIGNATURE:
                asked.report(weak[0], SIGNATURE)
            return
        for named in found or [Named(UNKNOWN)]:
            if named.algorithm in ("HMAC", "PBKDF2", "HKDF"):
                asked.mac(named.algorithm, hashed)
                continue
            named = named._replace(purpose=named.purpose or purpose)
            if hashed and named.purpose == SIGNATURE:
                weak = next((n for n in hashed if n in WEAK_HASHES), hashed[0])
                named = named._replace(parameters={"signature_hash": weak})
            asked.found(named)

    return rule


def web_unwrap(asked):
    web_use(EXCHANGE, 3, 2)(asked)
    value = asked.value(4)
    found = [named for named in web_algorithm(asked, value) if named.purpose]
    uses = [web_details(asked, named, value) for named in found]
    return Thing(WEB_KEY, uses[0].algorithm, (uses[0],)) if uses else Thing(WEB_KEY)


# TLS

METHOD = re.compile(r"_(?:client_|server_)?method$")


def protocol(asked, value, place, highest=None):
    """An outdated version in a setting. A newer one leaves the rest to the library."""
    newer = False
    for text in asked.texts(value):
        name = catalog.version(METHOD.sub("", text))
        if name and ALGORITHMS[name][0]:
            newest = name in ("TLS 1.1", highest)
            lowest = asked.api.endswith("minVersion") and not newest
            note = catalog.NEWER_TOO if lowest else None
            asked.report(name, place=place, note=note)
        else:
            newer = True
    return newer


def protocol_floor(asked, value, place, highest=None):
    if protocol(asked, value, place, highest):
        asked.hint("tls", DEFAULT)


def cipher_list(asked, value, place):
    for text in asked.texts(value):
        for named in catalog.suites(text):
            asked.found(named, place=place)


def group_list(asked, value, place):
    texts = asked.texts(value)
    for text in texts:
        names = {part.strip("*?+-").casefold() for part in re.split("[:/]", text)}
        if names & {"auto", "default"}:
            asked.hint("tls", DEFAULT)
        elif not (found := catalog.groups(text)):
            asked.found(Named(UNKNOWN, EXCHANGE, {}, OTHER_NAME), place=place)
        else:
            for named in found:
                asked.found(named, place=place)
    if not texts:
        asked.found(Named(UNKNOWN, EXCHANGE), place=place)


SIGNATURE_WORDS = (
    (re.compile(r"(?i)rsa_pss_(?:pss|rsae)_"), "rsa_pss_"),
    (re.compile(r"(?i)rsa_pkcs1_"), "rsa_"),
    (re.compile(r"(?i)ecdsa_(?:secp|brainpool)[a-z0-9]*_"), "ecdsa_"),
)


def signature_list(asked, value, place):
    found = []
    for text in asked.texts(value):
        for part in text.split(":")[:100]:
            for pattern, plain in SIGNATURE_WORDS:
                part = pattern.sub(plain, part)
            known = catalog.signature(part)
            found += [known] if known else []
    for named in catalog.distinct(found):
        asked.found(named, place=place)


TLS_SETTINGS = {
    "minVersion": protocol_floor,
    "maxVersion": protocol,
    "secureProtocol": protocol_floor,
    "ciphers": cipher_list,
    "ecdhCurve": group_list,
    "sigalgs": signature_list,
}


SPELLED = re.compile(r"(?:TLS|SSL)v[0-9][0-9._]*(?:_(?:client_|server_)?method)?")


def loose_setting(asked, name):
    """A setting on an object of unknown type. Only clear values count."""
    value, place = asked.value(0), asked.node
    texts = [
        option
        for option in options(value)
        if isinstance(option, Lit) and isinstance(option.value, str)
    ]
    asked.api = f"tls.{name}"
    if name in ("minVersion", "maxVersion", "secureProtocol"):
        texts = [option for option in texts if SPELLED.fullmatch(option.value)]
    elif name == "ciphers":
        texts = [option for option in texts if "-" in option.value]
    elif name == "ecdhCurve":
        texts = [option for option in texts if catalog.groups(option.value)]
    if texts:
        TLS_SETTINGS[name](asked, merged(*texts), place)


def highest_version(asked, rows):
    """The only version that maxVersion can be, if there is just one."""
    texts = asked.texts(row(rows, "maxVersion")[0])
    return catalog.version(texts[0]) if len(texts) == 1 else None


def tls_options(asked, value):
    """Read the TLS settings of an options object. Say whether there were any."""
    api, seen = asked.api, False
    for name, read in TLS_SETTINGS.items():
        for option in options(value):
            if isinstance(option, Rows) and name in option.values:
                setting, place = option.values[name]
                asked.api, seen = f"{api}.{name}", True
                more = [highest_version(asked, option)] if name == "minVersion" else []
                for value_, place_ in asked.flow.places_of(setting, place):
                    read(asked, value_, place_, *more)
    asked.api = api
    return seen


def tls(kind=None, *, always=False):
    """A connection or server. Without settings the installed version decides."""

    def rule(asked):
        seen = [tls_options(asked, value) for value in asked.args]
        if always and not any(seen):
            asked.hint("tls", DEFAULT)
        return Thing(kind) if kind else None

    return rule


def tls_inside(*names):
    """TLS settings in a field of the options, such as {connect: {...}}."""

    def rule(asked):
        api = asked.api
        for value in asked.args:
            for name in names:
                asked.api = f"{api}.{name}"
                tls_options(asked, row(value, name)[0])

    return rule


SSH_EXCHANGE = (
    ("curve25519-", Named("X25519", EXCHANGE)),
    ("ecdh-sha2-", Named("ECDH", EXCHANGE)),
    ("diffie-hellman-group1-", Named("DH", EXCHANGE, {"key_bits": 1024})),
    ("diffie-hellman-group14-", Named("DH", EXCHANGE, {"key_bits": 2048})),
    ("diffie-hellman-", Named("DH", EXCHANGE)),
)


def ssh_exchange(text):
    known = (named for start, named in SSH_EXCHANGE if text.startswith(start))
    return catalog.group(text) or next(known, None)


SSH_LISTS = (
    ("kex", ssh_exchange),
    ("serverHostKey", catalog.ssh_key),
    ("cipher", cipher_name),
)


def ssh(index):
    """Algorithm lists of ssh2: {algorithms: {kex, serverHostKey, cipher}}."""

    def rule(asked):
        lists, api = row(asked.value(index), "algorithms")[0], asked.api
        for name, read in SSH_LISTS:
            value, place = row(lists, name)
            asked.api = f"{api}.algorithms.{name}"
            found = [k for text in asked.texts(value) if (k := read(text))]
            for named in catalog.distinct(found):
                asked.found(named, place=place)

    return rule


def tls_setting(name):
    def rule(asked):
        asked.flow.settled.add(id(asked.node))
        TLS_SETTINGS[name](asked, asked.value(0), asked.node)

    return rule


# JSON Web Tokens

JOSE_STARTS = (
    *((start, Named("RSA", SIGNATURE)) for start in ("rs", "ps")),
    ("es", Named("ECDSA", SIGNATURE)),
    ("hs", Named("HMAC")),
    ("ml-dsa-", Named("ML-DSA", SIGNATURE)),
    ("rsa-oaep", Named("RSA", EXCHANGE)),
    ("ecdh-es", Named("ECDH", EXCHANGE)),
)


def jose_names(asked, value):
    """Algorithm names of tokens. "none" is no cryptography."""
    found = named_by(asked, value, lambda t: jose_name(t) or NONE.get(t), JOSE_STARTS)
    return [named for named in found if named.algorithm != "TLS"]


# A name that is known, but stands for no cryptography. It is filtered out again.
NONE = dict.fromkeys(("none", "None", "NONE", "*"), Named("TLS"))


def jose_name(text):
    if text.endswith("*") and text[:2] in ("RS", "PS", "ES", "HS"):
        text = text[:2] + "256"
    return None if text.startswith("!") else catalog.jose(text)


def token(
    *paths,
    key=None,
    default=None,
    purpose=SIGNATURE,
    note=None,
    missing=True,
    kind=None,
):
    """A call that signs or checks tokens.

    paths: where the algorithm is named, as an argument and the fields inside it.
    default: what the library uses if the options name nothing.
    """

    def rule(asked):
        value, hidden = None, False
        for index, *fields in paths:
            inner = asked.value(index)
            if asked.given(index) and not fields and inner is None:
                hidden = True
            for name in fields:
                hidden = hidden or not visible(inner) and unread(asked, index)
                if has(inner, name) and row(inner, name)[0] is None:
                    hidden = True
                inner = row(inner, name)[0]
            if inner is not None and value is None:
                value = inner
        found = [] if value is None else jose_names(asked, value)
        if value is not None and not found and asked.texts(value):
            return None  # "none"
        keys = [] if key is None else keys_in(asked.value(key))
        if key is not None and value is None and shared(asked, asked.value(key)):
            asked.report("AES" if purpose == EXCHANGE else "HMAC")
            return Thing(kind) if kind else None
        for each in keys:
            used_for(each, purpose)
        if asked.near(*(k for k in keys if k.algorithm)):
            return Thing(kind) if kind else None
        if not found:
            if value is None and not hidden and default:
                found = [default]
            elif missing or hidden or value is not None:
                kinds = [k.algorithm for k in keys if k.algorithm]
                known = kinds[0] if kinds else UNKNOWN
                found = [Named(known, purpose, {}, None if kinds else note)]
        report_all(asked, found, None)
        return Thing(kind) if kind else None

    return rule


def shared(asked, value):
    """Whether the key is a shared secret. jose takes bytes for nothing else."""
    kinds = {option.kind for option in options(value) if isinstance(option, Thing)}
    return SECRET in kinds or BYTES in kinds and asked.api.startswith("jose.")


def register(asked):
    """fastify.register(plugin, options) with the token plugin."""
    hand_over(asked)
    for option in options(asked.value(0)):
        if isinstance(option, Ref) and option.name == "@fastify/jwt":
            asked.api = option.name
            token((1, "sign", "algorithm"), (1, "verify", "algorithms"), missing=False)(
                asked
            )


def unread(asked, index):
    """Whether an argument is there, but is not an object written in the file."""
    if not asked.given(index):
        return False
    value = asked.value(index)
    return not any(isinstance(o, (Rows, Local, Lit)) for o in options(value))


def token_builder(kind):
    return lambda asked: Thing(kind)


def protected_header(asked):
    owner = asked.owner
    header = asked.value(0)
    value = row(header, "alg")[0]
    encrypts = isinstance(owner, Thing) and "Encrypt" in owner.kind
    found = [] if value is None else jose_names(asked, value)
    if not found and not (value is not None and asked.texts(value)):
        found = [Named(UNKNOWN, EXCHANGE if encrypts else SIGNATURE)]
    uses = report_all(asked, found)
    if isinstance(owner, Thing):
        owner.uses = tuple(uses)
    return owner


def finish_token(purpose):
    """sign(key) or encrypt(key) at the end of a chain."""

    def rule(asked):
        owner = asked.owner
        for key in keys_in(asked.value(0)):
            if not key.uses or not key.algorithm:
                continue
            used_for(key, purpose)
            near = asked.near(key)
            for use in owner.uses if isinstance(owner, Thing) else ():
                unknown = use.algorithm == UNKNOWN
                same = use.algorithm == key.algorithm or key.algorithm == "EC"
                if unknown or near and same:
                    asked.absorb(use, True)
                if unknown and not near:
                    asked.report(key.algorithm, purpose)

    return rule


def jose_keys(asked):
    """jose.generateKeyPair(alg, {modulusLength, crv})."""
    found = jose_names(asked, asked.value(0)) or [Named(UNKNOWN)]
    return pair(WEB_KEY, new_key(asked, found[0], asked.value(1), kind=WEB_KEY))


def jose_import(asked):
    """importSPKI(pem, alg) and others. The second argument names the algorithm."""
    found = jose_names(asked, asked.value(1)) if asked.given(1) else []
    keys = keys_in(asked.value(0))
    if found and found[0].algorithm != UNKNOWN:
        use = asked.found(found[0])
    elif keys and keys[0].algorithm:
        use = asked.report(keys[0].algorithm)
    else:
        asked.hint("jose", LOADED_KEY)
        return Thing(WEB_KEY)
    return Thing(WEB_KEY, use.algorithm, (use,))


# Other libraries


def fixed(algorithm, purpose=None, *, thing=None, note=None, **parameters):
    """A function that always uses one algorithm."""

    def rule(asked):
        use = asked.report(algorithm, purpose, note=note, **parameters)
        return Thing(thing, algorithm, (use,)) if thing else None

    return rule


def result(kind):
    return lambda asked: Thing(kind)


def digest_object(kind, algorithm):
    """A hash object that another call may take as its hash function."""

    def rule(asked):
        use = asked.found(Named(algorithm), loose=True)
        return Thing(kind, algorithm, (use,))

    return rule


def forge_keys(asked):
    """generateKeyPair(bits) or generateKeyPair({bits})."""
    size = asked.number(asked.value(0)) or bits(asked, asked.value(0), "bits")
    keys = pair("node-forge.Key", asked.report("RSA", key_bits=size))
    call_back(asked, None, keys)
    return keys


def own_use(asked, purpose):
    """A method of a key. If only its type is known, the first use is the item."""
    owner = asked.owner
    if isinstance(owner, Thing) and owner.algorithm and not owner.uses:
        owner.uses = (asked.report(owner.algorithm),)
    used_for(owner, purpose)


def forge_encrypt(asked):
    """The hash function of the padding is not a use on its own."""
    own_use(asked, EXCHANGE)
    for value in asked.args:
        asked.names(row(value, "md")[0])


def forge_sign(asked):
    own_use(asked, SIGNATURE)
    for value in asked.args:
        for option in options(value):
            if isinstance(option, Thing) and option.kind == "node-forge.md":
                used_for(option, SIGNATURE)


def forge_certificate(asked):
    """certificate.sign(key, md). Without md the library takes SHA-1."""
    for key in keys_in(asked.value(0)):
        used_for(key, CERTIFICATE)
    hashed = hashes(asked, asked.value(1)) if asked.given(1) else ["SHA-1"]
    asked.signed("RSA", CERTIFICATE, hashed)


def elliptic_curve(asked):
    found = [k for t in asked.texts(asked.value(0)) if (k := curve_key(t))]
    use = asked.found(found[0] if found else Named("EC"))
    return Thing("elliptic.Key", use.algorithm, (use,))


def curve_key(text):
    """A curve, or a key type that has only one curve."""
    if catalog.plain(text).startswith("curve25519"):
        return Named("X25519", EXCHANGE)
    if name := catalog.curve(text):
        return Named("EC", None, {"curve": name})
    known = catalog.key(text)
    return known if known and known.algorithm != "RSA" else None


def owner_for(purpose):
    """A method of a key that shows what the key is for."""

    def rule(asked):
        own_use(asked, purpose)

    return rule


def rsa_object(asked):
    """new NodeRSA(...). Without a key or a size nothing is decided yet."""
    if not asked.args:
        return Thing("node-rsa.Key", "RSA")
    use = asked.report("RSA", key_bits=bits(asked, asked.value(0), "b"))
    return Thing("node-rsa.Key", "RSA", (use,))


def rsa_fill(asked):
    """generateKeyPair(bits) and importKey on an empty NodeRSA object."""
    owner, size = asked.owner, asked.number(asked.value(0))
    if isinstance(owner, Thing) and not owner.uses:
        owner.uses = (asked.report("RSA", key_bits=size),)
    elif isinstance(owner, Thing) and size is not None:
        asked.report("RSA", key_bits=size)
    return owner


def typed_key(library, bits_index=1):
    """generateKeyPair(type, size or curve or options) of a library."""

    def rule(asked):
        found = named_by(asked, asked.value(0), catalog.key) or [Named(UNKNOWN)]
        details = asked.value(bits_index)
        named = found[0]
        extra = {}
        if named.algorithm in ("RSA", "DSA"):
            size = asked.number(details) or bits(asked, details, "bits", "size")
            extra = {"key_bits": size} if size else {}
        elif curve := curve_of(asked, details):
            extra = {"curve": curve}
        use = asked.found(named._replace(parameters=dict(named.parameters) | extra))
        keys = pair(f"{library}.Key", use)
        keys.data |= {"private": keys.data["privateKey"]}
        keys.data |= {"prvKeyObj": keys.data["privateKey"]}
        keys.data |= {"pubKeyObj": keys.data["publicKey"]}
        call_back(asked, None, keys)
        return keys

    return rule


def signature_object(index=0, field="alg", purpose=SIGNATURE):
    """An object such as new Signature({alg: "SHA1withRSA"})."""

    def rule(asked):
        value = asked.value(index)
        inner = row(value, field)[0] if field else value
        found = named_by(asked, inner, catalog.signature) or [Named(UNKNOWN)]
        for named in found:
            asked.found(named._replace(purpose=purpose))

    return rule


def self_signed(asked):
    """selfsigned.generate(attributes, options): RSA with 2048 bits and SHA-1."""
    details = asked.value(1)
    kind = named_by(asked, row(details, "keyType")[0], catalog.key)
    algorithm = "ECDSA" if kind and kind[0].algorithm == "EC" else "RSA"
    hashed = hashes(asked, row(details, "algorithm")[0])
    if not hashed and not has(details, "algorithm") and not unread(asked, 1):
        hashed = ["SHA-1"]
    weak = next((name for name in hashed if name in WEAK_HASHES), None)
    asked.report(
        algorithm,
        CERTIFICATE,
        key_bits=bits(asked, details, "keySize") if algorithm == "RSA" else None,
        curve=curve_of(asked, row(details, "curve")[0]),
        signature_hash=weak or next(iter(hashed), None),
    )


def web_certificate(asked):
    """@peculiar/x509: create({signingAlgorithm, keys or signingKey})."""
    details = asked.value(0)
    value = row(details, "signingAlgorithm")[0]
    keys = keys_in(row(details, "signingKey")[0])
    for option in options(row(details, "keys")[0]):
        if isinstance(option, Thing) and "privateKey" in option.data:
            keys.append(option.data["privateKey"])
    for key in keys:
        used_for(key, CERTIFICATE)
    found = web_algorithm(asked, value)
    algorithm = found[0].algorithm if found else certified(keys)
    asked.signed(algorithm, CERTIFICATE, hashes(asked, row(value, "hash")[0]))


def openpgp_key(asked):
    """generateKey({type, rsaBits, curve}). The default is curve25519."""
    details = asked.value(0)
    if not visible(details):
        asked.report(UNKNOWN)
        return
    kind = named_by(asked, row(details, "type")[0], openpgp_name)
    if kind and kind[0].algorithm == "RSA":
        asked.report("RSA", key_bits=bits(asked, details, "rsaBits"))
        return
    value = row(details, "curve")[0]
    known = [k for text in asked.texts(value) if (k := curve_key(text))]
    if known and known[0].algorithm == "EC":
        asked.found(known[0])
    elif kind and ALGORITHMS[kind[0].algorithm][0] == (catalog.POST_QUANTUM,):
        asked.found(kind[0])
    elif value is not None and not known and not asked.texts(value):
        asked.report("EC")
    else:
        for algorithm in ("Ed25519", "X25519"):
            asked.report(algorithm)


def openpgp_name(text):
    if text in ("ecc", "curve25519"):
        return Named("EC")
    return catalog.key(text)


# Building blocks of the language itself


def module(asked):
    """require("x") and import("x")."""
    texts = asked.texts(asked.value(0))
    if not texts:
        return None
    asked.flow.required(texts[0], asked.node)
    linker = asked.flow.linker
    found = linker.required(asked.flow, texts[0], asked.node) if linker else None
    return Ref(RULES.proper(texts[0])) if found is None else found


def first(asked):
    """A function that gives back its first argument, or a wrapper of it."""
    return asked.value(0)


def borrowed(asked):
    """createHash.call(crypto, "md5"): the first argument is only the object."""
    owner, args, kind = asked.owner, asked.args[1:], asked.api.rpartition(".")[2]
    if kind == "bind":
        return bound(
            Asked(asked.flow, asked.node, asked.api, None, [owner, *args], {}, {})
        )
    if kind == "apply":
        lists = [o for o in options(asked.value(1)) if isinstance(o, Seq)]
        args = lists[0].values if len(lists) == 1 else []
    return asked.flow._library(owner, asked.node, args, {}, {})


def later(asked):
    """promise.then(function): the function gets the value itself."""
    owner = asked.owner
    results = []
    for option in options(asked.value(0)):
        if isinstance(option, Local):
            asked.flow.give(option, [owner])
            results.append(option.result)
    return next((value for value in results if value is not None), None)


def hand_over(asked):
    """names.map(md5): the hash function is called by the list."""
    for option in options(asked.value(0)):
        known = RULES.bare.get(option.name) if isinstance(option, Ref) else None
        if known:
            asked.api = option.name
            asked.found(known)
            asked.flow.taken[id(option)] = option


def each(asked):
    """list.forEach(function) and similar. The function gets every entry."""
    owner, api = asked.owner, asked.api
    hand_over(asked)
    given = asked.flow.entries(owner)
    results = []
    for option in options(asked.value(0)):
        if isinstance(option, Local):
            asked.flow.give(option, [given])
            results.append(option.result)
    if api == "list.map":
        return Seq([value for value in results if value is not None])
    if api == "list.find":
        return asked.flow.picked(options(given))
    return owner if api == "list.filter" else given


def text_method(change):
    def rule(asked):
        owner = asked.owner
        if isinstance(owner, Lit) and isinstance(owner.value, str):
            return replace(owner, value=change(owner.value))
        return None

    return rule


def join(asked):
    """["a", "b"].join(":") gives one text if every part is known."""
    owner = asked.owner
    marks = asked.texts(asked.value(0)) if asked.given(0) else [","]
    if not isinstance(owner, Seq) or len(marks) != 1:
        return None
    parts = [asked.texts(value) for value in owner.values]
    if not all(len(part) == 1 for part in parts):
        # Known parts of a list still count, for example in a list of suites.
        parts = [part for part in parts if part]
    text = marks[0].join(part[0] for part in parts)
    return Lit(text) if len(text) <= 4096 else None


def split(asked):
    marks = asked.texts(asked.value(0))
    if isinstance(asked.owner, Lit) and marks and marks[0]:
        parts = asked.owner.value.split(marks[0])
        return Seq([Lit(part) for part in asked.flow.some(parts)])
    return None


def assigned(asked):
    """Object.assign(target, ...): later objects win. The target itself changes."""
    flow, values = asked.flow, {}
    for value in asked.args[1:]:
        flow.spread(values, value)
    targets = options(asked.value(0))
    for target in targets:
        if isinstance(target, Rows):
            fields = dict(target.values)
            for value in asked.args[1:]:
                flow.spread(fields, value)
            for name in values:
                flow._store_field(target, name, *fields[name], asked.value(0))
        else:
            for name, (value, place) in values.items():
                if not isinstance(place, Attr):
                    place = Attr(place.line, place.column, None, name)
                flow.fill(target, place, value, len(targets) == 1)
    return asked.value(0) or Rows(values)


def new_map(asked):
    """new Map([[name, value], ...])."""
    rows = {}
    for option in options(asked.value(0)):
        parts = option.values if isinstance(option, Seq) else ()
        for part in asked.flow.some(parts):
            if isinstance(part, Seq) and len(part.values) == 2:
                name, value = part.values
                if isinstance(name, Lit) and isinstance(name.value, str):
                    rows[name.value] = value, asked.node
    return Thing("Map", data={INSIDE: rows})


def from_map(asked):
    """map.get(name). An unknown name can give every value."""
    rows = asked.owner.data[INSIDE] if isinstance(asked.owner, Thing) else {}
    names = asked.texts(asked.value(0))
    if names:
        return merged(*(rows[name][0] for name in names if name in rows))
    return asked.flow.picked(o for value, _ in rows.values() for o in options(value))


def entries(kind):
    """Object.values(table) and Object.keys(table)."""

    def rule(asked):
        found = []
        for option in options(asked.value(0)):
            if isinstance(option, Rows):
                for name, (value, _) in asked.flow.some(option.values.items()):
                    parts = {"values": value, "keys": Lit(name)}
                    found.append(parts.get(kind) or Seq([Lit(name), value]))
        return Seq(found)

    return rule


# Tables

HASHES = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "ripemd160": "RIPEMD-160",
    **dict.fromkeys(("sha224", "sha256", "sha384", "sha512"), "SHA-2"),
}
NOBLE_HASHES = {
    **HASHES,
    "md4": "MD4",
    **dict.fromkeys(("sha512_224", "sha512_256"), "SHA-2"),
    **dict.fromkeys(
        (
            *(f"{n}_{size}" for n in ("sha3", "keccak") for size in (224, 256)),
            *(f"{n}_{size}" for n in ("sha3", "keccak") for size in (384, 512)),
            *("shake128", "shake256"),
        ),
        "SHA-3",
    ),
    "blake2b": "BLAKE2",
    "blake2s": "BLAKE2",
    "blake3": "BLAKE3",
}
NOBLE_HASH_FILES = (
    *("sha1", "legacy", "ripemd160", "sha2", "sha256", "sha512", "sha3"),
    *("blake2", "blake2b", "blake2s", "blake3", "webcrypto", "sha3-addons"),
)
NOBLE_HASH = {
    f"@noble/hashes/{file}.{name}": algorithm
    for file in NOBLE_HASH_FILES
    for name, algorithm in NOBLE_HASHES.items()
}
CRYPTO_JS_HASHES = {
    "MD5": "MD5",
    "SHA1": "SHA-1",
    "RIPEMD160": "RIPEMD-160",
    "SHA3": "SHA-3",
    **dict.fromkeys(("SHA224", "SHA256", "SHA384", "SHA512"), "SHA-2"),
}
CRYPTO_JS_CIPHERS = {
    "DES": "DES",
    "TripleDES": "3DES",
    "RC4": "RC4",
    "RC4Drop": "RC4",
    "Blowfish": "Blowfish",
    "AES": "AES",
}
# Packages whose main function is one hash function.
HASH_PACKAGES = {
    **dict.fromkeys(
        (
            *("md5", "js-md5", "js-md5.md5", "blueimp-md5", "pure-md5.md5"),
            *("md5.js", "md5-file", "md5-file.sync", "spark-md5", "spark-md5.hash"),
            *("spark-md5.hashBinary", "spark-md5.ArrayBuffer", "hash-wasm.md5"),
            *("spark-md5.ArrayBuffer.hash", "ts-md5.Md5", "ts-md5.Md5.hashStr"),
            *("ts-md5.Md5.hashAsciiStr", "hash-wasm.createMD5", "md5-hex"),
        ),
        "MD5",
    ),
    **dict.fromkeys(
        ("sha1", "js-sha1", "js-sha1.sha1", "hash-wasm.sha1", "hash-wasm.createSHA1"),
        "SHA-1",
    ),
    **dict.fromkeys(
        (
            *("js-sha256", "js-sha256.sha256", "js-sha256.sha224", "js-sha512"),
            *("js-sha512.sha512", "hash-wasm.sha256", "hash-wasm.sha512"),
        ),
        "SHA-2",
    ),
    "js-sha3.sha3_256": "SHA-3",
    "js-sha3.keccak256": "SHA-3",
    "js-sha3.keccak_256": "SHA-3",
}
HASH_JS = {f"hash.js.{name}": algorithm for name, algorithm in HASHES.items()}
KEY_CURVES = {
    "secp256k1": ("secp256k1",),
    "P-256": ("p256", "secp256r1"),
    "P-384": ("p384", "secp384r1"),
    "P-521": ("p521", "secp521r1"),
}
CURVE_FILES = ("secp256k1", "p256", "p384", "p521", "nist", "webcrypto")
EDWARDS = {
    "ed25519": ("Ed25519", SIGNATURE),
    "ed25519ph": ("Ed25519", SIGNATURE),
    "ed25519ctx": ("Ed25519", SIGNATURE),
    "ed448": ("Ed448", SIGNATURE),
    "ed448ph": ("Ed448", SIGNATURE),
    "x25519": ("X25519", EXCHANGE),
    "x448": ("X448", EXCHANGE),
}
SIGNING = ("sign", "signAsync", "signSync", "verify", "verifyAsync", "recoverPublicKey")
MAKING = ("getPublicKey", "getPublicKeyAsync", "keygen", "keygenAsync")
MAKING += ("utils.randomPrivateKey", "utils.randomSecretKey")
SHARING = ("getSharedSecret", "getSharedSecretAsync", "scalarMult", "scalarMultBase")


def noble_curves():
    calls = {}
    for curve, names in KEY_CURVES.items():
        for path in (
            f"@noble/curves/{file}.{name}" for file in CURVE_FILES for name in names
        ):
            for verb in SIGNING:
                calls[f"{path}.{verb}"] = fixed("ECDSA", SIGNATURE, curve=curve)
            for verb in SHARING:
                calls[f"{path}.{verb}"] = fixed("ECDH", EXCHANGE, curve=curve)
            for verb in MAKING:
                calls[f"{path}.{verb}"] = fixed("EC", curve=curve)
    for name, (algorithm, purpose) in EDWARDS.items():
        for file in ("ed25519", "ed448", "webcrypto"):
            for verb in (*SIGNING, *SHARING, *MAKING):
                calls[f"@noble/curves/{file}.{name}.{verb}"] = fixed(algorithm, purpose)
    for verb in SIGNING:
        calls[f"@noble/secp256k1.{verb}"] = fixed("ECDSA", SIGNATURE, curve="secp256k1")
        calls[f"@noble/ed25519.{verb}"] = fixed("Ed25519", SIGNATURE)
        for path in ("@noble/curves/secp256k1.schnorr", "@noble/secp256k1.schnorr"):
            calls[f"{path}.{verb}"] = fixed("EC", SIGNATURE, note=SCHNORR)
    for verb in SHARING:
        calls[f"@noble/secp256k1.{verb}"] = fixed("ECDH", EXCHANGE, curve="secp256k1")
        calls[f"@noble/ed25519.{verb}"] = fixed("X25519", EXCHANGE)
    for verb in MAKING:
        calls[f"@noble/secp256k1.{verb}"] = fixed("EC", curve="secp256k1")
        calls[f"@noble/ed25519.{verb}"] = fixed("Ed25519", SIGNATURE)
    return calls


def post_quantum_calls():
    """@noble/post-quantum and mlkem."""
    calls = {}
    verbs = ("keygen", "encapsulate", "decapsulate", "sign", "verify")
    slh = [
        f"slh_dsa_{family}_{size}{speed}"
        for family in ("sha2", "shake")
        for size in (128, 192, 256)
        for speed in "fs"
    ]
    hybrids = {
        **dict.fromkeys(("ml_kem768_x25519", "XWing"), "X-Wing"),
        "ml_kem768_p256": "MLKEM768-P256",
        "ml_kem1024_p384": "MLKEM1024-P384",
        "KitchenSink_ml_kem768_x25519": "mlkem hybrid",
        "QSF_ml_kem768_p256": "mlkem hybrid",
        "QSF_ml_kem1024_p384": "mlkem hybrid",
    }
    known = {
        **{f"ml-kem.ml_kem{size}": f"ML-KEM-{size}" for size in (512, 768, 1024)},
        **{f"ml-dsa.ml_dsa{size}": f"ML-DSA-{size}" for size in (44, 65, 87)},
        **{f"slh-dsa.{name}": name for name in slh},
        **{f"hybrid.{name}": text for name, text in hybrids.items()},
    }
    known |= {
        "webcrypto." + path.partition(".")[2]: text
        for path, text in [*known.items()]
        if path.startswith(("ml-", "hybrid.ml_kem768_x25519"))
    }
    for path, text in known.items():
        named = catalog.post_quantum(text)
        for verb in verbs:
            calls[f"@noble/post-quantum/{path}.{verb}"] = fixed(
                named.algorithm, named.purpose, note=named.note, **named.parameters
            )
    for name in ("falcon512", "falcon1024", "falcon512padded", "falcon1024padded"):
        for verb in ("keygen", "sign", "verify"):
            calls[f"@noble/post-quantum/falcon.{name}.{verb}"] = fixed(
                UNKNOWN, SIGNATURE, note=FALCON
            )
    for size in (512, 768, 1024):
        rule = fixed("ML-KEM", EXCHANGE, set=f"ML-KEM-{size}")
        for package in ("mlkem", "crystals-kyber-js", "@hpke/ml-kem"):
            calls[f"{package}.MlKem{size}"] = rule
            calls[f"{package}.createMlKem{size}"] = rule
            calls[f"{package}.createMlKem{size}Encapsulator"] = rule
            calls[f"{package}.createMlKem{size}Decapsulator"] = rule
        calls[f"crystals-kyber-js.Kyber{size}"] = fixed("Kyber", EXCHANGE)
    return calls


SODIUM = "libsodium-wrappers.crypto_"
# The first beginning that fits decides. None: nothing to report.
SODIUM_FAMILIES = (
    ("box_curve25519xchacha20poly1305", ("X25519", EXCHANGE)),
    ("box", ("X25519", EXCHANGE)),
    ("kx_", ("X25519", EXCHANGE)),
    ("scalarmult_ed25519", None),
    ("scalarmult_ristretto255", None),
    ("scalarmult", ("X25519", EXCHANGE)),
    ("sign", ("Ed25519", SIGNATURE)),
    ("kem_mlkem768", ("ML-KEM", EXCHANGE)),
    ("kem_xwing", ("X-Wing", EXCHANGE)),
    ("kem_", ("ML-KEM hybrid", EXCHANGE)),
    ("pqsign_mldsa", ("ML-DSA", SIGNATURE)),
    ("pqsign_slhdsa", ("SLH-DSA", SIGNATURE)),
    ("secretbox", ("Salsa20", None)),
    ("secretstream", ("ChaCha20", None)),
    ("aead_aes256gcm", ("AES", None)),
    ("aead_chacha20", ("ChaCha20", None)),
    ("aead_xchacha20", ("ChaCha20", None)),
    ("stream_chacha20", ("ChaCha20", None)),
    ("stream_xchacha20", ("ChaCha20", None)),
    ("hash_sha3", ("SHA-3", None)),
    ("hash", ("SHA-2", None)),
    ("generichash", ("BLAKE2", None)),
    ("pwhash_scrypt", ("scrypt", None)),
    ("pwhash", ("Argon2", None)),
    ("auth", ("HMAC", None)),
    ("onetimeauth", ("Poly1305", None)),
    ("kdf_hkdf", ("HKDF", None)),
)
SIMPLE_NAME = re.compile("[a-z0-9_]{1,60}")


class Calls(dict):
    """The rules by full name. libsodium names say what they do, so they have a rule
    by their beginning."""

    def get(self, name, default=None):
        rule = super().get(name)
        if rule is None and name.startswith(SODIUM):
            rest = name[len(SODIUM) :]
            family = next((f for s, f in SODIUM_FAMILIES if rest.startswith(s)), None)
            if family and SIMPLE_NAME.fullmatch(rest):
                size = {"kem_mlkem768": "ML-KEM-768", "pqsign_mldsa44": "ML-DSA-44"}
                known = next((v for k, v in size.items() if rest.startswith(k)), None)
                return fixed(*family, set=known)
        return rule or default


SUBTLE = "crypto.subtle"
TOKEN_OPTIONS = {
    # library function: the paths of the algorithm, the key and the default
    "jsonwebtoken.sign": token(
        (2, "algorithm"), (2, "header", "alg"), key=1, default=Named("HMAC")
    ),
    "jsonwebtoken.verify": token((2, "algorithms"), key=1, note=BY_KEY),
    "jose.jwtVerify": token((2, "algorithms"), key=1, note=BY_KEY),
    "jose.compactVerify": token((2, "algorithms"), key=1, note=BY_KEY),
    "jose.flattenedVerify": token((2, "algorithms"), key=1, note=BY_KEY),
    "jose.generalVerify": token((2, "algorithms"), key=1, note=BY_KEY),
    **{
        f"jose.{name}": token(
            (2, "keyManagementAlgorithms"), key=1, purpose=EXCHANGE, note=BY_KEY
        )
        for name in (
            *("jwtDecrypt", "compactDecrypt", "flattenedDecrypt", "generalDecrypt"),
        )
    },
    "jose.generateSecret": token((0,), missing=False),
    **{
        name: token((0, "algorithms"), note=BY_KEY)
        for name in (
            *("express-jwt", "express-jwt.expressjwt", "express-jwt.expressJwt"),
            *("koa-jwt", "passport-jwt.Strategy", "fast-jwt.createVerifier"),
        )
    },
    "fast-jwt.createSigner": token((0, "algorithm"), note=BY_KEY),
    "jwt-simple.encode": token((2,), default=Named("HMAC")),
    "jwt-simple.decode": token((3,), note=BY_KEY),
    "jws.sign": token((0, "header", "alg")),
    "jws.createSign": token((0, "header", "alg")),
    "jws.verify": token((1,)),
    "jws.createVerify": token((0, "algorithm")),
    "jwa": token((0,)),
    "hono/jwt.sign": token((2,), default=Named("HMAC")),
    "hono/jwt.verify": token((2,), (2, "alg"), default=Named("HMAC")),
    "hono/jwt.jwt": token((0, "alg"), default=Named("HMAC")),
    "hono/jwt.jwk": token((0, "alg"), note=BY_KEY),
    "@nestjs/jwt.JwtModule.register": token(
        (0, "signOptions", "algorithm"),
        (0, "verifyOptions", "algorithms"),
        missing=False,
    ),
    "@nestjs/jwt.JwtService": token(
        (0, "signOptions", "algorithm"),
        (0, "verifyOptions", "algorithms"),
        missing=False,
        kind="@nestjs/jwt.JwtService",
    ),
    **{
        f"@nestjs/jwt.JwtService.{name}": token((1, field), missing=False)
        for name, field in (
            ("sign", "algorithm"),
            ("signAsync", "algorithm"),
            ("verify", "algorithms"),
            ("verifyAsync", "algorithms"),
        )
    },
}
SIGNERS = ("SignJWT", "CompactSign", "FlattenedSign", "GeneralSign")
ENCRYPTERS = ("EncryptJWT", "CompactEncrypt", "FlattenedEncrypt", "GeneralEncrypt")
LOOPS = ("forEach", "map", "flatMap", "filter", "find", "some", "every")
PROGRAMS = ("exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync")
HARMLESS = (
    *("randomBytes", "randomInt", "randomUUID", "randomFill", "randomFillSync"),
    *("getRandomValues", "timingSafeEqual", "getHashes", "getCiphers", "getCurves"),
    *("randomUUIDv7", "pseudoRandomBytes", "getFips"),
    *("getCipherInfo", "generatePrime", "generatePrimeSync", "checkPrime"),
)

CALLS = Calls(
    {
        # The language
        "require": module,
        "import": module,
        "require.resolve": nothing,
        "module.createRequire": lambda asked: Ref("require"),
        **dict.fromkeys(
            (
                *("__importDefault", "__importStar", "__toESM", "_interopDefault"),
                *("_interopRequireDefault", "_interopRequireWildcard", "String"),
                *("_interopDefaultLegacy", "_interopNamespace", "util.promisify"),
                *("Object.freeze", "Object.seal", "structuredClone", "Set"),
                *("Array.from", "@nestjs/passport.PassportStrategy"),
            ),
            first,
        ),
        "Object.assign": assigned,
        **{f"Object.{kind}": entries(kind) for kind in ("values", "keys", "entries")},
        **{f"function.{kind}": borrowed for kind in ("apply", "bind", "call")},
        "promise.then": later,
        "promise.catch": same,
        "promise.finally": same,
        **{f"list.{name}": each for name in LOOPS},
        "list.join": join,
        "text.toLowerCase": text_method(str.lower),
        "text.toUpperCase": text_method(str.upper),
        "text.trim": text_method(str.strip),
        "text.toString": text_method(str),
        "text.split": split,
        "Map": new_map,
        "Map.get": from_map,
        "TextEncoder": lambda asked: Thing("TextEncoder"),
        "TextEncoder.encode": lambda asked: Thing(BYTES),
        "Buffer.from": lambda asked: Thing(BYTES),
        **{f"child_process.{name}": program for name in PROGRAMS},
        **{f"execa.{name}": program for name in ("execa", "execaSync")},
        "execa": program,
        # node:crypto
        **{f"crypto.{name}": nothing for name in HARMLESS},
        "crypto.createSecretKey": lambda asked: nothing(asked) or Thing(SECRET),
        "crypto.createHash": hash_by_name(),
        "crypto.Hash": hash_by_name(),
        "crypto.hash": hash_by_name(),
        "crypto.createHmac": mac("HMAC", 0),
        "crypto.pbkdf2": mac("PBKDF2", 4),
        "crypto.pbkdf2Sync": mac("PBKDF2", 4),
        "crypto.hkdf": mac("HKDF", 0),
        "crypto.hkdfSync": mac("HKDF", 0),
        **dict.fromkeys(("crypto.scrypt", "crypto.scryptSync"), fixed("scrypt")),
        **dict.fromkeys(("crypto.argon2", "crypto.argon2Sync"), fixed("Argon2")),
        **{
            f"crypto.{name}": cipher()
            for name in (
                *("createCipheriv", "createDecipheriv", "createCipher"),
                "createDecipher",
            )
        },
        "crypto.generateKeyPair": make_keys,
        "crypto.generateKeyPairSync": make_keys,
        "crypto.createPrivateKey": load_key,
        "crypto.createPublicKey": load_key,
        f"{NODE_KEY}.export": same,
        "crypto.X509Certificate": loaded("crypto"),
        "crypto.generateX509Certificate": issue,
        "crypto.generateX509CertificateSync": issue,
        "crypto.sign": sign,
        "crypto.verify": sign,
        "crypto.createSign": signer,
        "crypto.createVerify": signer,
        "crypto.Sign.sign": finish_signature,
        "crypto.Sign.verify": finish_signature,
        **{
            f"crypto.{kind}.{verb}": owner_for(EXCHANGE)
            for kind in ("ECDH", "DiffieHellman")
            for verb in ("generateKeys", "computeSecret")
        },
        "crypto.createECDH": curve_exchange,
        **dict.fromkeys(
            (
                *("crypto.createDiffieHellman", "crypto.getDiffieHellman"),
                "crypto.createDiffieHellmanGroup",
            ),
            group_exchange,
        ),
        "crypto.diffieHellman": agree,
        "crypto.encapsulate": with_key(EXCHANGE),
        "crypto.decapsulate": with_key(EXCHANGE),
        "crypto.publicEncrypt": with_key(EXCHANGE, algorithm="RSA"),
        "crypto.privateDecrypt": with_key(EXCHANGE, algorithm="RSA"),
        "crypto.privateEncrypt": with_key(SIGNATURE, algorithm="RSA"),
        "crypto.publicDecrypt": with_key(SIGNATURE, algorithm="RSA"),
        # Web Crypto
        f"{SUBTLE}.digest": hash_by_name(),
        f"{SUBTLE}.generateKey": web_generate,
        f"{SUBTLE}.importKey": web_import,
        f"{SUBTLE}.unwrapKey": web_unwrap,
        f"{SUBTLE}.sign": web_use(SIGNATURE, 0, 1),
        f"{SUBTLE}.verify": web_use(SIGNATURE, 0, 1),
        f"{SUBTLE}.wrapKey": web_use(EXCHANGE, 3, 2),
        **{
            f"{SUBTLE}.{name}": web_use(EXCHANGE, 0, 1)
            for name in (
                *("encrypt", "decrypt", "deriveKey", "deriveBits"),
                *("encapsulateKey", "encapsulateBits"),
                *("decapsulateKey", "decapsulateBits"),
            )
        },
        # TLS
        "tls.connect": tls(always=True),
        "tls.createServer": tls(always=True),
        "tls.createSecureContext": tls(always=True),
        "tls.TLSSocket": tls(),
        "https.createServer": tls(always=True),
        "https.Server": tls(always=True),
        "https.Agent": tls(),
        "https.request": tls(),
        "https.get": tls(),
        "http2.createSecureServer": tls(always=True),
        "http2.connect": tls(),
        **{
            f"undici.{name}": tls_inside("connect", "requestTls", "proxyTls")
            for name in ("Agent", "Client", "Pool", "BalancedPool", "ProxyAgent")
        },
        "fastify": tls_inside("https"),
        "nodemailer.createTransport": tls_inside("tls"),
        "ioredis": tls_inside("tls"),
        "ioredis.Redis": tls_inside("tls"),
        **{
            f"{package}.{name}": tls_inside("ssl")
            for package, names in (
                ("pg", ("Client", "Pool")),
                ("mysql2", ("createConnection", "createPool")),
                ("mysql2/promise", ("createConnection", "createPool")),
            )
            for name in names
        },
        "tls.DEFAULT_MIN_VERSION": tls_setting("minVersion"),
        "tls.DEFAULT_MAX_VERSION": tls_setting("maxVersion"),
        "tls.DEFAULT_CIPHERS": tls_setting("ciphers"),
        "tls.DEFAULT_ECDH_CURVE": tls_setting("ecdhCurve"),
        **{
            f"https.globalAgent.options.{name}": tls_setting(name)
            for name in TLS_SETTINGS
        },
        # Tokens
        **TOKEN_OPTIONS,
        **{f"jose.{name}": token_builder(f"jose.{name}") for name in SIGNERS},
        **{f"jose.{name}": token_builder(f"jose.{name}") for name in ENCRYPTERS},
        **{
            f"jose.{name}.setProtectedHeader": protected_header
            for name in (*SIGNERS, *ENCRYPTERS)
        },
        **{f"jose.{name}.sign": finish_token(SIGNATURE) for name in SIGNERS},
        **{f"jose.{name}.encrypt": finish_token(EXCHANGE) for name in ENCRYPTERS},
        "jose.generateKeyPair": jose_keys,
        **{
            f"jose.{name}": jose_import
            for name in ("importSPKI", "importPKCS8", "importX509", "importJWK")
        },
        "node-jose.JWK.createKey": typed_key("node-jose"),
        "node-jose.JWK.createKeyStore": result("node-jose.KeyStore"),
        "node-jose.KeyStore.generate": typed_key("node-jose"),
        "node-jose.JWS.createSign": token((0, "fields", "alg"), key=0, note=BY_KEY),
        "node-jose.JWS.createVerify": token((1, "algorithms"), note=BY_KEY),
        "node-jose.JWE.createEncrypt": token(
            (0, "fields", "alg"), purpose=EXCHANGE, note=BY_KEY
        ),
        # node-forge
        **dict.fromkeys(
            (
                *(
                    "node-forge.pki.rsa.generateKeyPair",
                    "node-forge.rsa.generateKeyPair",
                ),
                "node-forge.pki.rsa.createKeyPairGenerationState",
            ),
            forge_keys,
        ),
        **{
            f"node-forge.pki.{name}": fixed("RSA", thing="node-forge.Key")
            for name in (
                *("privateKeyFromPem", "publicKeyFromPem", "decryptRsaPrivateKey"),
                *("privateKeyFromAsn1", "publicKeyFromAsn1", "setRsaPublicKey"),
                *("rsa.setPublicKey", "rsa.setPrivateKey", "setRsaPrivateKey"),
            )
        },
        "node-forge.Key.encrypt": forge_encrypt,
        "node-forge.Key.decrypt": forge_encrypt,
        "node-forge.Key.sign": forge_sign,
        "node-forge.Key.verify": forge_sign,
        **{
            f"node-forge.{place}.{name}.create": digest_object("node-forge.md", known)
            for place in ("md", "md.algorithms")
            for name, known in HASHES.items()
        },
        **{
            f"node-forge.{name}.create": digest_object("node-forge.md", known)
            for name, known in HASHES.items()
        },
        "node-forge.hmac.create": result("node-forge.hmac"),
        "node-forge.hmac.start": mac("HMAC", 0),
        "node-forge.cipher.createCipher": cipher(),
        "node-forge.cipher.createDecipher": cipher(),
        **{
            f"node-forge.{name}.{verb}": fixed(known)
            for name, known in (("des", "DES"), ("rc2", "RC2"), ("aes", "AES"))
            for verb in (
                *("createEncryptionCipher", "createDecryptionCipher"),
                *("startEncrypting", "startDecrypting"),
            )
        },
        "node-forge.pkcs5.pbkdf2": mac("PBKDF2", 4),
        **{
            f"node-forge.{name}": built_in
            for name in ("mgf.mgf1.create", "kem.kdf1", "kem.kdf2")
        },
        "node-forge.kem.rsa.create": fixed("RSA", EXCHANGE),
        "node-forge.pkcs7.createEnvelopedData": fixed("RSA", EXCHANGE),
        "node-forge.pkcs7.createSignedData": fixed("RSA", SIGNATURE),
        "node-forge.pki.createCertificate": result("node-forge.Certificate"),
        "node-forge.pki.createCertificationRequest": result("node-forge.Certificate"),
        "node-forge.pki.certificateFromPem": loaded("node-forge"),
        "node-forge.Certificate.sign": forge_certificate,
        "node-forge.tls.createConnection": tls(always=True),
        **{
            f"node-forge.{place}.{verb}": fixed("Ed25519", SIGNATURE)
            for place in ("pki.ed25519", "ed25519")
            for verb in ("generateKeyPair", "sign", "verify", "publicKeyFromPrivateKey")
        },
        # elliptic
        "elliptic.ec": elliptic_curve,
        "elliptic.eddsa": elliptic_curve,
        **{
            f"elliptic.Key.{name}": same
            for name in (
                *("genKeyPair", "keyFromPrivate", "keyFromPublic", "keyFromSecret"),
                "keyPair",
            )
        },
        "elliptic.Key.sign": owner_for(SIGNATURE),
        "elliptic.Key.verify": owner_for(SIGNATURE),
        "elliptic.Key.derive": owner_for(EXCHANGE),
        # crypto-js
        **{f"crypto-js.{n}": fixed(a) for n, a in CRYPTO_JS_HASHES.items()},
        **{f"crypto-js/{n.lower()}": fixed(a) for n, a in CRYPTO_JS_HASHES.items()},
        **{
            f"crypto-js.algo.{n}.create": digest_object("crypto-js.Hasher", a)
            for n, a in CRYPTO_JS_HASHES.items()
        },
        **{
            f"crypto-js{part}{verb}": fixed(algorithm)
            for name, algorithm in CRYPTO_JS_CIPHERS.items()
            for part in (f".{name}", f"/{name.lower()}", f".algo.{name}")
            for verb in (".encrypt", ".decrypt", ".createEncryptor", ".createDecryptor")
        },
        **{
            name: fixed("HMAC", note=None)
            if known not in WEAK_HASHES
            else (lambda asked, known=known: asked.mac("HMAC", [known]))
            for hashed, known in CRYPTO_JS_HASHES.items()
            for name in (
                f"crypto-js.Hmac{hashed}",
                f"crypto-js/hmac-{hashed.lower()}",
            )
        },
        "crypto-js.PBKDF2": lambda asked: asked.mac(
            "PBKDF2", hashes(asked, row(asked.value(2), "hasher")[0])
        ),
        "crypto-js/pbkdf2": lambda asked: asked.mac(
            "PBKDF2", hashes(asked, row(asked.value(2), "hasher")[0])
        ),
        "crypto-js.EvpKDF": fixed("Key derivation"),
        "crypto-js/evpkdf": fixed("Key derivation"),
        # tweetnacl
        **{
            f"tweetnacl.{name}": fixed(algorithm, purpose)
            for algorithm, purpose, names in (
                (
                    "X25519",
                    EXCHANGE,
                    (
                        *("box", "box.open", "box.before", "scalarMult.base"),
                        *("box.after", "box.open.after", "box.keyPair", "scalarMult"),
                        "box.keyPair.fromSecretKey",
                    ),
                ),
                (
                    "Ed25519",
                    SIGNATURE,
                    (
                        *("sign", "sign.open", "sign.detached", "sign.keyPair"),
                        *("sign.detached.verify", "sign.keyPair.fromSeed"),
                        "sign.keyPair.fromSecretKey",
                    ),
                ),
                ("Salsa20", None, ("secretbox", "secretbox.open")),
                ("SHA-2", None, ("hash",)),
            )
            for name in names
        },
        # noble
        **{name: fixed(algorithm) for name, algorithm in NOBLE_HASH.items()},
        **{f"{name}.create": fixed(a) for name, a in NOBLE_HASH.items()},
        **{
            f"@noble/hashes/{path}": mac(algorithm, 0)
            for path, algorithm in (
                *(("hmac.hmac", "HMAC"), ("hmac.hmac.create", "HMAC")),
                *(("hkdf.hkdf", "HKDF"), ("pbkdf2.pbkdf2", "PBKDF2")),
                *(("pbkdf2.pbkdf2Async", "PBKDF2"), ("hkdf.extract", "HKDF")),
            )
        },
        "@noble/hashes/scrypt.scrypt": fixed("scrypt"),
        "@noble/hashes/scrypt.scryptAsync": fixed("scrypt"),
        **{
            f"@noble/hashes/argon2.{n}": fixed("Argon2")
            for n in ("argon2id", "argon2i")
        },
        **{
            f"@noble/ciphers/{path}": fixed(algorithm)
            for path, algorithm in (
                *((f"aes.{n}", "AES") for n in ("gcm", "gcmsiv", "aessiv", "ctr")),
                *((f"aes.{n}", "AES") for n in ("cbc", "ecb", "cfb", "aeskw")),
                *((f"webcrypto.{n}", "AES") for n in ("gcm", "ctr", "cbc")),
                *((f"chacha.{n}", "ChaCha20") for n in ("chacha20", "xchacha20")),
                ("chacha.chacha20poly1305", "ChaCha20"),
                ("chacha.xchacha20poly1305", "ChaCha20"),
                *((f"salsa.{n}", "Salsa20") for n in ("salsa20", "xsalsa20")),
                *((f"salsa.{n}", "Salsa20") for n in ("secretbox", "xsalsa20poly1305")),
            )
        },
        **noble_curves(),
        **post_quantum_calls(),
        # Hash packages
        **{name: fixed(algorithm) for name, algorithm in HASH_PACKAGES.items()},
        **{name: fixed(algorithm) for name, algorithm in HASH_JS.items()},
        "hash.js.hmac": mac("HMAC", 0),
        "sha.js": hash_by_name(),
        "create-hash": hash_by_name(),
        "create-hmac": mac("HMAC", 0),
        "object-hash": hash_by_name(1, default="SHA-1", option="algorithm"),
        "object-hash.sha1": fixed("SHA-1"),
        "object-hash.keys": fixed("SHA-1"),
        "object-hash.MD5": fixed("MD5"),
        "object-hash.keysMD5": fixed("MD5"),
        **{
            name: hash_by_name(1, default="SHA-2", option="algorithm")
            for name in ("hasha", "hasha.hash", "hasha.hashSync", "hasha.hashFile")
        },
        "Bun.CryptoHasher": lambda asked: (
            asked.mac("HMAC", hashes(asked, asked.value(0)))
            if asked.given(1)
            else hash_by_name()(asked)
        ),
        "Bun.CryptoHasher.hash": hash_by_name(),
        "Bun.MD5": fixed("MD5"),
        "Bun.MD5.hash": fixed("MD5"),
        "Bun.SHA1": fixed("SHA-1"),
        "Bun.SHA1.hash": fixed("SHA-1"),
        "Bun.password.hash": fixed("Password hashing"),
        "Bun.password.verify": fixed("Password hashing"),
        **{
            f"{package}.{verb}": fixed(algorithm)
            for package, algorithm in (
                *(("bcrypt", "bcrypt"), ("bcryptjs", "bcrypt")),
                *(("@node-rs/bcrypt", "bcrypt"), ("argon2", "Argon2")),
                ("@node-rs/argon2", "Argon2"),
            )
            for verb in ("hash", "hashSync", "compare", "compareSync", "verify")
        },
        # RSA, curves, certificates and OpenPGP
        "node-rsa": rsa_object,
        "node-rsa.Key.generateKeyPair": rsa_fill,
        "node-rsa.Key.importKey": rsa_fill,
        **{
            f"node-rsa.Key.{name}": owner_for(purpose)
            for name, purpose in (
                *(("encrypt", EXCHANGE), ("decrypt", EXCHANGE)),
                *(("sign", SIGNATURE), ("verify", SIGNATURE)),
                *(("encryptPrivate", SIGNATURE), ("decryptPublic", SIGNATURE)),
            )
        },
        "jsrsasign.KEYUTIL.generateKeypair": typed_key("jsrsasign"),
        "jsrsasign.KEYUTIL.getKey": loaded("jsrsasign"),
        "jsrsasign.KJUR.crypto.Signature": signature_object(),
        "jsrsasign.KJUR.crypto.MessageDigest": lambda asked: (
            report_all(
                asked,
                hash_names(asked, row(asked.value(0), "alg")[0]) or [Named(UNKNOWN)],
            )
            and None
        ),
        "jsrsasign.KJUR.crypto.Mac": lambda asked: asked.mac("HMAC", []) and None,
        "jsrsasign.KJUR.crypto.Util.md5": fixed("MD5"),
        "jsrsasign.KJUR.crypto.Util.sha1": fixed("SHA-1"),
        "jsrsasign.KJUR.crypto.Util.sha256": fixed("SHA-2"),
        "jsrsasign.KJUR.jws.JWS.sign": token((0,), note=BY_KEY),
        "jsrsasign.KJUR.jws.JWS.verify": token((2,), note=BY_KEY),
        "jsrsasign.KJUR.jws.JWS.verifyJWT": token((2, "alg"), note=BY_KEY),
        "jsrsasign.KJUR.asn1.x509.Certificate": signature_object(
            field="sigalg", purpose=CERTIFICATE
        ),
        "selfsigned.generate": self_signed,
        "@peculiar/x509.X509CertificateGenerator.create": web_certificate,
        "@peculiar/x509.X509CertificateGenerator.createSelfSigned": web_certificate,
        "@peculiar/x509.Pkcs10CertificateRequestGenerator.create": web_certificate,
        "openpgp.generateKey": openpgp_key,
        "ssh2.Client": lambda asked: Thing("ssh2.Client"),
        "ssh2.Client.connect": ssh(0),
        "ssh2.Server": ssh(0),
        "ssh2.utils.generateKeyPair": typed_key("ssh2"),
        "ssh2.utils.generateKeyPairSync": typed_key("ssh2"),
        "sshpk.generatePrivateKey": typed_key("sshpk"),
        "secp256k1.ecdsaSign": fixed("ECDSA", SIGNATURE, curve="secp256k1"),
        "secp256k1.ecdsaVerify": fixed("ECDSA", SIGNATURE, curve="secp256k1"),
        "secp256k1.ecdsaRecover": fixed("ECDSA", SIGNATURE, curve="secp256k1"),
        "secp256k1.ecdh": fixed("ECDH", EXCHANGE, curve="secp256k1"),
        "secp256k1.publicKeyCreate": fixed("EC", curve="secp256k1"),
    }
)

NAMES = {
    **NOBLE_HASH,
    **HASH_JS,
    **{f"crypto-js.algo.{name}": known for name, known in CRYPTO_JS_HASHES.items()},
    "md5": "MD5",
    "js-md5": "MD5",
    "sha1": "SHA-1",
}
BUILTINS = {
    **dict.fromkeys(("window", "globalThis", "self", "global"), "global"),
    **{name: name for name in ("require", "import", "Object", "Array", "Set", "Bun")},
    **{name: name for name in ("process", "String", "structuredClone")},
    **{name: name for name in ("TextEncoder", "Buffer", "Map")},
    **{name: name for name in CALLS if name.startswith("_") and name.isidentifier()},
    "crypto": "crypto",
    # Types say what a parameter is.
    "Crypto": "crypto",
    "SubtleCrypto": SUBTLE,
    # Libraries that a page loads with a script element
    "CryptoJS": "crypto-js",
    "forge": "node-forge",
    "nacl": "tweetnacl",
    "KJUR": "jsrsasign.KJUR",
    "KEYUTIL": "jsrsasign.KEYUTIL",
    "SparkMD5": "spark-md5",
}
# What a value is whose type is all that the file shows: a kind and an algorithm.
TYPES = {
    **{name: (name, None) for name in ("crypto", SUBTLE, "ssh2.Client")},
    "@nestjs/jwt.JwtService": ("@nestjs/jwt.JwtService", None),
    "crypto.KeyObject": (NODE_KEY, None),
    "crypto.Sign": ("crypto.Sign", None),
    "crypto.Verify": ("crypto.Sign", None),
    "crypto.ECDH": ("crypto.ECDH", "ECDH"),
    "crypto.DiffieHellman": ("crypto.DiffieHellman", "DH"),
    "node-rsa": ("node-rsa.Key", "RSA"),
    "elliptic.ec": ("elliptic.Key", "EC"),
    "elliptic.ec.KeyPair": ("elliptic.Key", "EC"),
    "elliptic.eddsa": ("elliptic.Key", "EdDSA"),
    "node-forge.pki.Certificate": ("node-forge.Certificate", None),
    **{
        f"node-forge.pki.{name}": ("node-forge.Key", "RSA")
        for name in ("PrivateKey", "PublicKey", "rsa.PrivateKey", "rsa.PublicKey")
    },
}
MODULES = {
    "crypto-browserify": "crypto",
    "isomorphic-webcrypto": "crypto",
    "@peculiar/webcrypto": "webcrypto package",
    "jose-node-cjs-runtime": "jose",
    "jose-browser-runtime": "jose",
    "crypto-es": "crypto-js",
    "crypto-js/index": "crypto-js",
    "crypto-js/crypto-js": "crypto-js",
    "tweetnacl/nacl-fast": "tweetnacl",
    "node-forge/lib/index": "node-forge",
    "@openpgp/web-stream-tools": "openpgp web-stream-tools",
    "bcrypt-ts": "bcryptjs",
    **dict.fromkeys(
        (
            *("libsodium-wrappers-sumo", "libsodium", "libsodium-sumo"),
            *("sodium-native", "sodium-universal", "sodium-javascript"),
            "react-native-libsodium",
        ),
        "libsodium-wrappers",
    ),
}
LIBRARIES = (
    *("crypto", "jose", "jsonwebtoken", "node-forge", "elliptic", "crypto-js"),
    *("tweetnacl", "libsodium-wrappers", "node-rsa", "jsrsasign", "openpgp"),
    *("@noble/hashes", "@noble/curves", "@noble/ciphers", "@noble/post-quantum"),
    *("@noble/secp256k1", "@noble/ed25519", "secp256k1", "node-jose", "jws", "jwa"),
    *("fast-jwt", "express-jwt", "koa-jwt", "passport-jwt", "jwt-simple"),
    *("@nestjs/jwt", "@fastify/jwt", "md5", "sha1", "js-md5", "js-sha1", "md5.js"),
    *("blueimp-md5", "spark-md5", "ts-md5", "sha.js", "hash.js", "create-hash"),
    *("object-hash", "hasha", "hash-wasm", "selfsigned", "@peculiar/x509", "pkijs"),
    *("ssh2", "sshpk", "bcrypt", "bcryptjs", "argon2", "mlkem", "crystals-kyber-js"),
    *("ursa", "keypair", "eccrypto", "webcrypto package", "create-ecdh", "asn1.js"),
    *("diffie-hellman", "browserify-sign", "public-encrypt", "browserify-aes"),
    *("jwks-rsa", "acme-client", "openid-client", "samlify", "xml-crypto", "sjcl"),
    # These encrypt a whole database. The code chooses the cipher, or leaves a default.
    *("better-sqlite3-multiple-ciphers", "better-sqlite3-sqlcipher", "sqlcipher"),
    *("@journeyapps/sqlcipher", "@signalapp/sqlcipher", "cordova-sqlcipher-adapter"),
    *("react-native-sqlcipher", "react-native-sqlcipher-2"),
    "react-native-sqlcipher-storage",
)
EXPORT = re.compile(r"\.default(?=\.|$)")


class JavaScriptRules(Rules):
    """Rules with the ways a module can be named in an import."""

    def proper(self, name):
        name = name.removeprefix("node:").removeprefix("npm:")
        if ".default" in name:
            name = EXPORT.sub("", name)
        path = name.rfind("/") + 1
        file, dot, rest = name[path:].partition(".")
        if path and rest.partition(".")[0] in ("js", "mjs", "cjs", "ts"):
            _, dot, rest = rest.partition(".")
        module_ = name[:path] + file
        if module_ == "global":
            # window.crypto is the same as crypto.
            head, dot, tail = rest.partition(".")
            known = BUILTINS.get(head)
            return known + dot + tail if known else name[:200]
        if module_.startswith("jose/"):
            module_ = "jose"
        if module_ == "crypto" and rest.partition(".")[0] == "webcrypto":
            _, dot, rest = rest.partition(".")
        return MODULES.get(module_, module_) + dot + rest


RULES = JavaScriptRules(
    calls=CALLS,
    names=NAMES,
    grows={
        "push": (0, False, False),
        "unshift": (0, True, False),
        "splice": (2, True, False),
    },
    bare={
        name: Named(algorithm)
        for name, algorithm in {**HASH_PACKAGES, **NOBLE_HASH}.items()
    }
    | {f"crypto-js.{name}": Named(known) for name, known in CRYPTO_JS_HASHES.items()},
    libraries=LIBRARIES,
    builtins=BUILTINS,
    methods={**dict.fromkeys(LOOPS, hand_over), "register": register},
    types=TYPES,
    own=("this",),
    constructors=("constructor",),
    fluent=(
        *("crypto.Sign", "crypto.Hash", "ssh2.Client"),
        *(f"jose.{name}" for name in SIGNERS + ENCRYPTERS),
    ),
    assigns_outward=True,
)
