"""Work out what a list of ciphers, groups or algorithms in a setting allows.

Lists can add, remove, forbid and reorder. What a list removes is not a finding. Words
such as HIGH and DEFAULT depend on a version that the file does not name. They are
reported as such and never turned into algorithms.
"""

import re
from fnmatch import fnmatchcase
from typing import NamedTuple

from . import crypto_catalog as catalog
from .crypto_catalog import EXCHANGE, SIGNATURE, UNKNOWN, Named

MAX_WORDS = 1000
VARIABLE = "The value comes from outside this file."
ADDED = "Added to the defaults of a version that the file does not name."
UNLISTED = "The setting names nothing that BlackScope knows."
FALLBACK = (
    "It may be a fallback for older clients beside the hybrid in the same list. Keep"
    " the hybrid first and remove this one when the clients allow it."
)
BOTH = "The same list also allows RSA signatures."
OLD_HASH = "Not a finding, but new designs use HMAC with SHA-2."
# Text that a template, a shell or a deployment tool replaces later.
OUTSIDE = re.compile(
    r"\$|\{\{|\{%|<%|(?<![\w.])@\w+@(?![\w.])|(?<!\w)%\w+%|__[A-Z]\w*__"
)


class Listed(NamedTuple):
    """What a list names, whether a default adds to it, and whether all was read."""

    found: list
    default: bool = False
    complete: bool = True


def unknown(purpose, note):
    return Listed([Named(UNKNOWN, purpose, {}, note)])


def _modern(named):
    return catalog.ALGORITHMS[named.algorithm][0] == (catalog.POST_QUANTUM,)


def _outdated(named):
    return catalog.OUTDATED in catalog.classify(named.algorithm, named.parameters)


def _noted(found, note):
    return [named._replace(note=named.note or note) for named in found]


def together(found):
    """One entry for each algorithm. A classical one beside a hybrid says so."""
    merged = catalog.distinct(found)
    if not any(map(_modern, merged)):
        return merged
    return [
        n if _modern(n) or _outdated(n) else n._replace(note=n.note or FALLBACK)
        for n in merged
    ]


# --- TLS groups ---------------------------------------------------------------------

BINARY_CURVE = re.compile(r"(?i)sect[0-9]{3}[kr][12]|[KB]-[0-9]{3}")


def _group(text):
    if BINARY_CURVE.fullmatch(text):
        return Named("ECDH", EXCHANGE)
    return catalog.group(text)


def groups(text):
    """A list of TLS groups in the form of SSL_CTX_set1_groups_list(3)."""
    if OUTSIDE.search(text):
        return unknown(EXCHANGE, VARIABLE)
    names, default = {}, False
    words = [word for word in re.split(r"[:/,\s]+", text) if word]
    for word in words[:MAX_WORDS]:
        name = word.lstrip("*?-")
        marks = word[: len(word) - len(name)]
        if name.upper() in ("DEFAULT", "AUTO"):
            default = True
        elif len(name) <= 80 and (named := _group(name)):
            key = named.algorithm, *named.parameters.values()
            if "-" in marks:
                names.pop(key, None)
            else:
                names[key] = named
    if not names and words and not default:
        return unknown(EXCHANGE, UNLISTED)
    found = together(list(names.values()))
    return Listed(found, default, len(words) <= MAX_WORDS)


# --- TLS cipher lists ---------------------------------------------------------------

EXCHANGES = {
    "RSA": "RSA",
    "RSAPSK": "RSA",
    "DHE": "DH",
    "DH": "DH",
    "DHEPSK": "DH",
    "ECDHE": "ECDH",
    "ECDH": "ECDH",
    "ECDHEPSK": "ECDH",
}
SIGNERS = {"RSA": "RSA", "DSS": "DSA", "ECDSA": "ECDSA"}
NOTHING = frozenset()
_WEAK = ("RC4", "3DES", "DES", "RC2", "IDEA")


def _alias(kx=(), au=(), enc=(), mac=(), level=()):
    given = {"kx": kx, "au": au, "enc": enc, "mac": mac, "level": level}
    return {name: frozenset(values) for name, values in given.items() if values}


def _block(family, *modes):
    """The words for one block cipher: AES, AES128, AES256, AESGCM and so on."""
    names = [(size, mode) for size in ("128", "256") for mode in modes]
    given = {family: names}
    for size in ("128", "256"):
        given[family + size] = [name for name in names if name[0] == size]
    for mode in modes[1:]:
        given[family + mode] = [name for name in names if name[1].startswith(mode)]
    return {
        word: _alias(enc=[f"{family}{size}{mode}" for size, mode in values])
        for word, values in given.items()
    }


_SIGNED = ("RSA", "DSS", "ECDSA", "PSK", "SRP")
# openssl-ciphers(1), section "CIPHER STRINGS".
ALIASES = {
    "KRSA": _alias(kx=("RSA",), au=("RSA",)),
    "RSA": _alias(kx=("RSA",), au=("RSA",)),
    **dict.fromkeys(("KDHE", "KEDH"), _alias(kx=("DHE",))),
    "DH": _alias(kx=("DHE",)),
    **dict.fromkeys(("DHE", "EDH"), _alias(kx=("DHE",), au=_SIGNED)),
    "ADH": _alias(kx=("DHE",), au=("NULL",)),
    **dict.fromkeys(("KDHR", "KDHD", "KDH"), _alias(kx=("DH",))),
    **dict.fromkeys(("KEECDH", "KECDHE"), _alias(kx=("ECDHE",))),
    "ECDH": _alias(kx=("ECDHE",)),
    **dict.fromkeys(("ECDHE", "EECDH"), _alias(kx=("ECDHE",), au=_SIGNED)),
    "AECDH": _alias(kx=("ECDHE",), au=("NULL",)),
    **dict.fromkeys(("KECDHR", "KECDH"), _alias(kx=("ECDH",))),
    "ANULL": _alias(au=("NULL",)),
    "ARSA": _alias(au=("RSA",)),
    **dict.fromkeys(("ADSS", "DSS"), _alias(au=("DSS",))),
    **dict.fromkeys(("AECDSA", "ECDSA"), _alias(au=("ECDSA",))),
    "APSK": _alias(au=("PSK",)),
    "PSK": _alias(kx=("PSK", "RSAPSK", "DHEPSK", "ECDHEPSK")),
    "KPSK": _alias(kx=("PSK",)),
    "KRSAPSK": _alias(kx=("RSAPSK",), au=("RSA",)),
    "KDHEPSK": _alias(kx=("DHEPSK",)),
    "KECDHEPSK": _alias(kx=("ECDHEPSK",)),
    **dict.fromkeys(("SRP", "KSRP"), _alias(kx=("SRP",))),
    "ASRP": _alias(au=("SRP",)),
    **dict.fromkeys(("ENULL", "NULL"), _alias(enc=("NULL",))),
    **{
        name: _alias(enc=(name,))
        for name in ("3DES", "DES", "RC4", "RC2", "IDEA", "SEED", "CHACHA20")
    },
    **_block("AES", "CBC", "GCM", "CCM", "CCM8"),
    **_block("CAMELLIA", "CBC", "GCM"),
    **_block("ARIA", "CBC", "GCM"),
    "MD5": _alias(mac=("MD5",)),
    **dict.fromkeys(("SHA", "SHA1"), _alias(mac=("SHA",))),
    "SHA256": _alias(mac=("SHA256",)),
    "SHA384": _alias(mac=("SHA384",)),
    "HIGH": _alias(level=("HIGH",)),
    "MEDIUM": _alias(level=("MEDIUM",)),
    "LOW": _alias(enc=("DES",), level=("LOW",)),
    **dict.fromkeys(
        ("EXP", "EXPORT", "EXPORT40", "EXPORT56"),
        _alias(enc=("RC4", "RC2", "DES"), level=("EXP",)),
    ),
    **dict.fromkeys(
        ("ALL", "TLSV1.2", "TLSV1", "TLSV1.0", "SSLV3", "SSLV2", "FIPS", "CBC"), {}
    ),
}
# These words select more than the table can say, so removing one is not followed.
UNFOLLOWED = {"ALL", "TLSV1.2", "TLSV1", "TLSV1.0", "SSLV3", "SSLV2", "FIPS", "CBC"}
LEVELS = {
    "RC4": ("MEDIUM",),
    "RC2": ("MEDIUM",),
    "IDEA": ("MEDIUM",),
    "SEED": ("MEDIUM",),
    # Which of the two depends on the version of OpenSSL.
    "3DES": ("MEDIUM", "HIGH"),
    "DES": ("LOW",),
    "NULL": ("NONE",),
}
BULK = re.compile(
    r"(?P<TDES>3DES|DES-CBC3)|(?P<DES>DES-?CBC|DES40|DES)|(?P<RC4>RC4)|(?P<RC2>RC2)|"
    r"(?P<IDEA>IDEA)|(?P<SEED>SEED)|(?P<AES>AES)|(?P<CHACHA20>CHACHA20)|"
    r"(?P<CAMELLIA>CAMELLIA)|(?P<ARIA>ARIA)|(?P<SM4>SM4)|(?P<NULL>NULL)"
)
SUITE = re.compile(
    r"(?:TLS-|SSL-)?(?P<export>EXP(?:1024)?-)?"
    r"(?P<kx>ECDHE-PSK|DHE-PSK|RSA-PSK|PSK|SRP|AECDH|ADH|DH-ANON|ECDH-ANON|KRB5|"
    r"(?:ECDHE|EECDH|ECDH|DHE|EDH|DH)-(?:RSA|ECDSA|DSS)|RSA)?-?(?:EXPORT-)?(?:WITH-)?"
    r"(?P<rest>(?:(?:3?DES|RC[24]|IDEA|SEED|AES|CHACHA20|CAMELLIA|ARIA|SM4|NULL)"
    r"[A-Z0-9-]{0,40}))"
)
_NO_SIGNATURE = {
    "ECDHE-PSK": ("ECDHEPSK", "PSK"),
    "DHE-PSK": ("DHEPSK", "PSK"),
    "RSA-PSK": ("RSAPSK", "RSA"),
    "PSK": ("PSK", "PSK"),
    "SRP": ("SRP", "SRP"),
    "AECDH": ("ECDHE", "NULL"),
    "ECDH-ANON": ("ECDHE", "NULL"),
    "ADH": ("DHE", "NULL"),
    "DH-ANON": ("DHE", "NULL"),
    "KRB5": ("KRB5", "KRB5"),
}


def _suite(name):
    """The parts of one named suite, or None. TLS 1.3 names have no key exchange."""
    match = SUITE.fullmatch(name)
    if match is None:
        return None
    words = match["rest"].split("-")
    if name.startswith("TLS-") and "WITH" not in name:
        kx, au = "ANY", "ANY"
    elif match["kx"] in _NO_SIGNATURE:
        kx, au = _NO_SIGNATURE[match["kx"]]
    elif match["kx"] and "-" in match["kx"]:
        kx, au = match["kx"].split("-")
        kx = {"EECDH": "ECDHE", "EDH": "DHE"}.get(kx, kx)
    else:
        kx, au = "RSA", "RSA"
    enc = BULK.match(match["rest"]).lastgroup.replace("TDES", "3DES")
    if enc in ("AES", "CAMELLIA", "ARIA"):
        size = "256" if "256" in words[0] + words[min(1, len(words) - 1)] else "128"
        mode = re.search("GCM|CCM-?8|CCM", match["rest"])
        enc += size + (mode[0].replace("-", "") if mode else "CBC")
    level = ("EXP",) if match["export"] else LEVELS.get(enc, ("HIGH",))
    return _alias((kx,), (au,), (enc,), (words[-1].replace("SHA1", "SHA"),), level)


def _facts(word):
    """What a word of a cipher list stands for: allowed values for each part."""
    name = word.upper().replace("_", "-")
    if len(name) > 100:
        return None
    if name in ALIASES:
        return ALIASES[name]
    if "+" in name:
        facts = {}
        for part in name.split("+"):
            if part not in ALIASES:
                return None
            for key, values in ALIASES[part].items():
                facts[key] = facts.get(key, values) & values
        return facts
    return _suite(name)


def _covers(ban, facts):
    return all(key in facts and facts[key] <= values for key, values in ban.items())


def ciphers(text):
    """An OpenSSL cipher list, as openssl-ciphers(1) describes it."""
    if OUTSIDE.search(text):
        return unknown(EXCHANGE, VARIABLE)
    words = [w for w in re.split(r"[:,;\s]+", text.replace("@", ":@")) if w]
    kept, bans, default, known = {}, {}, False, False
    for word in words[:MAX_WORDS]:
        mark = word[0] if word[0] in "!-+@" else ""
        name = word[len(mark) :].upper()
        if mark in ("+", "@") and mark:
            # Both only change the order, or the security level.
            continue
        if name.startswith(("DEFAULT", "PROFILE=", "COMPLEMENTOF", "SUITEB")):
            default |= not mark
            continue
        facts = _facts(name)
        if facts is None:
            continue
        known = True
        if not mark:
            if not any(_covers(ban, facts) for ban in bans.values()):
                kept[frozenset(facts.items())] = facts
        elif not UNFOLLOWED & set(name.split("+")):
            kept = {key: old for key, old in kept.items() if not _covers(facts, old)}
            if mark == "!":
                bans[frozenset(facts.items())] = facts
    if words and not known and not default:
        return unknown(EXCHANGE, UNLISTED)
    # A word that names no key exchange, such as HIGH, leaves it to the version.
    default |= any("kx" not in facts for facts in kept.values())
    return Listed(
        _allowed(kept.values(), bans.values()), default, len(words) <= MAX_WORDS
    )


def _allowed(kept, bans):
    banned = {}
    for ban in bans:
        if len(ban) == 1:
            ((key, values),) = ban.items()
            banned[key] = banned.get(key, frozenset()) | values
    ways, signers, bulk = set(), set(), set()
    for facts in kept:
        if facts.get("enc") == {"NULL"}:
            continue
        ways |= facts.get("kx", NOTHING) - banned.get("kx", NOTHING)
        # DHE on its own does not say who signs. ECDHE-RSA and aRSA do.
        if len(facts.get("au", ())) == 1 and facts.get("kx") != {"RSA"}:
            signers |= facts["au"] - banned.get("au", NOTHING)
        bulk |= facts.get("enc", NOTHING) - banned.get("enc", NOTHING)
    found = [Named(name, EXCHANGE) for way in ways if (name := EXCHANGES.get(way))]
    signed = [Named(name, SIGNATURE) for au in signers if (name := SIGNERS.get(au))]
    if {"RSA"} == {n.algorithm for n in found} & {n.algorithm for n in signed}:
        found = [n._replace(note=BOTH) if n.algorithm == "RSA" else n for n in found]
    found = catalog.distinct([*found, *signed])
    names = {name if name in _WEAK else catalog.cipher(name) for name in bulk}
    found += [Named(name, EXCHANGE) for name in names if name]
    return sorted(found, key=lambda named: named.algorithm)


def modern_ciphers(text):
    """The cipher suites of TLS 1.3, which say nothing about the key exchange."""
    if OUTSIDE.search(text):
        return Listed([])
    found = [_suite(w.upper().replace("_", "-")) for w in text.split(":")[:MAX_WORDS]]
    names = [catalog.cipher(name) for facts in found if facts for name in facts["enc"]]
    return Listed(catalog.distinct([Named(n, EXCHANGE) for n in names if n]))


# --- TLS signature algorithms -------------------------------------------------------

SCHEME = re.compile(
    r"(?:rsa_pkcs1|rsa_pss_rsae|rsa_pss_pss|(?P<ec>ecdsa)(?:_[a-z0-9]+)??)_"
    r"(?P<hash>md5|sha1|sha(?:224|256|384|512))"
)


def _scheme(text):
    if match := SCHEME.fullmatch(text.casefold()):
        name = "ECDSA" if match["ec"] else "RSA"
        return Named(name, SIGNATURE, {"signature_hash": catalog.digest(match["hash"])})
    return catalog.signature(text.replace("+", "-"))


def signatures(text):
    """The signature algorithms of SSL_CONF_cmd(3)."""
    if OUTSIDE.search(text):
        return unknown(SIGNATURE, VARIABLE)
    words = [w.lstrip("?") for w in re.split(r"[:,\s]+", text) if w][:MAX_WORDS]
    found = [named for w in words if len(w) <= 80 and (named := _scheme(w))]
    if not found and words:
        return unknown(SIGNATURE, UNLISTED)
    return Listed(together(found))


# --- OpenSSH ------------------------------------------------------------------------

_DH_BITS = {"1": 1024, "14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192}
SSH_KEYS = (
    *("ssh-rsa", "rsa-sha2-256", "rsa-sha2-512", "ssh-dss", "ssh-ed25519"),
    *("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"),
    *("sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"),
    *("sk-ecdsa-sha2-nistp384@openssh.com", "ssh-ed448"),
    *("ssh-mldsa44-ed25519", "ssh-mldsa87-p384"),
    *("ssh-rsa-cert-v01@openssh.com", "ssh-dss-cert-v01@openssh.com"),
    *("rsa-sha2-256-cert-v01@openssh.com", "rsa-sha2-512-cert-v01@openssh.com"),
    *("ssh-ed25519-cert-v01@openssh.com", "ssh-mldsa44-ed25519-cert"),
    *("ecdsa-sha2-nistp256-cert-v01@openssh.com", "ssh-mldsa87-p384-cert"),
    *("ecdsa-sha2-nistp384-cert-v01@openssh.com",),
    *("ecdsa-sha2-nistp521-cert-v01@openssh.com",),
)
SSH_EXCHANGES = (
    *("curve25519-sha256", "curve25519-sha256@libssh.org", "curve448-sha512"),
    *(f"diffie-hellman-group{n}-sha512" for n in (15, 16, 17, 18)),
    *("diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"),
    *("diffie-hellman-group14-sha256", "diffie-hellman-group-exchange-sha1"),
    *("diffie-hellman-group-exchange-sha256", "ecdh-sha2-nistp256"),
    *("ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "mlkem768x25519-sha256"),
    *("mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"),
    *("sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"),
)
SSH_CIPHERS = (
    *("3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "aes128-ctr"),
    *("aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"),
    *("chacha20-poly1305@openssh.com", "arcfour", "arcfour128", "arcfour256"),
    *("blowfish-cbc", "cast128-cbc"),
)
DIFFIE_HELLMAN = re.compile(
    r"(?:diffie-hellman-|gss-)(?:group([0-9]{1,2})|group-exchange|gex)-(sha[0-9]+)-?"
)


def ssh_exchange(text):
    """The algorithms of one SSH key exchange method. IANA lists the names."""
    name = text.casefold().partition("@")[0]
    if match := DIFFIE_HELLMAN.fullmatch(name):
        bits = _DH_BITS.get(match[1])
        found = [Named("DH", EXCHANGE, {"key_bits": bits} if bits else {})]
    elif match := re.fullmatch(r"rsa(1024|2048)-(sha[0-9]+)", name):
        found = [Named("RSA", EXCHANGE, {"key_bits": int(match[1])})]
    else:
        base = re.sub(r"^gss-|-sha[0-9]+(?:-.*)?$", "", name)
        if base in ("curve25519", "curve448"):
            return [Named({"curve25519": "X25519"}.get(base, "X448"), EXCHANGE)]
        if match := re.match(r"(?:ecdh-sha2-|gss-)(nistp[0-9]{3})", name):
            return [Named("ECDH", EXCHANGE, {"curve": catalog.curve(match[1])})]
        if base == "sntrup761x25519":
            return [Named(base, EXCHANGE, {}, catalog.NOT_NIST)]
        if name.startswith(("ecdh-sha2-", "ecmqv-sha2")):
            return [Named("ECDH", EXCHANGE)]
        named = catalog.post_quantum(base)
        return [named] if named and named.purpose == EXCHANGE else []
    if match[2] == "sha1":
        found.append(Named("SHA-1", EXCHANGE))
    return found


def _ssh_key(text):
    from .crypto_settings_keys import ssh_name

    named = ssh_name(text)
    return [named] if named else []


def _ssh_cipher(text):
    name = catalog.cipher(text.partition("@")[0])
    return [Named(name, EXCHANGE)] if name else []


def _ssh_mac(text):
    if not text.startswith("hmac-"):
        return []
    old = text.startswith(("hmac-md5", "hmac-sha1", "hmac-ripemd"))
    return [Named("HMAC", None, {}, OLD_HASH if old else None)]


# kind of list: (how to read a name, purpose, names a pattern can match)
SSH = {
    "exchange": (ssh_exchange, EXCHANGE, SSH_EXCHANGES),
    "key": (_ssh_key, SIGNATURE, SSH_KEYS),
    "cipher": (_ssh_cipher, EXCHANGE, SSH_CIPHERS),
    "mac": (_ssh_mac, None, ()),
}


def ssh_list(kind, text):
    """A list of OpenSSH. A mark at the start changes the default list instead."""
    read, purpose, all_names = SSH[kind]
    if OUTSIDE.search(text):
        return unknown(purpose, VARIABLE)
    mark = text[0] if text[:1] in ("+", "-", "^") else ""
    if mark == "-":
        return Listed([], True)
    names, words = [], text[len(mark) :].split(",")
    for word in words[:MAX_WORDS]:
        if len(word) > 100:
            continue
        if "*" in word or "?" in word:
            names += [name for name in all_names if fnmatchcase(name, word)]
        elif not word.startswith("!"):
            names.append(word)
    found = [named for name in dict.fromkeys(names) for named in read(name)]
    if not found and text and kind != "mac":
        return unknown(purpose, UNLISTED)
    found = together(found)
    complete = len(words) <= MAX_WORDS
    return Listed(_noted(found, ADDED) if mark else found, bool(mark), complete)
