"""Name the algorithm of certificates and keys in PEM, DER and OpenSSH files.

Only algorithm identifiers, sizes, dates and three certificate extensions are read. A
large number is reduced to its length at once. Names, serial numbers and key material
are never kept, and a private key is described by its algorithm only.
"""

import base64
import binascii
import re

from . import crypto_catalog as catalog
from .crypto_analysis import BROKEN, KEY_STORE, UNSUPPORTED, Analysis, Use
from .crypto_catalog import CERTIFICATE, EXCHANGE, SIGNATURE, UNKNOWN, Named

LANGUAGE = "certificate"
MAX_BLOCKS = 5000
MAX_PARTS = 2000
MAX_BUNDLE = 10_000
# A certificate that lasts longer than this must hold for many years.
MANY_YEARS = 5
SEQUENCE, INTEGER, BITS, OCTETS, OBJECT = 0x30, 0x02, 0x03, 0x04, 0x06
FIRST = 0xA0
LOCKED = "The key is encrypted, so its algorithm cannot be seen."
UNREAD = "The content could not be read, so the algorithm is not known."
UNNAMED = "The file names an algorithm that BlackScope does not know."
OTHER_SIGNER = "The key is post-quantum, but a classical key signed the certificate."
MODERN_SIGNER = "A post-quantum key signed the certificate, but its own key is not."
LASTING = "The certificate is valid for more than five years."
OPENPGP = "BlackScope does not read OpenPGP keys, so the algorithm is not known."

_RSA = "1.2.840.113549.1.1"
_NIST = "2.16.840.1.101.3.4"
_PKIX = "1.3.6.1.5.5.7.6"
_LMS = "1.2.840.113549.1.9.16.3.17"
SLH_DSA = [
    f"SLH-DSA-{family}-{size}"
    for family in ("SHA2", "SHAKE")
    for size in ("128s", "128f", "192s", "192f", "256s", "256f")
]
# RFC 9881, 9909, 9935, 9708, 9802 and 10073, and the NIST register of objects.
MODERN = {
    **{
        f"{_NIST}.4.{n}": Named("ML-KEM", EXCHANGE, {"set": f"ML-KEM-{size}"})
        for n, size in ((1, 512), (2, 768), (3, 1024))
    },
    **{
        f"{_NIST}.3.{n}": Named("ML-DSA", SIGNATURE, {"set": f"ML-DSA-{size}"})
        for n, size in ((17, 44), (18, 65), (19, 87), (32, 44), (33, 65), (34, 87))
    },
    **{
        f"{_NIST}.3.{first + n}": Named("SLH-DSA", SIGNATURE, {"set": name})
        for first in (20, 35)
        for n, name in enumerate(SLH_DSA)
    },
    _LMS: Named("LMS", SIGNATURE),
    f"{_PKIX}.34": Named("XMSS", SIGNATURE),
    f"{_PKIX}.35": Named("XMSS", SIGNATURE),
    **{f"{_PKIX}.{n}": Named("ML-DSA hybrid", SIGNATURE) for n in range(37, 55)},
}
KEYS = {
    f"{_RSA}.1": Named("RSA"),
    f"{_RSA}.7": Named("RSA", EXCHANGE),
    f"{_RSA}.10": Named("RSA", SIGNATURE),
    "1.2.840.10040.4.1": Named("DSA", SIGNATURE),
    "1.2.840.113549.1.3.1": Named("DH", EXCHANGE),
    "1.2.840.10046.2.1": Named("DH", EXCHANGE),
    "1.2.840.10045.2.1": Named("EC"),
    "1.3.132.1.12": Named("ECDH", EXCHANGE),
    "1.3.101.110": Named("X25519", EXCHANGE),
    "1.3.101.111": Named("X448", EXCHANGE),
    "1.3.101.112": Named("Ed25519", SIGNATURE),
    "1.3.101.113": Named("Ed448", SIGNATURE),
    **MODERN,
}
PSS = f"{_RSA}.10"
SIGNERS = {
    f"{_RSA}.2": ("RSA", "MD2"),
    f"{_RSA}.3": ("RSA", "MD4"),
    f"{_RSA}.4": ("RSA", "MD5"),
    f"{_RSA}.5": ("RSA", "SHA-1"),
    "1.3.14.3.2.29": ("RSA", "SHA-1"),
    PSS: ("RSA", None),
    **{f"{_RSA}.{n}": ("RSA", "SHA-2") for n in range(11, 17)},
    **{f"{_NIST}.3.{n}": ("RSA", "SHA-3") for n in range(13, 17)},
    "1.2.840.10040.4.3": ("DSA", "SHA-1"),
    "1.3.14.3.2.27": ("DSA", "SHA-1"),
    **{f"{_NIST}.3.{n}": ("DSA", "SHA-2") for n in range(1, 5)},
    **{f"{_NIST}.3.{n}": ("DSA", "SHA-3") for n in range(5, 9)},
    "1.2.840.10045.4.1": ("ECDSA", "SHA-1"),
    **{f"1.2.840.10045.4.3.{n}": ("ECDSA", "SHA-2") for n in range(1, 5)},
    **{f"{_NIST}.3.{n}": ("ECDSA", "SHA-3") for n in range(9, 13)},
    "1.3.101.112": ("Ed25519", None),
    "1.3.101.113": ("Ed448", None),
}
HASHES = {
    "1.2.840.113549.2.5": "MD5",
    "1.3.14.3.2.26": "SHA-1",
    **{f"{_NIST}.2.{n}": "SHA-2" for n in range(1, 7)},
    **{f"{_NIST}.2.{n}": "SHA-3" for n in range(7, 13)},
}
CURVES = {
    "1.2.840.10045.3.1.1": "P-192",
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.33": "P-224",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1",
    "1.3.132.0.32": "secp224k1",
    "1.3.132.0.31": "secp192k1",
    **dict.fromkeys(("1.3.132.0.8", "1.3.132.0.9", "1.3.132.0.30"), "secp160r1"),
    "1.3.36.3.3.2.8.1.1.7": "brainpoolP256r1",
    "1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
    "1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
    "1.2.156.10197.1.301": "SM2",
}
BASIC_CONSTRAINTS, KEY_USAGE, EXTENDED_USAGE = "2.5.29.19", "2.5.29.15", "2.5.29.37"
CODE_SIGNING = "1.3.6.1.5.5.7.3.3"
SIGNED_DATA = "1.2.840.113549.1.7.2"


class Unreadable(ValueError):
    """The bytes are not the structure they claim to be."""


def _check(condition):
    if not condition:
        raise Unreadable


def element(data, start=0, end=None):
    """The tag, start, and first and last position of the content of one element."""
    end = len(data) if end is None else end
    _check(start + 2 <= end)
    tag, size, first = data[start], data[start + 1], start + 2
    if size & 0x80:
        count = size & 0x7F
        _check(1 <= count <= 4 and first + count <= end)
        size = int.from_bytes(data[first : first + count])
        first += count
    _check(first + size <= end)
    return tag, start, first, first + size


def children(data, part, limit=MAX_PARTS):
    _, _, start, end = part
    found = []
    while start < end and len(found) < limit:
        found.append(element(data, start, end))
        start = found[-1][3]
    _check(start == end)
    return found


def sequence(data, part=None):
    part = part or element(data)
    _check(part[0] == SEQUENCE)
    return children(data, part)


def identifier(data, part):
    tag, _, first, last = part
    _check(tag == OBJECT and 0 < last - first <= 40 and not data[last - 1] & 0x80)
    numbers, value = [], 0
    for byte in data[first:last]:
        value = value << 7 | byte & 0x7F
        if not byte & 0x80:
            numbers.append(value)
            value = 0
    root = min(numbers[0] // 40, 2)
    return ".".join(map(str, (root, numbers[0] - 40 * root, *numbers[1:])))


def length(data, part):
    """The size of a whole number in bits. The number itself is dropped."""
    tag, _, first, last = part
    _check(tag == INTEGER and last > first and not data[first] & 0x80)
    return int.from_bytes(data[first:last]).bit_length()


def algorithm(data, part):
    """An algorithm identifier: the object, and its parameters if there are any."""
    parts = sequence(data, part)
    _check(parts)
    return identifier(data, parts[0]), parts[1] if len(parts) > 1 else None


def _curve(data, part):
    known = CURVES.get(identifier(data, part)) if part and part[0] == OBJECT else None
    return {"curve": known} if known else {}


def described(data, part, key):
    """Name a key by its algorithm identifier and the wrapped key."""
    name, parameters = algorithm(data, part)
    named = KEYS.get(name)
    if named is None:
        return Named(UNKNOWN, note=UNNAMED)
    more = {}
    if named.algorithm in ("EC", "ECDH"):
        more = _curve(data, parameters)
    elif named.algorithm in ("DSA", "DH") and parameters and parameters[0] == SEQUENCE:
        more = {"key_bits": length(data, sequence(data, parameters)[0])}
    elif named.algorithm == "RSA":
        more = {"key_bits": _modulus(data, key)}
    return named._replace(parameters=named.parameters | more)


def _modulus(data, key):
    """The size of an RSA key inside its public or private wrapper."""
    tag, _, first, last = key
    parts = sequence(data, element(data, first + (tag == BITS), last))
    # The private form starts with a version number, which is 0 or 1.
    sizes = [length(data, part) for part in parts[:2]]
    _check(len(sizes) == 2)
    return max(sizes)


def public_key(data, part=None):
    parts = sequence(data, part)
    _check(len(parts) == 2 and parts[1][0] == BITS)
    return described(data, parts[0], parts[1])


def private_key(data):
    parts = sequence(data)
    _check(len(parts) >= 3 and parts[0][0] == INTEGER and parts[2][0] == OCTETS)
    return described(data, parts[1], parts[2])


def _encrypted(data):
    parts = sequence(data)
    _check(len(parts) == 2 and parts[1][0] == OCTETS)
    algorithm(data, parts[0])
    return Named(UNKNOWN, note=LOCKED)


def _signer(data, part):
    """Which kind of key signed, and with which hash function."""
    name, parameters = algorithm(data, part)
    if name in MODERN:
        return name, None
    signer, hashed = SIGNERS.get(name, (None, None))
    if name == PSS:
        # RFC 4055: SHA-1 is the hash function if none is named.
        hashed = "SHA-1"
        for field in sequence(data, parameters) if parameters else ():
            if field[0] == FIRST:
                inner = algorithm(data, element(data, *field[2:]))[0]
                hashed = HASHES.get(inner)
    return signer, hashed


def _signed(data, named, part, usage=None):
    """A certificate holds two algorithms: its own key and what signed it."""
    signer, hashed = _signer(data, part)
    key, note = named.algorithm, named.note
    parameters = dict(named.parameters)
    modern = catalog.ALGORITHMS[key][0] == (catalog.POST_QUANTUM,)
    if key == "EC":
        key = "ECDH" if usage == EXCHANGE else "ECDSA"
    if modern and signer and signer not in MODERN:
        # The certificate is only as strong as the classical signature on it.
        key, parameters, note = signer, {}, OTHER_SIGNER
    elif not modern and signer in MODERN:
        note = MODERN_SIGNER
    if hashed:
        parameters["signature_hash"] = hashed
    return Named(key, CERTIFICATE, parameters, note)


def _date(data, part):
    """Year, month and day of a validity date."""
    tag, _, first, last = part
    digits = data[first : min(last, first + 15)]
    _check(tag in (0x17, 0x18) and digits[:8].isdigit())
    if tag == 0x18:
        return int(digits[:4]), int(digits[4:6]), int(digits[6:8])
    year = int(digits[:2])
    return year + (1900 if year >= 50 else 2000), int(digits[2:4]), int(digits[4:6])


def _extensions(data, part):
    """Whether the key must last, and whether it may only agree on keys."""
    lasting, usage = False, None
    for entry in sequence(data, element(data, *part[2:])):
        fields = sequence(data, entry)
        _check(len(fields) >= 2 and fields[-1][0] == OCTETS)
        name, value = identifier(data, fields[0]), fields[-1]
        if name == BASIC_CONSTRAINTS:
            limits = sequence(data, element(data, *value[2:]))
            if limits and limits[0][0] == 1:
                lasting |= data[limits[0][2] : limits[0][3]] not in (b"", b"\0")
        elif name == EXTENDED_USAGE:
            uses = sequence(data, element(data, *value[2:]))
            lasting |= CODE_SIGNING in [identifier(data, use) for use in uses]
        elif name == KEY_USAGE:
            tag, _, first, last = element(data, *value[2:])
            _check(tag == BITS and last - first >= 2)
            # RFC 5280: bit 4 is key agreement; 0, 1, 5 and 6 are kinds of signing.
            if data[first + 1] & 0x08 and not data[first + 1] & 0xC6:
                usage = EXCHANGE
    return lasting, usage


def certificate(data, part=None):
    parts = sequence(data, part)
    _check(len(parts) == 3 and parts[0][0] == SEQUENCE and parts[2][0] == BITS)
    fields = children(data, parts[0])
    if fields and fields[0][0] == FIRST:
        fields = fields[1:]
    _check(len(fields) >= 6)
    named = public_key(data, fields[5])
    lasting, usage = False, None
    for field in fields[6:]:
        if field[0] == 0xA3:
            lasting, usage = _extensions(data, field)
    named = _signed(data, named, parts[1], usage)
    dates = sequence(data, fields[3])
    _check(len(dates) == 2)
    (year, *day), end = _date(data, dates[0]), _date(data, dates[1])
    long = end > (year + MANY_YEARS, *day)
    if lasting or long:
        named.parameters["long_lived"] = True
    return named._replace(note=named.note or (LASTING if long else None))


def request(data):
    parts = sequence(data)
    _check(len(parts) == 3 and parts[0][0] == SEQUENCE and parts[2][0] == BITS)
    fields = children(data, parts[0])
    _check(len(fields) >= 3 and fields[0][0] == INTEGER)
    return _signed(data, public_key(data, fields[2]), parts[1])


def _revoked(data):
    parts = sequence(data)
    _check(len(parts) == 3 and parts[0][0] == SEQUENCE and parts[2][0] == BITS)
    signer, hashed = _signer(data, parts[1])
    named = MODERN.get(signer) or Named(signer or UNKNOWN)
    more = {"signature_hash": hashed} if hashed else {}
    return Named(named.algorithm, SIGNATURE, named.parameters | more)


def _bundle(data):
    """The certificates in a PKCS #7 file."""
    parts = sequence(data)
    _check(len(parts) == 2 and identifier(data, parts[0]) == SIGNED_DATA)
    fields = sequence(data, element(data, *parts[1][2:]))
    found = [
        certificate(data, part)
        for field in fields
        if field[0] == FIRST
        for part in children(data, field, MAX_BUNDLE)
        if part[0] == SEQUENCE
    ]
    _check(found)
    return found


def _first_number(name, purpose=None):
    """A bare RSA, DSA or DH structure. Its longest early number is the size."""

    def read(data):
        sizes = [length(data, part) for part in sequence(data)[:2]]
        _check(len(sizes) == 2)
        return Named(name, purpose, {"key_bits": max(sizes)})

    return read


def _elliptic(data):
    parts = sequence(data)
    _check(len(parts) >= 2 and parts[0][0] == INTEGER and parts[1][0] == OCTETS)
    inside = [element(data, *part[2:]) for part in parts if part[0] == FIRST]
    return Named("EC", None, _curve(data, inside[0] if inside else None))


def _elliptic_parameters(data):
    return Named("EC", None, _curve(data, element(data)))


def _rsa_private(data):
    parts = sequence(data)
    _check(len(parts) >= 9 and all(part[0] == INTEGER for part in parts[:9]))
    return Named("RSA", None, {"key_bits": length(data, parts[1])})


def _rsa_public(data):
    """Without a label, only a usual exponent tells an RSA key from DH parameters."""
    parts = sequence(data)
    _check(len(parts) == 2 and parts[1][3] - parts[1][2] <= 3)
    _check(int.from_bytes(data[parts[1][2] : parts[1][3]]) in (3, 17, 257, 65537))
    return Named("RSA", None, {"key_bits": length(data, parts[0])})


def ssh_name(text):
    """The kind of an OpenSSH key or signature algorithm by its name, or None."""
    text = text.removeprefix("webauthn-")
    return catalog.ssh_key(text) or catalog.ssh_key(text.removesuffix("-cert"))


def ssh_blob(data):
    """A public key in the form that OpenSSH writes."""
    fields, start = [], 0
    while start < len(data) and len(fields) < 4:
        size = int.from_bytes(data[start : start + 4])
        _check(start + 4 + size <= len(data))
        fields.append(data[start + 4 : start + 4 + size])
        start += 4 + size
    _check(fields and len(fields[0]) <= 80)
    text = fields[0].decode("ascii", "replace")
    named = ssh_name(text)
    if named is None:
        return Named(UNKNOWN, SIGNATURE, note=UNNAMED)
    # A key does not fix the hash function. Only settings and signatures do.
    parameters = {k: v for k, v in named.parameters.items() if k in ("curve", "set")}
    if named.algorithm in ("RSA", "DSA"):
        index = (2 if named.algorithm == "RSA" else 1) + ("-cert-" in text)
        _check(len(fields) > index)
        parameters["key_bits"] = int.from_bytes(fields[index]).bit_length()
    return named._replace(parameters=parameters)


def _openssh_private(data):
    magic = b"openssh-key-v1\0"
    _check(data.startswith(magic))
    start = len(magic)
    for _ in range(3):
        start += 4 + int.from_bytes(data[start : start + 4])
    size = int.from_bytes(data[start + 4 : start + 8])
    _check(0 < size <= len(data) - start - 8)
    return ssh_blob(data[start + 8 : start + 8 + size])


PRIVATE, PUBLIC, SIGNED = "private key", "public key", "certificate"
SSH_PRIVATE, SSH_PUBLIC = "SSH private key", "SSH public key"
GROUP, CURVE = "Diffie-Hellman parameters", "curve parameters"
# label: (what it is, how to read it, what the label alone says)
LABELS = {
    **dict.fromkeys(
        ("CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"),
        (SIGNED, certificate, Named(UNKNOWN, CERTIFICATE)),
    ),
    **dict.fromkeys(
        ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"),
        ("certificate request", request, Named(UNKNOWN, CERTIFICATE)),
    ),
    **dict.fromkeys(
        ("PKCS7", "CMS", "PKCS #7 SIGNED DATA"),
        (SIGNED, _bundle, Named(UNKNOWN, CERTIFICATE)),
    ),
    "X509 CRL": ("revocation list", _revoked, Named(UNKNOWN, SIGNATURE)),
    "PUBLIC KEY": (PUBLIC, public_key, Named(UNKNOWN)),
    "RSA PUBLIC KEY": (PUBLIC, _first_number("RSA"), Named("RSA")),
    "SSH2 PUBLIC KEY": (SSH_PUBLIC, ssh_blob, Named(UNKNOWN, SIGNATURE)),
    **dict.fromkeys(
        ("DH PARAMETERS", "X9.42 DH PARAMETERS"),
        (GROUP, _first_number("DH", EXCHANGE), Named("DH", EXCHANGE)),
    ),
    "DSA PARAMETERS": (
        "DSA parameters",
        _first_number("DSA", SIGNATURE),
        Named("DSA", SIGNATURE),
    ),
    "EC PARAMETERS": (CURVE, _elliptic_parameters, Named("EC")),
    "PRIVATE KEY": (PRIVATE, private_key, Named(UNKNOWN)),
    "ENCRYPTED PRIVATE KEY": (PRIVATE, _encrypted, Named(UNKNOWN, note=LOCKED)),
    "RSA PRIVATE KEY": (PRIVATE, _rsa_private, Named("RSA")),
    "DSA PRIVATE KEY": (
        PRIVATE,
        _first_number("DSA", SIGNATURE),
        Named("DSA", SIGNATURE),
    ),
    "EC PRIVATE KEY": (PRIVATE, _elliptic, Named("EC")),
    "OPENSSH PRIVATE KEY": (
        SSH_PRIVATE,
        _openssh_private,
        Named(UNKNOWN, SIGNATURE),
    ),
    "PGP PUBLIC KEY BLOCK": ("OpenPGP public key", None, Named(UNKNOWN, note=OPENPGP)),
    "PGP PRIVATE KEY BLOCK": (
        "OpenPGP private key",
        None,
        Named(UNKNOWN, note=OPENPGP),
    ),
}
BINARY = (
    (SIGNED, certificate),
    ("certificate request", request),
    ("revocation list", _revoked),
    (SIGNED, _bundle),
    (PUBLIC, public_key),
    (PRIVATE, private_key),
    (PRIVATE, _rsa_private),
    (PRIVATE, _elliptic),
    (PRIVATE, _encrypted),
    (PUBLIC, _rsa_public),
)


def _use(kind, named, line=1, column=1):
    parameters = named.parameters
    if kind in (PRIVATE, SSH_PRIVATE):
        # The size or curve is named only if it makes the key outdated.
        weak = catalog.OUTDATED in catalog.classify(named.algorithm, parameters)
        parameters = {
            k: v for k, v in parameters.items() if k == "set" or weak and k != "set"
        }
    return Use(
        kind, named.algorithm, named.purpose, parameters, named.note, line, column
    )


LINE = re.compile(rb"[^\r\n]*(?:\r\n|\r|\n|\Z)")
MARK = re.compile(
    rb"([ \t]*)(?:-----(BEGIN|END) ([A-Z0-9 .#]{1,60})-----|"
    rb"---- (BEGIN|END) (SSH2 PUBLIC KEY) ----)[ \t]*\Z"
)
PUTTY = re.compile(rb"PuTTY-User-Key-File-[0-9]: ([a-z0-9@.-]{1,60})[ \t]*\Z")
SSH_LINE = re.compile(
    rb"(?:^|[ \t])((?:sk-)?(?:ssh|ecdsa)-[a-z0-9@.-]{2,60})[ \t]+(AAAA[A-Za-z0-9+/=]+)"
)


def _lines(content):
    start = number = 0
    while start < len(content):
        end = LINE.match(content, start).end()
        number += 1
        yield number, content[start:end].rstrip(b"\r\n")
        start = end


def _block(label, lines):
    """(What it is, the algorithms, whether the content could be read)."""
    kind, read, fallback = LABELS[label]
    if read is None:
        return kind, [fallback], True
    if any(line.startswith(b"Proc-Type:") for line in lines[:5]):
        return kind, [fallback], True
    # Header lines have a colon and can continue after a backslash.
    text, more = [], False
    for line in lines:
        if b":" not in line and not more:
            text.append(line)
        more = line.endswith(b"\\")
    try:
        found = read(base64.b64decode(b"".join(text), validate=True))
    except (Unreadable, binascii.Error, IndexError):
        return kind, [fallback._replace(note=fallback.note or UNREAD)], False
    return kind, found if isinstance(found, list) else [found], True


def pem(content):
    """Uses for each block, and whether every block could be read."""
    uses, complete, blocks, opened = [], True, 0, None
    for number, line in _lines(content):
        mark = MARK.match(line) if b"----" in line else None
        if mark is None:
            if opened:
                opened[3].append(line.strip())
            elif match := PUTTY.match(line):
                named = ssh_name(match[1].decode()) or Named(UNKNOWN, note=UNNAMED)
                uses.append(_use(SSH_PRIVATE, named._replace(parameters={}), number))
            continue
        side, label = mark[2] or mark[4], (mark[3] or mark[5]).decode()
        if side == b"END" and opened and opened[0] == label:
            kind, found, read = _block(label, opened[3])
            uses += [_use(kind, named, *opened[1:3]) for named in found]
            complete &= read
            opened = None
            continue
        if opened:
            uses += _cut(opened)
            complete, opened = False, None
        if side == b"BEGIN" and label in LABELS:
            blocks += 1
            if blocks > MAX_BLOCKS:
                return uses, False
            opened = label, number, len(mark[1]) + 1, []
    if opened:
        uses += _cut(opened)
        complete = False
    if any(use.api in (PRIVATE, SSH_PRIVATE) for use in uses):
        # openssl writes the curve once more in front of the key it belongs to.
        uses = [use for use in uses if use.api != CURVE]
    return uses, complete


def _cut(opened):
    """A block without its end still shows what its label says."""
    kind, _, fallback = LABELS[opened[0]]
    named = fallback._replace(note=fallback.note or UNREAD)
    return [_use(kind, named, *opened[1:3])]


def der(content):
    """Uses for one binary structure. Empty if it is none that is known."""
    for kind, read in BINARY:
        try:
            found = read(content)
        except (Unreadable, IndexError):
            continue
        return [_use(kind, n) for n in (found if isinstance(found, list) else [found])]
    return []


def ssh_lines(content):
    """Uses for authorized_keys, known_hosts and .pub files."""
    uses, complete = [], True
    for number, line in _lines(content):
        if line.lstrip().startswith(b"#"):
            continue
        if match := SSH_LINE.search(line):
            text = match[2].rstrip(b"=")
            try:
                named = ssh_blob(base64.b64decode(text + b"=" * (-len(text) % 4)))
            except (Unreadable, binascii.Error, IndexError):
                named = Named(UNKNOWN, SIGNATURE, note=UNREAD)
                complete = False
            uses.append(_use(PUBLIC, named, number, match.start(1) + 1))
    return uses, complete


STORES = (".p12", ".pfx", ".jks", ".jceks", ".keystore", ".truststore", ".bks")
SUFFIXES = (
    *(".pem", ".crt", ".cer", ".cert", ".der", ".csr", ".req", ".p10", ".crl"),
    *(".p7b", ".p7c", ".p7s", ".spki", ".ca-bundle", ".pub", ".ppk", ".dhparam"),
)
# These endings are also used for other things, so the content decides.
UNCLEAR = (".key", ".p8", ".pk8", ".chain", ".asc", ".txt", ".bundle", ".priv", ".dh")
SSH_FILES = ("authorized_keys", "authorized_keys2", "known_hosts", "ssh_known_hosts")
OPENING = re.compile(
    rb"(?:\xef\xbb\xbf)?\s*+(?:-----BEGIN [A-Z0-9 .#]{1,60}-----|"
    rb"---- BEGIN SSH2 PUBLIC KEY ----|PuTTY-User-Key-File-)"
)
# A DER sequence with a long length, or a short one that starts like a key does.
BINARY_START = re.compile(
    rb"\x30(?:\x81[\x80-\xff]|\x82|[\x20-\x7f](?:\x02\x01[\0\1]|\x30[\5-\x20]\x06))"
)


def wants(path, head):
    name = path.lower().rpartition("/")[2]
    if name.endswith((*STORES, *SUFFIXES)) or name in SSH_FILES:
        return True
    if OPENING.match(head):
        return "." not in name.lstrip(".") or name.endswith(UNCLEAR)
    if not name.endswith(UNCLEAR):
        return False
    return BINARY_START.match(head) is not None


def analyze(path, content):
    name = path.lower().rpartition("/")[2]
    if name.endswith(STORES):
        return Analysis(LANGUAGE, problem=KEY_STORE)
    if b"---- BEGIN " in content or b"-----BEGIN " in content or name.endswith(".ppk"):
        uses, complete = pem(content)
        problem = None if complete else BROKEN
        return Analysis(LANGUAGE, uses, problem=problem if uses else UNSUPPORTED)
    if name in SSH_FILES or name.endswith(".pub"):
        uses, complete = ssh_lines(content)
        if uses or name in SSH_FILES:
            return Analysis("openssh", uses, problem=None if complete else BROKEN)
    uses = der(content)
    return Analysis(LANGUAGE, uses, problem=None if uses else BROKEN)
