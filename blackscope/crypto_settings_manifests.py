"""Find cryptography libraries in dependency manifests and lock files.

A dependency is a hint and never a finding: it does not show a use. Only names from the
lists below are reported, so no text of the file gets into the result.
"""

import json
import re

from .crypto_analysis import BROKEN, NESTED, Analysis, Hint

# No name that matters here is longer, and no setting has more parts.
MAX_NAME, MAX_NAMES = 200, 12
PYTHON = """
    argon2-cffi asn1crypto asyncssh authlib bcrypt coincurve cryptography ecdsa eciespy
    ed25519 fastecdsa gmssl josepy joserfc jwcrypto liboqs-python m2crypto oscrypto
    paramiko passlib pgpy pqcrypto pyaes pycrypto pycryptodome pycryptodomex pyjwt pynacl
    pyopenssl pysodium python-gnupg python-jose python-pkcs11 quantcrypt rsa secp256k1
    signxml starkbank-ecdsa tink tlslite-ng trustme kyber-py dilithium-py slh-dsa
""".split()
JAVASCRIPT = """
    @journeyapps/sqlcipher @noble/ciphers @noble/curves @noble/ed25519 @noble/hashes
    @noble/post-quantum @noble/secp256k1 @peculiar/webcrypto @peculiar/x509
    @signalapp/sqlcipher @stablelib/ed25519 @stablelib/x25519 acme-client argon2 bcrypt
    bcryptjs better-sqlite3-multiple-ciphers better-sqlite3-sqlcipher blueimp-md5
    browserify-sign cordova-sqlcipher-adapter create-ecdh create-hash create-hmac
    crypto-browserify crypto-js crystals-kyber curve25519-js des.js diffie-hellman
    eccrypto eciesjs elliptic express-jwt hash.js jose js-md5 js-sha1 js-sha256
    jsonwebtoken jsrsasign jwa jwk-to-pem jwks-rsa jws keypair libsodium-wrappers
    libsodium-wrappers-sumo md5 node-forge node-jose node-rsa openpgp passport-jwt pem
    pkijs public-encrypt react-native-sqlcipher react-native-sqlcipher-2
    react-native-sqlcipher-storage scrypt-js secp256k1 selfsigned sha.js sha1
    sodium-native sqlcipher ssh2 sshpk tweetnacl ursa xml-crypto xml-encryption
""".split()
GO = """
    filippo.io/age filippo.io/edwards25519 filippo.io/hpke filippo.io/mldsa
    filippo.io/mlkem768 filippo.io/nistec github.com/ProtonMail/go-crypto
    github.com/btcsuite/btcd/btcec github.com/cloudflare/cfssl
    github.com/cloudflare/circl github.com/decred/dcrd/dcrec/secp256k1
    github.com/dgrijalva/jwt-go github.com/go-jose/go-jose github.com/golang-jwt/jwt
    github.com/google/tink/go github.com/kudelskisecurity/crystals-go
    github.com/lestrrat-go/jwx github.com/miekg/pkcs11
    github.com/open-quantum-safe/liboqs-go github.com/pion/dtls
    github.com/refraction-networking/utls github.com/tink-crypto/tink-go
    go.step.sm/crypto golang.org/x/crypto gopkg.in/square/go-jose
    software.sslmate.com/src/go-pkcs12
""".split()
JAVA = """
    at.favre.lib:bcrypt ch.ethz.ganymed:ganymed-ssh2 com.amazonaws:aws-encryption-sdk-java
    com.auth0:java-jwt com.auth0:jwks-rsa com.github.mwiede:jsch
    com.google.crypto.tink:tink com.google.crypto.tink:tink-android com.goterl:lazysodium-java
    com.hierynomus:sshj com.jcraft:jsch com.nimbusds:nimbus-jose-jwt
    commons-codec:commons-codec de.mkammerer:argon2-jvm io.jsonwebtoken:jjwt
    io.jsonwebtoken:jjwt-api io.jsonwebtoken:jjwt-impl io.netty:netty-tcnative
    io.netty:netty-tcnative-boringssl-static net.i2p.crypto:eddsa
    org.apache.santuario:xmlsec org.apache.sshd:sshd-common org.apache.sshd:sshd-core
    org.bitbucket.b_c:jose4j org.bouncycastle:bc-fips org.bouncycastle:bcmail-jdk18on
    org.bouncycastle:bcpg-jdk18on org.bouncycastle:bcpkix-jdk15on
    org.bouncycastle:bcpkix-jdk18on org.bouncycastle:bcprov-ext-jdk18on
    org.bouncycastle:bcprov-jdk14 org.bouncycastle:bcprov-jdk15on
    org.bouncycastle:bcprov-jdk15to18 org.bouncycastle:bcprov-jdk18on
    org.bouncycastle:bctls-jdk18on org.bouncycastle:bcutil-jdk18on
    org.conscrypt:conscrypt-android org.conscrypt:conscrypt-openjdk
    org.conscrypt:conscrypt-openjdk-uber org.cryptacular:cryptacular org.jasypt:jasypt
    org.mindrot:jbcrypt org.shredzone.acme4j:acme4j-client
    org.springframework.security:spring-security-crypto
    org.springframework.security:spring-security-oauth2-jose org.web3j:crypto
    software.amazon.cryptools:AmazonCorrettoCryptoProvider
""".split()
KNOWN = {
    "python": {name: name for name in PYTHON},
    "javascript": {name: name for name in JAVASCRIPT},
    "go": {name.lower(): name for name in GO},
    "java": {name.lower(): name for name in JAVA},
}


def _named(language, text):
    """The name in the list that a name in the file stands for, or None."""
    text = text.strip()[:200].lower()
    if language == "python":
        text = re.sub(r"[-_.]+", "-", text)
    elif language == "go":
        # A major version is part of a module path: /v5, or .v2 at gopkg.in.
        text = re.sub(r"[/.]v[0-9]+$", "", text)
    return KNOWN[language].get(text)


# --- Python -------------------------------------------------------------------------

REQUIREMENT = re.compile(r"\s*+([A-Za-z0-9][A-Za-z0-9._-]*+)")


def requirements(text):
    """pip's requirements file format: one requirement on each line."""
    for number, line in enumerate(text.split("\n"), 1):
        if match := REQUIREMENT.match(line):
            rest = line[match.end() :].lstrip()
            # Only what can follow a name in a requirement.
            if not rest or rest[0] in "[=<>!~;@#(\\,":
                yield number, match[1]


TOML = re.compile(
    r"(?P<skip>[ \t]++|\#[^\n]*+)|(?P<line>\n)|"
    r"(?P<long>\"\"\"(?:[^\"\\]|\\.|\"(?!\"\"))*+\"\"\"|'''(?:[^']|'(?!''))*+''')|"
    r"(?P<text>\"(?:[^\"\\\n]|\\.)*+\"|'[^'\n]*+')|(?P<mark>[\[\]{}=,.])|"
    r"(?P<bare>[A-Za-z0-9_+:-]++)|(?P<odd>.)",
    re.DOTALL,
)
LISTS = re.compile(
    r"(?:project\.dependencies|project\.optional-dependencies\..+|"
    r"dependency-groups\..+|build-system\.requires|"
    r"tool\.(?:uv|pdm)\.dev-dependencies.*)\Z"
)
TABLES = re.compile(
    r"(?:tool\.poetry\.(?:group\.[^.]+\.)?(?:dev-)?dependencies|"
    r"(?:dev-)?packages)\.([^.]+)(?:\..+)?\Z"
)


class _Broken(ValueError):
    pass


def _setting(names):
    """The full name of a setting. It is used for every value, so it stays short."""
    return ".".join(filter(None, names[:MAX_NAMES]))


def toml(text):
    """Yield (line, names of the setting, value) for text values and bare settings."""
    number, table, key, where, depth = 1, [], [], "key", 0
    position, first = 0, True
    while position < len(text):
        match = TOML.match(text, position)
        kind, value, position = match.lastgroup, match[0], match.end()
        if kind == "skip":
            continue
        if kind == "line":
            number += 1
            if not depth:
                if where == "table":
                    raise _Broken
                key, where, first = [], "key", True
            continue
        if kind == "odd" or kind == "long" and where != "value":
            raise _Broken
        if kind == "mark" and value == "[" and first:
            where, key, first = "table", [], False
            continue
        first = False
        if where == "table":
            if kind in ("bare", "text"):
                key.append(value.strip("\"'")[:MAX_NAME])
            elif value == "]":
                table, where = key[:MAX_NAMES], "end"
        elif where == "key":
            if kind in ("bare", "text"):
                key.append(value.strip("\"'")[:MAX_NAME])
            elif value == "=":
                where = "value"
                setting = _setting([*table, *key])
                yield number, setting, None
            elif value != ".":
                raise _Broken
        elif where == "value":
            depth += {"[": 1, "{": 1, "]": -1, "}": -1}.get(value, 0)
            if kind == "text":
                yield number, setting, value[1:-1]
            number += value.count("\n")


def pyproject(text):
    for number, setting, value in toml(text):
        if value is None:
            if match := TABLES.match(setting):
                yield number, match[1]
        elif LISTS.match(setting) and (match := REQUIREMENT.match(value)):
            yield number, match[1]


def python_lock(text):
    """poetry.lock, uv.lock and pdm.lock have one table for each package."""
    for number, setting, value in toml(text):
        if value and setting == "package.name":
            yield number, value


# --- JSON ---------------------------------------------------------------------------

JSON = re.compile(
    r"\s*+(?:(?P<text>\"(?:[^\"\\\n]|\\.)*+\")|(?P<mark>[\[\]{}:,])|"
    r"(?P<bare>[A-Za-z0-9+.-]++)|(?P<odd>.)|\Z)",
    re.DOTALL,
)
MAX_DEPTH = 200


def keys(text):
    """Yield (line, the names above it, name) for each name in a JSON object."""
    position, number, counted = 0, 1, 0
    above, name, expected = [], None, False
    while match := JSON.match(text, position):
        kind = match.lastgroup
        if kind is None:
            break
        if kind == "odd":
            raise _Broken
        value, position = match[kind], match.end()
        if kind == "text" and expected:
            start = match.start("text")
            number += text.count("\n", counted, start)
            counted, expected = start, False
            name = _unquoted(value)
            yield number, tuple(above), name
        elif value == "{":
            above.append(name)
            expected = True
        elif value == "[":
            above.append(None)
        elif value in ("}", "]"):
            if not above:
                raise _Broken
            above.pop()
            expected = False
        elif value == "," and text[match.start("mark")] == ",":
            expected = _in_object(text, position)
        if len(above) > MAX_DEPTH:
            raise RecursionError
    if above:
        raise _Broken


NEXT_NAME = re.compile(r"\s*+\"(?:[^\"\\\n]|\\.)*+\"\s*+:", re.DOTALL)


def _in_object(text, position):
    return NEXT_NAME.match(text, position) is not None


def _unquoted(value):
    try:
        return json.loads(value) if len(value) < 500 else ""
    except ValueError:
        return ""


NPM_GROUPS = (
    *("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"),
)


def package_json(text):
    for number, above, name in keys(text):
        if len(above) == 2 and above[1] in NPM_GROUPS:
            yield number, name


def package_lock(text):
    for number, above, name in keys(text):
        if len(above) == 2 and above[1] == "packages":
            # A package inside another one still ends with its own name.
            yield number, name.rpartition("node_modules/")[2]
        elif (
            len(above) >= 2 and above[-1] == "dependencies" and "packages" not in above
        ):
            yield number, name


def pipfile_lock(text):
    for number, above, name in keys(text):
        if len(above) == 2 and above[1] in ("default", "develop"):
            yield number, name


# --- Other lock files and manifests ---------------------------------------------------

YARN = re.compile(r"\"?((?:@[^@/\s\"]+/)?[^@\s\",:]+)@[^\n]*:[ \t]*\Z")
PNPM = re.compile(r"  [\"']?/?((?:@[^@/\s\"']+/)?[^@/\s\"':(]+)[@/][^\n]*:[ \t]*\Z")


def yarn_lock(text):
    for number, line in enumerate(text.split("\n"), 1):
        if len(line) < 2000 and line[:1] not in ("", " ", "#"):
            if match := YARN.match(line):
                yield number, match[1]


def pnpm_lock(text):
    inside = False
    for number, line in enumerate(text.split("\n"), 1):
        if line[:1] not in ("", " ", "#"):
            inside = line.startswith("packages:")
        elif inside and len(line) < 2000 and (match := PNPM.match(line)):
            yield number, match[1]


GO_LINE = re.compile(r"\s*+(require\s++)?([^\s()]++)\s++v[0-9]")


def go_mod(text):
    inside = False
    for number, line in enumerate(text.split("\n"), 1):
        words = line.split(None, 2)[:2]
        if words[:1] == ["require("] or words == ["require", "("]:
            inside = True
        elif words[:1] == [")"]:
            inside = False
        elif (match := GO_LINE.match(line)) and (inside or match[1]):
            yield number, match[2]


XML = re.compile(
    r"<!--(?P<comment>)|<!\[CDATA\[(?P<data>)|"
    r"<(?P<end>/?)(?P<name>[A-Za-z][\w.:-]{0,100}+)(?P<rest>[^<>]*+)>"
)


def pom_xml(text):
    """groupId and artifactId of each dependency. No entity is ever expanded."""
    position, number, counted = 0, 1, 0
    above, parts = [], {}
    while match := XML.search(text, position):
        position = match.end()
        if match["name"] is None:
            end = "-->" if match["comment"] is not None else "]]>"
            position = text.find(end, position)
            if position < 0:
                raise _Broken
            continue
        name = match["name"].rpartition(":")[2]
        if match["end"]:
            if not above or above[-1][0] != name:
                raise _Broken
            _, start = above.pop()
            inside = above[-1][0] if above else ""
            if name in ("groupId", "artifactId") and inside == "dependency":
                parts[name] = text[start : match.start()].strip()[:200]
            elif name == "dependency":
                yield (
                    parts.get("line", 1),
                    ":".join((parts.get("groupId", ""), parts.get("artifactId", ""))),
                )
        elif not match["rest"].endswith("/"):
            above.append((name, position))
            if name == "dependency":
                number += text.count("\n", counted, match.start())
                counted, parts = match.start(), {"line": number}
            if len(above) > MAX_DEPTH:
                raise RecursionError
    if above:
        raise _Broken


GRADLE = re.compile(
    r"(?P<skip>//[^\n]*+|/\*(?:[^*]|\*(?!/))*+(?:\*/)?)|(?P<line>\n)|"
    r"(?P<long>\"\"\"(?:[^\"]|\"(?!\"\"))*+(?:\"\"\")?)|"
    r"(?P<text>\"(?:[^\"\\\n]|\\.)*+\"?|'(?:[^'\\\n]|\\.)*+'?)|(?P<word>\w++)|.",
    re.DOTALL,
)
CONFIGURATION = re.compile(
    r"(?i)(?:\w*(?:implementation|api|compile|compileOnly|runtime|runtimeOnly|"
    r"provided|classpath|annotationProcessor)|platform|kapt|ksp)\Z"
)


def gradle(text):
    """Coordinates such as implementation("group:name:version")."""
    number, word, group = 1, "", ""
    for match in GRADLE.finditer(text):
        kind, value = match.lastgroup, match[0]
        if kind == "word":
            before, word = word, value if len(value) <= MAX_NAME else ""
            if value not in ("group", "name", "version", "module"):
                group = ""
            elif CONFIGURATION.match(before):
                word = value
        elif kind == "line":
            word, group = "", ""
        elif kind == "text":
            value = value.strip("\"'")
            parts = value.split(":")
            if word == "group":
                group = value[:MAX_NAME]
            elif word == "name" and group:
                yield number, f"{group}:{value}"
            elif len(parts) >= 2 and (CONFIGURATION.match(word) or word == "platform"):
                yield number, ":".join(parts[:2])
        number += value.count("\n")


def gradle_lock(text):
    for number, line in enumerate(text.split("\n"), 1):
        parts = line[:400].split(":")
        if len(parts) == 3 and line[0] != "#" and "=" in parts[2]:
            yield number, ":".join(parts[:2])


def version_catalog(text):
    """gradle/libs.versions.toml, table libraries."""
    group = ""
    for number, setting, value in toml(text):
        if not setting.startswith("libraries.") or value is None:
            group = ""
            continue
        if value.count(":") >= 1:
            yield number, ":".join(value.split(":")[:2])
        elif "." in value and not group:
            group = value
        elif group:
            yield number, f"{group}:{value}"
            group = ""


# --- Files --------------------------------------------------------------------------

FILES = {
    "pyproject.toml": ("python", pyproject),
    "pipfile": ("python", pyproject),
    "pipfile.lock": ("python", pipfile_lock),
    "poetry.lock": ("python", python_lock),
    "uv.lock": ("python", python_lock),
    "pdm.lock": ("python", python_lock),
    "package.json": ("javascript", package_json),
    "package-lock.json": ("javascript", package_lock),
    "npm-shrinkwrap.json": ("javascript", package_lock),
    "yarn.lock": ("javascript", yarn_lock),
    "pnpm-lock.yaml": ("javascript", pnpm_lock),
    "go.mod": ("go", go_mod),
    "pom.xml": ("java", pom_xml),
    "gradle.lockfile": ("java", gradle_lock),
    "libs.versions.toml": ("java", version_catalog),
}
REQUIREMENTS = re.compile(
    r"(?:.*/)?(?:[^/]*requirements[^/]*|constraints[^/]*)\.(?:txt|in)|"
    r"(?:.*/)?requirements/[^/]+\.(?:txt|in)"
)


def reader(path):
    """(language, function) for a manifest, or None."""
    path = path.lower()
    name = path.rpartition("/")[2]
    if name.endswith((".gradle", ".gradle.kts")):
        return "java", gradle
    if REQUIREMENTS.fullmatch(path):
        return "python", requirements
    return FILES.get(name)


def analyze(path, text):
    language, read = reader(path)
    found, problem = {}, None
    try:
        for number, name in read(text):
            if known := _named(language, name):
                found.setdefault(known, Hint(known, "dependency", number))
    except _Broken:
        problem = BROKEN
    except RecursionError:
        problem = NESTED
    return Analysis(language, hints=list(found.values()), problem=problem)
