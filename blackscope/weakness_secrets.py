"""Recognize passwords, keys and tokens that are written down as fixed text.

Only the kind and the place of a secret leave this module, never any part of it.
"""

import base64
import json
import math
import re
import time
from bisect import bisect_left
from collections import Counter
from fnmatch import fnmatchcase

MAX_LINE = 20_000
SIGNED_LINK = ("X-Amz-Credential=", "AWSAccessKeyId=")
WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
# (kind, pattern). Each pattern has a fixed start, so ordinary text does not match.
FORMATS = (
    ("aws-access-key", r"(?:AKIA|ASIA)[A-Z2-7]{16}(?![A-Za-z0-9])"),
    ("github-token", r"gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255}"),
    ("gitlab-token", r"glpat-[A-Za-z0-9_-]{20,64}"),
    ("stripe-live-key", r"(?:sk|rk)_live_[A-Za-z0-9]{16,247}"),
    ("stripe-webhook-secret", r"whsec_[A-Za-z0-9+/]{24,100}={0,2}"),
    ("anthropic-key", r"sk-ant-[A-Za-z0-9_-]{32,200}"),
    (
        "openai-key",
        r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{32,250}|sk-[A-Za-z0-9]{48}(?![A-Za-z0-9])",
    ),
    ("openrouter-key", r"sk-or-v1-[a-f0-9]{64}"),
    ("groq-key", r"gsk_[A-Za-z0-9]{40,64}"),
    (
        "slack-token",
        r"xox[abeoprs]-[0-9]{8,14}-[A-Za-z0-9-]{16,200}|xapp-[0-9]-[A-Z0-9]{8,14}-[0-9]{8,16}-[a-f0-9]{32,80}",
    ),
    (
        "slack-webhook",
        r"https://hooks\.slack\.com/services/T[A-Z0-9]{7,12}/B[A-Z0-9]{7,12}/[A-Za-z0-9]{20,30}",
    ),
    ("sendgrid-key", r"SG\.[A-Za-z0-9_-]{20,24}\.[A-Za-z0-9_-]{39,50}"),
    ("npm-token", r"npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])"),
    ("pypi-token", r"pypi-AgE[A-Za-z0-9_-]{50,250}"),
    ("huggingface-token", r"hf_[A-Za-z0-9]{34,40}(?![A-Za-z0-9])"),
    ("supabase-secret-key", r"sb_secret_[A-Za-z0-9_-]{20,80}|sbp_[a-f0-9]{40}"),
    ("resend-key", r"re_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,32}(?![A-Za-z0-9])"),
    ("digitalocean-token", r"do[opr]_v1_[a-f0-9]{64}"),
    ("shopify-token", r"shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}"),
    ("mailgun-key", r"key-[a-f0-9]{32}(?![a-f0-9])"),
    ("telegram-bot-token", r"[0-9]{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])"),
    ("google-api-key", r"AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"),
    (
        "json-web-token",
        r"eyJ[A-Za-z0-9_-]{8,2000}\.eyJ[A-Za-z0-9_-]{8,8000}\.[A-Za-z0-9_-]{16,2000}",
    ),
)
KNOWN = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    + "|".join(f"(?P<k{i}>{pattern})" for i, (_, pattern) in enumerate(FORMATS))
    + ")"
)
# The first letters of every format. A line without any of them is not looked at.
STARTS = re.compile(
    r"AKIA|ASIA|gh[pousr]_|github_pat|glpat-|_live_|whsec_|sk-|gsk_|xox|xapp-|hooks\.slack"
    r"|SG\.|npm_|pypi-|hf_|sb_secret|sbp_|re_|_v1_|shp|key-|:AA|AIza|eyJ|://|PRIVATE KEY"
)
PRIVATE = re.compile(r"-----BEGIN (?:[A-Z0-9]{1,12} ){0,2}PRIVATE KEY(?: BLOCK)?-----")
BODY = re.compile(
    r"(?:\\[nr]|[\s\"'+,\\]){0,80}(?:[A-Za-z-]{1,20}: [^\n]{1,80}\s+){0,3}[A-Za-z0-9+/=]{40}"
)
ADDRESS = re.compile(
    r"(?<![A-Za-z0-9+.-])(?P<scheme>postgres(?:ql)?|mysql2?|mariadb|mongodb|rediss?|amqps?|"
    r"mssql|sqlserver|cockroachdb|https?|ftps?|smtps?)(?:\+[a-z0-9]{1,20})?://"
    r"(?P<user>[^\s:/@\"'<>`]{0,200}):(?P<password>[^\s/@\"'<>`]{1,200})@"
    r"(?P<host>[A-Za-z0-9._-]{1,253}|\[[0-9a-fA-F:]{2,40}\])"
)
SAMPLE = re.compile(
    r"(?i)your|change|replac|example|place.?holder|x{4,}|\*{3}|\.{3}|dummy|sample|todo|"
    r"insert|fake|mock|foobar|redacted|removed|hidden|1234567|abcdef|deadbeef|"
    r"\$\{|\{\{|%\(|%s|<[^>]*>|process\.env|environ|lorem|(?:^|[^a-z])(?:test|demo)(?:$|[^a-z])|"
    r"not.?(?:a.?)?(?:real|secret|secure)|(.)\1{6,}|0{6,}"
)
# A text that says that nothing belongs here, or that a build fills in.
NOTHING = re.compile(
    r"(?i)true|false|none|null|un-?used|not[-_ ]?(?:used|needed|required)"
)
FILLED = re.compile(r"(?i)dummy|mock|fake|build|example|placeholder")
# Keys that are meant for the browser, and test keys of a payment service.
PUBLIC = re.compile(
    r"phc_|pk_|pk\.|pub_|sb_publishable_|sk_test_|rk_test_|price_|prod_|cus_"
)
WEAK = frozenset(
    "hunter2 password passwd pass secret postgres root admin user guest test port token none null true "
    "false mysql redis mongo mongodb default pwd username db".split()
)
# A sentence about addresses, such as https://name:api-token@host.
SPOKEN = re.compile(r"(?i)pass|token|secret|user|e-?mail|key")
LOCAL = re.compile(
    r"(?i)localhost|127\.[0-9.]+|0\.0\.0\.0|\[?::1\]?|host\.docker\.internal|"
    r"(?:.*\.)?(?:example|test|invalid|local|localhost)|(?:.*\.)?example\.(?:com|org|net)"
)
# The usual first choice, which is mostly a default that a person replaces.
COMMON = re.compile(r"(?i).*(?:pass|pswd|pwd|admin|user|demo|agent).*")
# A key that says itself that it is not for a server that runs for real.
DEVELOPMENT = re.compile(
    r"(?i)(?:^|[^a-z])(?:dev|development|test|testing|local|dummy|insecure)(?:$|[^a-z])"
)
# What the last words of a name say about its value.
LOGIN = {("password",), ("passwd",), ("pwd",), ("passphrase",), ("passcode",)}
KEYS = {
    *(("secret",), ("token",), ("credential",), ("credentials",), ("apikey",)),
    *(("api", "key"), ("private", "key"), ("access", "key"), ("auth", "key")),
    *(("service", "key"), ("service", "role"), ("role", "key"), ("master", "key")),
    *(("account", "key"), ("webhook", "key"), ("admin", "key"), ("bearer",)),
}
SIGNS = {
    *(("secret", "key"), ("signing", "key"), ("encryption", "key"), ("jwt", "key")),
    *(("jwt", "secret"), ("auth", "secret")),
    *(("session", "secret"), ("cookie", "secret"), ("signing", "secret")),
    *(
        ("token", "secret"),
        ("nextauth", "secret"),
        ("hmac", "secret"),
        ("app", "secret"),
    ),
    *(("refresh", "secret"), ("access", "secret"), ("hmac", "key")),
}
# These follow the meaning of a name without changing it.
ENDINGS = frozenset(
    "default fallback hmac value dev prod production local str string text raw plain".split()
)
OPEN = frozenset(
    "algolia website public publishable anon anonymous csrf xsrf site pub challenge placeholder dummy mock fake version page "
    "cursor redacted masked blank".split()
)
# rootPasswordSecretKey: the name of a field in a secret that is kept elsewhere.
NAMED_ELSEWHERE = frozenset("existing password user username id key".split())
SERVER_ONLY = frozenset(
    "openai anthropic gemini groq mistral cohere openrouter replicate resend sendgrid "
    "mailgun postmark twilio deepseek perplexity elevenlabs".split()
)
SWITCHES = frozenset(
    "demo disable disabled enable enabled allow show with reset forgot min max length url".split()
)
BROWSER = re.compile(
    r"(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|PUBLIC|VUE_APP)_"
    r"([A-Z0-9_]{2,100})"
)

# A build tool puts these into the browser. exposed knows which of them are secrets.
BUILT_IN = re.compile(
    r"(?:[A-Z]{2,4}_)?(?:REACT_APP|NEXT_PUBLIC|EXPO_PUBLIC|NUXT_PUBLIC|VITE)_"
)


def words(name):
    return [word.lower() for word in WORD.findall(name[:200])]


def meaning(name):
    """ "login", "key" or "signing" if a name stands for a secret, otherwise None."""
    found = words(name)
    while len(found) > 1 and (found[-1] in ENDINGS or found[-1].isdigit()):
        found.pop()
    if not found or OPEN & set(found):
        return None
    last, pair = tuple(found[-1:]), tuple(found[-2:])
    if pair == ("secret", "key") and set(found[-3:-2]) & NAMED_ELSEWHERE:
        return None
    if pair in SIGNS:
        return "signing"
    if last in LOGIN:
        return "login"
    return "key" if last in KEYS or pair in KEYS else None


# These words in a value only say what it is.
PLAIN_WORDS = frozenset(
    "secret secrets key token auth password jwt encryption signing api access the my v "
    "requires invalid missing".split()
)


def echoes(name, text):
    """Whether a value only repeats its name, as in CONF_CLIENT_SECRET = client_secret."""
    if not re.fullmatch(r"[A-Za-z]+(?:[-_. ][A-Za-z]+[0-9]?)+", text):
        return False
    return set(words(text)) <= {*words(name), *PLAIN_WORDS} and not text.isdigit()


def spelled(text):
    """Whether a value is only words, like the name under which something is stored."""
    return bool(re.fullmatch(r"_?[A-Za-z]+(?:[-_][A-Za-z]+)*", text))


def trusted(name, kind):
    """Whether a program trusts whoever knows this secret. A fixed text in its place
    matters then. A key that is only sent to another service opens nothing here."""
    found = set(words(name))
    if kind == "signing":
        return True
    if kind == "login":
        return bool(found & {"admin", "superuser", "initial"})
    sent = {"client", "access", "s3", "aws", "bucket", "storage"}
    return "secret" in found and not found & sent


def sample(text):
    """Whether the text says itself that something else belongs in its place."""
    return text.lower() in WEAK or bool(SAMPLE.search(text))


def entropy(text):
    size = len(text)
    return -sum(n / size * math.log2(n / size) for n in Counter(text).values())


def real(text, kind):
    """Whether a value looks like a secret that somebody uses, and not like a word."""
    if not 6 <= len(text) <= 4096 or not text.isascii() or re.search(r"\s", text):
        return False
    if (
        sample(text)
        or PUBLIC.match(text)
        or re.match(r"[a-z][a-z0-9+.-]*://|[./~@#$]", text)
    ):
        return False
    if re.fullmatch(r"[A-Z0-9]+(?:_[A-Z0-9]+)+", text):
        return False  # The name of a setting.
    if re.fullmatch(r"[0-9]+/[a-z]+(?:/[a-z]+)?|[a-z]+/[0-9]{4}/.*", text):
        return False  # 4/m/user is how often, and space/2024/01/x a place.
    if KNOWN.match(text):
        return False  # formats says more about it.
    digits, letters = re.search("[0-9]", text), re.search("[A-Za-z]", text)
    if kind == "login":
        if re.fullmatch(
            r"[\w.+-]+@[\w-]+\.[a-z]+|[0-9a-f]{8}(?:-[0-9a-f]{4,12}){4}", text
        ):
            return False
        if re.fullmatch(r"[a-z]+(?:[_.-][a-z0-9]+)*|[A-Za-z]+", text):
            return False
        if re.fullmatch(r"[A-Za-z]+[?!.:]+|\w+(?:[.|:]\w+)+.*", text):
            return False  # A question to a person, a path of names or a rule.
        return bool(letters and (digits or re.search(r"[!@#$%^&*?]", text)))
    if re.search(r"[\[\](){}\\|<>]", text):
        return False
    if len(text) < 16 or not digits or not letters:
        return False
    if re.fullmatch(r"[A-Za-z]+[0-9]{0,2}(?:[-_.:/][A-Za-z]+[0-9]{0,2})*", text):
        return False
    return entropy(text) > 3 and spoken(text) < 0.67


def spoken(text):
    """The part of a value that consists of words."""
    return sum(len(w) for w in re.findall(r"[A-Z]?[a-z]{4,}", text)) / len(text)


def drawn(text):
    """Whether a value looks drawn by a machine. Names and words do not."""
    return len(text) >= 16 and entropy(text) > 3.2 and spoken(text) < 0.34


def chosen(text):
    """Whether a default is the password of somebody, and not a word to be replaced."""
    if not real(text, "login") or COMMON.fullmatch(text):
        return False
    kinds = sum(bool(re.search(k, text)) for k in ("[a-z]", "[A-Z]", "[0-9]", r"[^\w]"))
    return drawn(text) or len(text) >= 10 and kinds >= 3


def sure(text, kind):
    """Whether the value alone shows a secret in use. Otherwise a person must look."""
    return drawn(text) if kind != "login" else not COMMON.fullmatch(text)


def payload(token):
    try:
        part = token.split(".")[1]
        found = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (ValueError, IndexError, RecursionError):
        return {}
    return found if isinstance(found, dict) else {}


def formats(text):
    """Yield (offset, kind, sure) for each secret with a format of its own."""
    offset = 0
    for line in text.split("\n"):
        if STARTS.search(line):
            for start in range(0, len(line), MAX_LINE):
                part = line[max(0, start - 500) : start + MAX_LINE]
                for at, kind, sure in _line(part):
                    yield offset + max(0, start - 500) + at, kind, sure
        offset += len(line) + 1
    for match in PRIVATE.finditer(text):
        if BODY.match(text, match.end()):
            if not sample(text[match.end() : match.end() + 60]):
                # The key of a test server looks the same as that of a real one.
                yield match.start(), "private-key", False


def _line(line):
    for match in KNOWN.finditer(line):
        kind, value = FORMATS[int(match.lastgroup[1:])][0], match[0]
        if sample(value) or entropy(value[-24:]) < 2.5:
            continue
        if line[max(0, match.start() - 30) : match.start()].endswith(SIGNED_LINK):
            continue  # The name of a key in a signed link. The link expires.
        sure = True
        if kind == "json-web-token":
            told = payload(value)
            if not told or _over(told.get("exp")):
                continue
            if (
                told.get("iss") == "supabase-demo"
                or told.get("role") == "anon"
                or told.get("sub") == "1234567890"
            ):
                continue
            if told.get("role") == "service_role":
                kind = "supabase-service-role-key"
            else:
                sure = False
        elif kind == "google-api-key":
            # The key of a Firebase web app is meant to be public.
            sure = False
        yield match.start(), kind, sure and drawn(value)
    for match in ADDRESS.finditer(line):
        password, host = match["password"], match["host"]
        # A host without a dot is a neighbour in a compose file.
        if (
            LOCAL.fullmatch(host)
            or host.endswith("sentry.io")
            or "." not in host
            and "[" not in host
        ):
            continue
        if match["user"].startswith("$") or password == "x-oauth-basic":  # noqa: S105
            continue
        if LOCAL.fullmatch(match["user"]) and password.isdigit():
            continue  # http://localhost:8080@other.example shows a trick.
        if re.search(r"[${}]", password) or SPOKEN.search(password):
            continue
        if not sample(password) and len(password) > 3 and password != match["user"]:
            yield match.start(), "address-with-password", False


def _over(end):
    """Whether the time of a token has passed, so that nothing takes it any more."""
    return isinstance(end, (int, float)) and end < time.time()


EXPLAINED = re.compile(
    r"(?i)\b(?:test_?cases?|expected|inputs?)[\"']?\s{0,9}[:=]|(?:#|//|\*|<!--).{0,200}\b(?:examples?|samples?|docs|fake|dummy|"
    r"no actual|not (?:a )?real|not actual)\b"
)


def explained(text, offset):
    """Whether a remark in the lines above says that this is a sample."""
    start = max(0, offset - 600)
    near = text[start:offset].split("\n")[-12:]
    return any(EXPLAINED.search(line) for line in near)


def tests_of_rust(path, text):
    """Where the tests in a file of Rust start, or its end."""
    at = text.find("#[cfg(test)]") if path.endswith(".rs") else -1
    return at if at >= 0 else len(text)


# manage.NewJWTAccessGenerate("", key, method) and token.SignedString(key)
SIGNS_IN_GO = re.compile(
    r"\bSignedString\(\s{0,9}(?P<a>[^()\n]{1,80}(?:\([^()\n]{0,200}\))?)\s{0,9}\)"
    r"|\bNewJWTAccessGenerate\([^,\n]{0,80},\s{0,9}(?P<b>[^,()\n]{1,80}(?:\([^()\n]{0,200}\))?)\s{0,9},"
)
BYTES_IN_GO = re.compile(
    r"\[\]byte\(\s{0,9}([\"`])(?P<text>[^\"`\n]{1,200})\1\s{0,9}\)"
)
SET_IN_GO = re.compile(
    r"(?m)^[ \t]{0,40}(?:var |const )?[ \t]{0,40}(?P<name>\w{1,80})[ \t]{0,40}(?:\[\]byte[ \t]{0,9})?:?="
    r"[ \t]{0,40}(?=\[\]byte\()"
)


def signed_in_go(text):
    """The offsets of fixed texts that sign tokens in a file of Go."""
    found = set()
    calls = [
        (m["a"] or m["b"], m.start("a" if m["a"] else "b"))
        for m in SIGNS_IN_GO.finditer(text)
    ]
    if not calls:
        return []
    unread = unread_in_go(text)
    used = {value: at for value, at in calls if not unread(at)}
    for value, at in used.items():
        if BYTES_IN_GO.match(value):
            found.add(at)
    if used:
        places = {}
        for match in SET_IN_GO.finditer(text):
            places.setdefault(match["name"], []).append(match.end())
        for name in used:
            # A name with two values has none that counts.
            if len(places.get(name, ())) == 1 and BYTES_IN_GO.match(
                text, places[name][0]
            ):
                if len(re.findall(rf"\b{re.escape(name)}\s{{0,9}}:?=[^=]", text)) == 1:
                    found.add(places[name][0])
    return sorted(o for o in found if not unread(o))


UNREAD_IN_GO = re.compile(
    r"""//[^\n]*|/\*[^*]*(?:\*(?!/)[^*]*)*(?:\*/)?|"(?:\\.|[^"\\\n])*"?|`[^`]*`?|'(?:\\.|[^'\\\n])*'?"""
)


def unread_in_go(text):
    """A function that says whether an offset is inside a remark or a text of Go."""
    spans = [match.span() for match in UNREAD_IN_GO.finditer(text)]
    starts = [start for start, _ in spans]

    def unread(offset):
        at = bisect_left(starts, offset) - 1  # A text that starts here is a value.
        return at >= 0 and offset < spans[at][1]

    return unread


def exposed(name):
    """Whether a build puts this variable into the browser although it is a secret."""
    match = BROWSER.fullmatch(name)
    if not match:
        return False
    inner = words(match[1])
    if (OPEN | SWITCHES) & set(inner):
        return False
    pair = tuple(inner[-2:])
    return (
        inner[-1:] in (["secret"], ["password"], ["passwd"], ["passphrase"])
        or pair in (("private", "key"), ("database", "url"), ("secret", "key"))
        or inner[-2:] == ["service", "role"]
        or inner[-3:] == ["service", "role", "key"]
        or pair == ("api", "key")
        and bool(SERVER_ONLY & set(inner))
        or inner[-2:] == ["auth", "token"]
    )


# Files of other languages are read line by line, without following names.
READ_ELSEWHERE = (
    ".py",
    ".pyw",
    ".js",
    ".mjs",
    ".cjs",
    ".jsx",
    ".ts",
    ".mts",
    ".cts",
    ".tsx",
)
SAMPLE_FILE = re.compile(
    r"(?i)(?:.*/)?[^/]*(?:example|sample|template|swagger|openapi|postman|\.dist|\.defaults?|schema|\.lock|\block\b)[^/]*"
    r"|.*\.(?:md|mdx|rst|txt|adoc|html?(?:\.\w+)?|css|scss|less|svg|csv|tsv|po|pot|map|snap|ipynb)"
    r"|(?:.*/)?(?:package|composer|tsconfig|bower|manifest|strings|messages)\.json"
    r"|(?:.*/)?(?:locales?|i18n|lang|translations?|docs?|examples?|samples?)/.*"
)
PLAIN = re.compile(
    r"(?i)(?:.*/)?(?:\.env[^/]*|[^/]*\.env|[^/]*\.(?:properties|ini|cfg|conf|toml|tfvars))"
)
# The settings of a server that runs for real, put into the repository.
LIVE_ENV = re.compile(r"(?i)(?:.*/)?\.env(?:\.(?:prod|production|live))?")
YAML = re.compile(r"(?i).*\.ya?ml")
# A type can stand before or after the name: String password = "x", password string = "x".
QUOTED = re.compile(
    r"(?<![A-Za-z0-9_$.-])(?P<open>[\"']?)(?P<name>[A-Za-z_$][A-Za-z0-9_.-]{1,80})[\"']?\]?"
    r"(?:\s{0,20}:?\s{0,3}[*&]?(?P<other>[A-Za-z_$][A-Za-z0-9_]{0,60}))?"
    r"\s{0,20}(?::=|=>|=|:|(?P<comma>,))\s{0,20}@?(?P<quote>[\"'\x60])"
    r"(?P<value>[^\"'\x60\n]{6,4096})(?P=quote)"
)
BARE = re.compile(
    r"\s{0,40}(?:export\s{1,4}|-\s{1,4})?(?P<name>[A-Za-z_][A-Za-z0-9_.-]{1,80})\s{0,20}[=:]\s{0,20}"
    r"(?P<value>[^\s\"'#$][^\s\"']{5,4096})\s*(?:\s#.*)?"
)
RUST_TESTS = re.compile(r"(\s*)#\[(?:cfg\(test\)|test|tokio::test)")
WITH_REMARKS = tuple(
    ".go .java .rs .php .c .cc .cpp .h .hpp .cs .kt .kts .swift .scala .gradle".split()
)
# A text without an end goes to the end of its line, so that no mark in it counts.
MARK = re.compile(
    r"\"(?:\\.|[^\"\\])*\\?(?:\"|$)|'(?:\\.|[^'\\])*\\?(?:'|$)|`[^`]*(?:`|$)|//.*|/\*"
)
COMMENT = re.compile(r"\s*(?:#|//|\*|/\*|<!--|--|;)")
READS = re.compile(
    r"\$[$({A-Za-z]|[$#%]\{|\{\{|!(?:Ref|Sub|vault|secret)|^\[%|^(?:ENC|arn:|vault:|op://|ssm:)"
)


def pairs(path, text):
    """Yield (offset, sure, name) where a name for a secret gets a fixed value."""
    if path.lower().endswith(READ_ELSEWHERE) or SAMPLE_FILE.fullmatch(path):
        return
    live = LIVE_ENV.fullmatch(path)
    plain = PLAIN.fullmatch(path) or YAML.fullmatch(path)
    settings = plain or path.lower().endswith((".json", ".json5", ".xml"))
    offset = 0
    remark, test, marks = False, None, path.lower().endswith(WITH_REMARKS)
    for line in text.split("\n"):
        opened = remark
        if marks:
            # What such a long line opens or closes stays unknown, so reading goes on.
            remark = len(line) <= MAX_LINE and _remark(line, remark)
        if path.endswith(".rs"):
            mark = RUST_TESTS.match(line)
            if mark and not line.rstrip().endswith("}"):
                test = mark[1]
        if test is not None:
            # A test ends with a bracket that stands as far in as its mark.
            if line.startswith(test + "}") or re.match(
                re.escape(test) + r"\w.*[;}]$", line
            ):
                test = None
        elif (
            len(line) <= MAX_LINE
            and not (opened and remark)
            and not COMMENT.match(line)
        ):
            found = [*QUOTED.finditer(line)]
            if plain and not found:
                found = [m for m in (BARE.fullmatch(line.rstrip("\r")),) if m]
            for match in found:
                told = match.groupdict()
                if told.get("comma") and not told["open"]:
                    continue
                sure = _named(told["name"], told["value"], live, settings)
                if sure is None and told.get("other"):
                    sure = _named(told["other"], told["value"], live, settings)
                if sure is not None:
                    # Elsewhere the name alone does not show that the value is used.
                    yield (
                        offset + match.start("value"),
                        sure and bool(live),
                        told["name"],
                    )
        offset += len(line) + 1


def _named(name, value, live, settings):
    kind = meaning(name)
    if kind is None or READS.search(value) or BUILT_IN.match(name):
        return None
    if echoes(name, value):
        return None
    if real(value, "login" if kind == "login" else "key"):
        # A plain first password in a settings file is there to be replaced.
        found = sure(value, kind)
        return None if settings and not live and not found else found
    if live and kind == "signing" and len(value) > 11 and not re.search(r"\s", value):
        if (
            re.search("[-_][^-_]+[-_]", value)
            and not FILLED.search(value)
            and not sample(value)
            and not value.isupper()
            and not re.search(r"[/.:]|(?i:unused|not.?used)", value)
        ):
            return False
    return None


def kept_out(path, rules):
    """Whether a .gitignore keeps this settings file out of the repository, or None if
    no rule is about it. path starts at the folder of the .gitignore.

    A rule with a slash in it is about one place, such as /.env or app/.env.*.
    """
    parts, result = path.split("/"), None
    for rule in rules.splitlines():
        rule = rule.strip()
        wanted = rule.removeprefix("!").removeprefix("/")
        if not wanted or rule.startswith("#"):
            continue
        places = wanted.split("/")
        if "/" not in rule:
            places = ["**", *places]
        if len(places) <= 9 and _reaches(places, parts):
            result = not rule.startswith("!")
    return result


def _reaches(places, parts):
    """Whether a rule is about a path. ** stands for any number of folders."""
    ends = {0}
    for place in places:
        if place == "**":
            ends = set(range(min(ends), len(parts) + 1)) if ends else ends
        else:
            ends = {
                end + 1
                for end in ends
                if end < len(parts) and fnmatchcase(parts[end], place)
            }
    return len(parts) in ends


def _remark(line, inside):
    """Whether a comment with /* is open at the end of a line. Marks in texts such as
    "image/*" do not count."""
    at = 0
    while True:
        if inside:
            at = line.find("*/", at) + 2
            if at == 1:
                return True
            inside = False
        match = MARK.search(line, at)
        if match is None:
            return False
        at, inside = match.end(), match[0] == "/*"
