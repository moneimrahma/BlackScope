"""Remove supported secret classes and display controls before anything is stored."""

import re
import unicodedata
from collections import Counter

CLASSES = (
    "private-key",
    "header",
    "url-credentials",
    "jwt",
    "api-key",
    "assignment",
    "email",
    "payment-card",
    "phone",
)
UNSUPPORTED = (
    "Redaction does not recognize personal names, postal addresses, "
    "free-form confidential facts, encoded secrets or secrets described in prose."
)
HIDDEN = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}

PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----.*?"
    r"(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----|\Z)",
    re.S,
)
AUTHORIZATION = re.compile(
    r"(?i)(?<![a-z0-9])((?:proxy-)?authorization[\"']?\s{0,5}[:=]\s{0,5}[\"']?)"
    r"([^\r\n\"']++)"
)
SCHEME = re.compile(r"(?i)(?:bearer|basic|token|apikey|api-key|negotiate|ntlm)\s++\S++")
PARAMETERS = re.compile(r"(?i)(?:digest|hawk|signature|oauth|aws4)\b")
COOKIE = re.compile(
    r"(?i)(?<![a-z0-9])((?:set-)?cookie2?[\"']?\s{0,5}[:=]\s{0,5}[\"']?)"
    r"([^\s;=,\"']++=(?:\"[^\"\r\n]*+\"|[^\s;\"']*+)"
    r"(?:;\s*+[^\s;=\"']++(?:=(?:\"[^\"\r\n]*+\"|[^\s;\"']*+))?)*+)"
)
URL = re.compile(
    r"(?i)(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{1,30}://)([^\s/?#\"'<>]{1,2000})@"
)
JWT = re.compile(
    r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{5,}+\.[A-Za-z0-9_-]{5,}+(?:\.[A-Za-z0-9_-]*+){0,3}"
)
API_KEY = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"(?:AKIA|ASIA|AGPA|AIDA|AROA|ABIA|ACCA)[A-Z0-9]{12,}+|"
    r"gh[pousr]_[A-Za-z0-9]{16,}+|github_pat_[A-Za-z0-9_]{20,}+|"
    r"gl(?:pat|dt|ptt|rt)-[A-Za-z0-9_-]{16,}+|"
    r"(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}+|whsec_[A-Za-z0-9+/=]{16,}+|"
    r"sk-(?=[A-Za-z_-]{0,64}[0-9])[A-Za-z0-9_-]{16,}+|"
    r"xox[a-z]-[A-Za-z0-9-]{10,}+|xapp-[A-Za-z0-9-]{10,}+|"
    r"AIza[A-Za-z0-9_-]{30,}+|ya29\.[A-Za-z0-9_-]{16,}+|"
    r"npm_[A-Za-z0-9]{20,}+|pypi-[A-Za-z0-9_-]{20,}+|hf_[A-Za-z0-9]{20,}+|"
    r"SG\.[A-Za-z0-9_-]{16,}+\.[A-Za-z0-9_-]{16,}+|"
    r"do[opr]_v1_[a-f0-9]{32,}+|shp(?:at|ca|pa|ss)_[A-Fa-f0-9]{16,}+|"
    r"key-[a-f0-9]{32}|SK[a-f0-9]{32}|dckr_pat_[A-Za-z0-9_-]{16,}+"
    r")"
)
ASSIGNMENT = re.compile(
    r"(?i)(?<![a-z0-9])(?P<key>[a-z0-9_.-]{0,40}?"
    r"(?:password|passwd|passphrase|passcode|pwd|secret|token|credential|"
    r"(?:api|access|private|signing|encryption|auth)[_-]?key)s?"
    r"(?:[_-]?(?:value|key|hash|[0-9]{1,3}))?)"
    r"(?P<sep>[\"']?\s{0,5}(?::=|=>|[:=])\s{0,5}(?:[|>][+-]?\s{1,40})?)"
    r"(?P<value>\"(?:[^\"\\\r\n]|\\.)*+\"?|'(?:[^'\\\r\n]|\\.)*+'?|[^\s&]++)"
)
FLAG = re.compile(
    r"(?i)(?<![a-z0-9-])(--?(?:password|passwd|passphrase|secret|token|api-?key)\s{1,5})"
    r"((?![-=:])\"[^\"\r\n]*+\"?|(?![-=:])'[^'\r\n]*+'?|(?![-=:])[^\s&]++)"
)
EMAIL = re.compile(
    r"[^\s@<>()\[\]{},;:\"'/\\=|&?]{1,64}(?:@|%40)"
    r"(?:[^\W_](?:[\w-]{0,62})\.){1,8}[^\W\d_]{2,24}(?![\w-])"
)
DIGITS = re.compile(r"(?<![0-9A-Za-z])[0-9](?:[ -]?[0-9]){12,}+(?![0-9A-Za-z])")
PHONE = re.compile(
    r"(?<![\w+])\+[0-9]{1,3}(?:[ .-]?\(?[0-9]{1,4}\)?){2,6}(?![\w-])|"
    r"(?<![\w.+-])(?:1[ .-])?(?:\([0-9]{3}\) ?|[0-9]{3}([ .-]))[0-9]{3}[ .-][0-9]{4}"
    r"(?![\w-]|\.[0-9])|"
    r"(?<![\w.+-])0[0-9]{2,4}[ -][0-9]{3,4}[ -][0-9]{3,4}(?![\w-]|\.[0-9])"
)
LABELED_PHONE = re.compile(
    r"(?i)(?<![a-z0-9])((?:phone|telephone|tel|mobile|cell|fax)(?: ?(?:number|no\.?))?"
    r"[\"']?\s{0,3}[:=]?\s{0,3}[\"']?)(\(?[0-9](?:[ ().-]{0,2}[0-9]){6,14})(?![\w-])"
)
PROSE = frozenset(
    "a an and are as at be been being by can cannot could does during for from had has have if in "
    "into is it its likely may might missing must never no not of on only or remains reset reuse reused "
    "rotation shared should stored that the their this to transmitted unencrypted used was were "
    "when where which while will with without would".split()
)
LITERALS = frozenset(("true", "false", "null", "none", "undefined", "nil", '""', "''"))


def hidden(text):
    """Report characters that can alter a terminal or disguise text."""
    return any(unicodedata.category(char) in HIDDEN for char in text)


def clean(text, *, multiline=False):
    if text.isascii() and text.isprintable():
        return text.strip()
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\t", " ")
    if not multiline:
        text = text.replace("\n", " ")
    kept = "".join(
        char
        for char in text
        if char == "\n" or unicodedata.category(char) not in HIDDEN
    )
    return kept.strip()


def mark(kind):
    return f"[redacted:{kind}]"


def prose(value):
    words = value.split()
    return len(words) >= 3 and all(word.strip(".,'").isalpha() for word in words)


def luhn(digits):
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char) * (1 + index % 2)
        total += value - 9 if value > 9 else value
    return total % 10 == 0


def card(digits):
    size = len(digits)
    known = (
        (digits[0] == "4" and size in (13, 16, 19))
        or (digits[0] in "25" and size == 16)
        or (digits[0] == "3" and size in (14, 15, 16))
        or (digits[0] == "6" and 16 <= size <= 19)
    )
    return known and len(set(digits)) > 1 and luhn(digits)


def _scan(text, counts):
    def replace(kind):
        def action(match):
            counts[kind] += 1
            return mark(kind)

        return action

    def authorization(match):
        value = match[2]
        if value.startswith("[redacted:"):
            return match[0]
        if scheme := SCHEME.match(value):
            rest = value[scheme.end() :]
        elif not PARAMETERS.match(value) and prose(value):
            return match[0]
        else:
            rest = ""
        counts["header"] += 1
        return match[1] + mark("header") + rest

    def cookie(match):
        if match[2].startswith("[redacted:"):
            return match[0]
        counts["header"] += 1
        return match[1] + mark("header")

    def url(match):
        if match[2].startswith("[redacted:") or match[2].lower() == "git":
            return match[0]
        counts["url-credentials"] += 1
        return match[1] + mark("url-credentials") + "@"

    def assignment(match):
        value = match["value"]
        bare = value.strip("\"'").rstrip(",;)}].")
        if (
            not bare
            or value.lstrip("\"'").startswith("[redacted:")
            or bare.lower() in LITERALS
            or re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}", bare)
            or (bare.isdigit() and match["key"].lower().endswith("tokens"))
        ):
            return match[0]
        quote = value[0] if value[0] in "\"'" else ""
        if not quote and bare.lower() in PROSE and " " in match["sep"]:
            return match[0]
        counts["assignment"] += 1
        tail = "" if quote else value[len(value.rstrip(",;)}]")) :]
        return (
            match["key"] + match["sep"] + quote + mark("assignment") + (quote or tail)
        )

    def flag(match):
        if match[2].startswith("[redacted:") or match[2].lower() in PROSE:
            return match[0]
        counts["assignment"] += 1
        return match[1] + mark("assignment")

    def cards(match):
        groups = list(re.finditer("[0-9]+", match[0]))
        output, position, index = [], 0, 0
        while index < len(groups):
            digits, found = "", None
            for end in range(index, len(groups)):
                digits += groups[end][0]
                if len(digits) > 19:
                    break
                if len(digits) >= 13 and card(digits):
                    found = end
            if found is None:
                index += 1
                continue
            counts["payment-card"] += 1
            output += [
                match[0][position : groups[index].start()],
                mark("payment-card"),
            ]
            position = groups[found].end()
            index = found + 1
        return "".join(output) + match[0][position:]

    def phone(match):
        if match[0].startswith("+") and not (
            8 <= sum(char.isdigit() for char in match[0]) <= 15
        ):
            return match[0]
        counts["phone"] += 1
        return mark("phone")

    def labeled(match):
        counts["phone"] += 1
        return match[1] + mark("phone")

    text = PRIVATE_KEY.sub(replace("private-key"), text)
    text = AUTHORIZATION.sub(authorization, text)
    text = COOKIE.sub(cookie, text)
    text = URL.sub(url, text)
    text = JWT.sub(replace("jwt"), text)
    text = API_KEY.sub(replace("api-key"), text)
    text = ASSIGNMENT.sub(assignment, text)
    text = FLAG.sub(flag, text)
    text = _passphrases(text, counts)
    text = EMAIL.sub(replace("email"), text)
    text = DIGITS.sub(cards, text)
    text = PHONE.sub(phone, text)
    return LABELED_PHONE.sub(labeled, text)


def _passphrases(text, counts):
    """An unquoted value on its own config line can contain spaces."""
    return re.sub(
        r"(?m)^([ \t]*(?:- |export )?[A-Za-z0-9_.-]{1,60}[ ]?[:=][ ]?"
        r"\[redacted:assignment\])[^\S\n]+[^\n]+$",
        r"\1",
        text,
    )


def redact(text):
    counts = Counter()
    result = _scan(text, counts)
    folded = unicodedata.normalize("NFKC", text)
    if folded != text:
        other = Counter()
        candidate = _scan(folded, other)
        if other.total() > counts.total():
            return candidate, other
    return result, counts


def sanitize(text, *, multiline=False):
    """Return inert text plus counts per class. Never return a removed value."""
    return redact(clean(text, multiline=multiline))
