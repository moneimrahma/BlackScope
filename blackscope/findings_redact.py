"""Remove supported secret classes and display controls before anything is stored.

Matching runs on a folded copy that has the same length as the text, so lookalike
characters cannot hide a key. Only the matched spans of the original are replaced.
"""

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
INVISIBLE = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0f\uffa0"
    "\U000e0100-\U000e01ef]"
)
LOOKALIKES = str.maketrans(
    "\u0430\u0435\u043e\u0440\u0441\u0445\u0443\u0455\u0456\u0501\u051d\u043a\u0442"
    "\u0410\u0415\u041e\u0420\u0421\u0425\u0423\u0405\u0406\u041a\u0422\u0412\u041d"
    "\u03b1\u03b5\u03bf\u03c1\u03ba\u03b9\u03c4\u03bd\u0391\u0395\u039f\u03a1\u039a\u0399\u03a4"
    "\u0131\u017f\u201c\u201d\u201e\u201f\u2018\u2019\u201a\u201b"
    "\u2010\u2011\u2012\u2013\u2014\u2015\u2212\u2192\u2236",
    'aeopcxysidwktAEOPCXYSIKTBHaeopkitvAEOPKITis""""\x27\x27\x27\x27------->:',
)

PRIVATE_KEY = re.compile(
    r"(?i)-{4,5} ?BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)? ?-{4,5}.*?"
    r"(?:-{4,5} ?END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)? ?-{4,5}|\Z)",
    re.S,
)
URL = re.compile(
    r"(?i)(?<![a-z0-9+.-])[a-z][a-z0-9+.-]{1,30}://("
    r"[^\s/:@\"'<>]{0,200}:(?![0-9]{1,5}(?:[/?#\s]|\Z))[^\s<>]{1,2000}|"
    r"[^\s/?#@\"'<>]{1,2000})@"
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
BARE_SCHEME = re.compile(
    r"(?i)(?<![a-z0-9])(?:bearer|basic)\s{1,5}"
    r"((?=[a-z0-9._~+/=-]{0,200}[0-9=])[a-z0-9._~+/-]{8,}+=*+)"
)

KEY_WORDS = (
    r"pass[ ._-]?(?:word|wd|phrase|code)|pwd|secret|token|credential|"
    r"(?:api|access|private|account|shared|master|storage|signing|encryption|auth|"
    r"service|session|client)[ ._-]{0,2}key|(?<![a-z])pass(?=[ ]?=|[_-]|[0-9]*\s?=)|"
    r"(?<=[a-z0-9][_-])pass(?![a-z])"
)
HEADER_WORDS = r"authorization|cookies?2?"
SENSITIVE = rf"(?:{KEY_WORDS}|{HEADER_WORDS})"
CLOSE = r"(?:\\{0,3}[\"'`]|\*{1,2}|\]|%5d){0,4}"
SEPARATOR = r"(?::=|=>|->|={1,3}|:(?![:/]))"
KEY = re.compile(
    rf"(?i)(?P<word>{SENSITIVE})"
    r"(?P<tail>[a-z0-9_-]{0,40}(?:\.[a-z0-9_-]{1,40}){0,3})"
    r"(?P<more>(?: {1,2}(?:\([^()\n]{0,40}\)|\[[^\[\]\n]{0,40}\]|[a-z0-9_-]{1,20})){0,3})"
    r"(?:\.{2,40})?"
    rf"(?P<close>{CLOSE})[^\S\n]{{0,5}}"
    rf"(?:(?P<sep>{SEPARATOR})|(?P<comma>,)(?=\s{{0,5}}\\{{0,3}}[\"'`]))"
)
QUERY = re.compile(
    r"(?i)[?&](?:sig|signature|x-amz-signature|key|auth|code|sid|sessionid)="
    r"([^\s&#\"'<>]+)"
)
NAMED = re.compile(
    r"(?i)\\{0,3}[\"']?(?:name|key|header|field|id)\\{0,3}[\"']?\s{0,5}[:=]\s{0,5}"
    rf"\\{{0,3}}[\"'][a-z0-9_ .-]{{0,40}}?{SENSITIVE}[a-z0-9_ .-]{{0,40}}\\{{0,3}}[\"']"
    r"\s{0,20},?\s{0,20}\\{0,3}[\"']?value\\{0,3}[\"']?\s{0,5}[:=]\s{0,5}"
)
VALUED = re.compile(
    r"(?i)[\"']value\\{0,3}[\"']\s{0,5}:\s{0,5}(\\{0,3}[\"'])((?:(?!\1).){0,4000}?)\1"
    r"\s{0,20},\s{0,20}\\{0,3}[\"'](?:name|key)\\{0,3}[\"']\s{0,5}:\s{0,5}"
    rf"\\{{0,3}}[\"'][a-z0-9_ .-]{{0,40}}?{SENSITIVE}"
)
ELEMENT = re.compile(
    rf"(?i)<[a-z0-9_:.-]{{0,40}}?{SENSITIVE}[a-z0-9_:.-]{{0,40}}(?:\s[^<>]{{0,200}})?>"
    r"([^<]+)"
)
CELL = re.compile(
    rf"(?i)\|[^|\n]{{0,60}}?{SENSITIVE}([^|\n]{{0,40}})\|([^|\n]+)(?=\||$)", re.M
)
FLAG = re.compile(
    rf"(?i)(?<![a-z0-9-])--?[a-z0-9_-]{{0,40}}?(?:{KEY_WORDS})[a-z0-9_-]{{0,40}}"
    r"[^\S\n]{1,5}(?![-=:|])(?=\S)"
)
USER_FLAG = re.compile(
    r"(?i)(?<!\S)(?:-u|--user|--proxy-user)[ =]{0,3}[\"']?[^\s:\"']{1,100}:([^\s\"']+)|"
    r"\bmysql[a-z]{0,8}\b[^\n|;]{0,200}?\s-p([^\s]+)"
)
STATED = re.compile(
    r"(?i)(?:password|passphrase|passcode|pwd|secret|token) (?:is|was) "
    r"([\"'`][^\"'`\n]+|(?=\S{0,60}[0-9])(?=\S{0,60}[a-z])\S{6,})|"
    r"(?<![a-z0-9])(?:passwd|pwd|[a-z0-9_]{0,40}_(?:key|token|secret|password)) "
    r"((?=[^\s:=]{0,60}[0-9])(?=[^\s:=]{0,60}[a-z])[^\s:=]{8,})"
)
EMAIL = re.compile(
    r"[^\s@<>()\[\]{},;:\"'/\\=|&?]{1,64}(?:\\?@|%40)"
    r"(?:[^\W_](?:[\w-]{0,62})\.){1,8}(?:xn--[a-z0-9-]{2,59}|[^\W\d_]{2,24})(?![\w-])",
    re.I,
)
DIGITS = re.compile(r"(?<![0-9A-Za-z])[0-9](?:[ -]{0,2}[0-9]){12,}+(?![0-9A-Za-z])")
PHONE = re.compile(
    r"(?<![\w+])\+[0-9]{1,3}(?:[ .-]?\(?[0-9]{1,4}\)?){2,6}(?![\w-])|"
    r"(?<![\w.+-])(?:1[ .-])?(?:\([0-9]{3}\) ?|[0-9]{3}([ .-]))[0-9]{3}[ .-][0-9]{4}"
    r"(?![\w-]|\.[0-9])|"
    r"(?<![\w.+-])0[0-9]{2,4}[ -][0-9]{3,4}[ -][0-9]{3,4}(?![\w-]|\.[0-9])"
)
LABELED_PHONE = re.compile(
    r"(?i)(?<![a-z0-9])(?:phone|telephone|tel|mobile|mob|cell|fax)"
    r"(?: ?(?:number|no\.?))?(?: ?\([a-z ]{1,20}\))?"
    r"[\"']?\s{0,3}[:=]?\s{0,3}[\"']?(\(?[0-9](?:[ ().-]{0,2}[0-9]){6,14})(?![\w-])"
)

COMMON = frozenset(
    "a an and are as at be been being but by can cannot could does during for from had has "
    "have if in into is it its likely may might missing must never no not of on only or "
    "remains should so stored that the their then there they this to until was were when "
    "where which while who will with within without would you your".split()
)
SCHEMES = frozenset(
    "apikey aws4 basic bearer digest hawk hoba mutual negotiate ntlm oauth scram "
    "signature token vapid".split()
)
DESCRIPTIVE = frozenset(
    "age algorithm algorithms attempts audience authentication check checks checking "
    "complexity count counts detected detection disabled disclosure enabled encryption "
    "endpoint entropy expiration expired expires expiry exposed exposure field fields file "
    "files format generation handling hashing hint history input issue issuer leak leakage "
    "leaked length lifetime limit limits logged management manager missing name names "
    "path policies policy prompt requirement requirements required reset reuse reused "
    "revocation risk rotation rule rules scanner scanning scope scopes status storage "
    "store stored strength theft ttl type types uri url usage validation verification "
    "version vulnerability".split()
)
SOURCE_FILES = frozenset(
    "c cfg conf cpp cs css go h html ini java js json jsx kt lock md php py rb rs sarif "
    "scala sh sql swift toml ts tsx txt xml yaml yml".split()
)
LITERALS = frozenset(
    "disabled empty enabled false missing n/a nil no none null optional required true "
    "undefined unknown unset yes".split()
)
WORD = re.compile(
    r"(?:[A-Z]?[a-z]{0,14}|[A-Z]{2,6}|HttpOnly|SameSite|[0-9]{1,4})(?:['-][a-z]{1,14})*"
)
MARKER = re.compile(r"\[redacted:[a-z-]{1,20}\]")
QUOTE = re.compile(r"(\\{0,3})([\"'`])")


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
    return unicodedata.normalize("NFC", INVISIBLE.sub("", kept)).strip()


def fold(text):
    """Return a plain copy of the same length, for matching only."""
    if text.isascii():
        return text

    def plain(char):
        if char.isascii():
            return char
        parts = unicodedata.normalize("NFKD", char)
        if len(parts) == 1 or all(map(unicodedata.combining, parts[1:])):
            char = parts[0]
        return " " if char.isspace() and char != "\n" else char

    return "".join(map(plain, text)).translate(LOOKALIKES)


def mark(kind):
    return f"[redacted:{kind}]"


def prose(value, needed):
    """Recognize a plain sentence, so ordinary findings stay readable."""
    words = [word.strip(".,;:!?()\"'") for word in value[:400].split()]
    words = [word for word in words if word]
    return (
        len(words) >= 4
        and words[0].lower() not in SCHEMES
        and all(map(WORD.fullmatch, words[:-1] if len(value) > 400 else words))
        and sum(word.lower() in COMMON for word in words) >= needed
    )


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


def _line(text, start):
    end = text.find("\n", start)
    return len(text) if end < 0 else end


def _skip(text, start):
    while start < len(text) and text[start] in " \t":
        start += 1
    return start


def _quoted(text, start, quote):
    """Return where a quoted value ends. The same escaping must close it."""
    slashes, char = quote[1], quote[2]
    position = start
    while True:
        position = text.find(char, position)
        if position < 0 or (
            char != "`" and slashes == "" and _blank(text, start, position)
        ):
            return _line(text, start), False
        before = position
        while before > start and text[before - 1] == "\\":
            before -= 1
        count = position - before
        if slashes:
            closes = count <= len(slashes)
        else:
            closes = count % 2 == 0
        if closes and text[position + 1 : position + 2] == char == "'":
            position += 2
            continue
        if closes:
            return position - (len(slashes) and count), True
        position += 1


def _blank(text, start, end):
    """A quote that spans an empty line was never closed."""
    return text.find("\n\n", start, end) >= 0


def _bracketed(text, start):
    depth = 0
    for position in range(start, min(len(text), start + 4000)):
        if text[position] in "[{(":
            depth += 1
        elif text[position] in "]})":
            depth -= 1
            if depth == 0:
                return position + 1
    return len(text)


def _block(text, start):
    """A value below its key: the next line, then deeper or listed lines."""
    position = start
    while position < len(text):
        line = _skip(text, position)
        if line > position or text[line : line + 1] == "-" or position == start:
            position = min(_line(text, position) + 1, len(text))
        else:
            break
    return position - (position > start and text[position - 1] == "\n")


def _listed(text, start, end):
    """End an unquoted key=value early only where another field clearly begins."""
    first = re.compile(r"\S+").match(text, start, end)
    stop = first.end()
    for match in re.compile(r"([;&,]\s{0,3})[A-Za-z_][\w .\[\]%-]{0,40}=").finditer(
        text, start, stop
    ):
        return match.start()
    if match := re.compile(r";\s{0,3}[A-Za-z_][\w .-]{0,40}=").search(text, start, end):
        end = match.start()
    word = text[start:stop]
    strong = not word.isalpha() or not (word.islower() or word.istitle())
    for match in re.compile(r"\s+(\S+)").finditer(text, start, end):
        following = match[1]
        if re.match(r"-{1,2}[A-Za-z]|[A-Za-z_][\w.-]{0,40}=", following) or (
            strong and following.strip(".,;:!?").lower() in COMMON
        ):
            return match.start()
    return end


class Scan:
    """Apply one pass at a time to the text and its folded copy."""

    def __init__(self, text):
        self.text, self.plain = text, fold(text)
        self.counts = Counter()

    def apply(self, spans):
        """Replace (start, end, class) spans. They are ordered and never overlap."""
        texts, plains, position = [], [], 0
        for start, end, kind in spans:
            if start < position or start >= end:
                continue
            if MARKER.fullmatch(self.plain[start:end].strip(" .,;)}]\n") + "]"):
                continue
            self.counts[kind] += 1
            for source, output in ((self.text, texts), (self.plain, plains)):
                output += [source[position:start], mark(kind)]
            position = end
        if position:
            self.text = "".join([*texts, self.text[position:]])
            self.plain = "".join([*plains, self.plain[position:]])

    def matches(self, pattern, kind, *groups):
        def spans():
            for match in pattern.finditer(self.plain):
                group = next((g for g in groups if match[g] is not None), 0)
                yield *match.span(group), kind

        self.apply(spans())

    def value(self, start, *, label, header, outer=""):
        """Find the whole value that starts here, or None if it is not a secret."""
        text, begin = self.plain, _skip(self.plain, start)
        end = _line(text, begin)
        rest = text[begin:end]
        if not rest.strip() or re.fullmatch(r"[|>][+-]?[0-9]?\s*", rest):
            begin = min(end + 1, len(text))
            while begin < len(text) and text[begin] == "\n":
                begin += 1
            if begin >= len(text) or prose(text[begin : _line(text, begin)], 1):
                return None
            return _skip(text, begin), _block(text, begin)
        if outer and (found := text.find(outer, begin, end)) >= 0:
            return begin, found
        quote = QUOTE.match(text, begin)
        if quote and not (header and label):
            finish, closed = _quoted(text, quote.end(), quote)
            after = text[finish + len(quote[0]) :][:1] if closed else ""
            joined = re.compile(r"\s{0,3}[+.&]\s{0,3}[\"'`$A-Za-z]").match(
                text, finish + len(quote[0])
            )
            if after.isalnum() or (closed and joined and not quote[1]):
                return begin, end
            inner = text[quote.end() : finish].strip().lower()
            return None if self.harmless(inner) else (quote.end(), finish)
        if text[begin] in "[{(" and not MARKER.match(text, begin):
            return begin, _bracketed(text, begin)
        whole = rest.strip().lower()
        if (
            self.harmless(whole.rstrip(".,;"))
            or self.harmless(whole.rstrip(".,;)}]"))
            or prose(rest, 1 if header else 2)
        ):
            return None
        if header:
            while end < len(text) and text[end + 1 : end + 2] == " ":
                end = _line(text, end + 1)
            return begin, end
        if label:
            return begin, end
        return begin, _listed(text, begin, end)

    @staticmethod
    def harmless(value):
        return (
            not value
            or value in LITERALS
            or re.fullmatch(r"\$\{[a-z_][a-z0-9_]*\}|\*{3,}|s[0-9]{3,5}", value)
        )

    def keys(self, header):
        text = self.plain
        words = re.compile(rf"(?i)(?:{HEADER_WORDS})")
        position = 0
        while match := KEY.search(text, position):
            position = match.end("word")
            if bool(words.fullmatch(match["word"])) is not header:
                continue
            tail, more = match["tail"], match["more"]
            if header and (tail or more):
                continue
            if not header and self.describes(tail, more):
                continue
            start = match.end()
            before = text[max(0, match.start() - 60) : match.start()]
            quoted = re.search(r"\\{0,3}[\"'`]$|[\"'`][\w.\[-]{1,60}$", before)
            closed = re.search(r"[\"'`]", match["close"])
            if match["comma"] and not (
                closed and re.search(r"\(\s*[\"'][\w.-]*$", before)
            ):
                continue
            outer = ""
            if header and quoted and not closed:
                found = re.search(r"\\{0,3}[\"'`](?=[\w.\[-]{0,60}$)", before)
                outer = found[0]
            sign = match["sep"] or ""
            if (
                not header
                and re.search(r"[?&][\w.\[\]%-]{0,60}$", before)
                and sign == "="
            ):
                query = re.compile(r"[^\s&#\"'<>]+").match(text, start)
                span = query.span() if query else None
                if span and self.harmless(query[0].lower()):
                    span = None
            else:
                span = self.value(
                    start, label=sign == ":" and not closed, header=header, outer=outer
                )
                if span and re.search(r"tokens$", (match["word"] + tail).lower()):
                    if re.fullmatch(r"[0-9]+\W*", text[span[0] : span[1]]):
                        span = None
            if span and span[0] < span[1]:
                yield *span, "header" if header else "assignment"
                position = max(position, span[1])

    @staticmethod
    def describes(tail, more):
        """Keys such as "password policy" name a topic and not a secret."""
        if re.match(r"(?i)(?:i[sz](?:er|ed|ation|ing)|ary|less|ly)", tail):
            return True
        spread = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", tail)
        attached = re.split(r"[ _.-]+", spread.lower())
        if "." in tail and attached[-1] in SOURCE_FILES:
            return True
        return attached[-1] in DESCRIPTIVE or any(
            word in DESCRIPTIVE for word in re.findall("[a-z]+", more.lower())
        )

    def following(self, pattern, kind):
        """Take the value that comes directly after each match."""
        for match in pattern.finditer(self.plain):
            quote = QUOTE.match(self.plain, match.end())
            if quote:
                yield quote.end(), _quoted(self.plain, quote.end(), quote)[0], kind
            elif found := re.compile(r"[^\s<>]+").match(self.plain, match.end()):
                if found[0].lower() not in COMMON | DESCRIPTIVE | LITERALS:
                    yield *found.span(), kind

    def cells(self):
        for match in CELL.finditer(self.plain):
            value = match[2].strip()
            if (
                set(value) <= set("-: ")
                or self.describes("", match[1])
                or self.harmless(value.lower())
                or prose(value, 1)
            ):
                continue
            start = match.start(2) + len(match[2]) - len(match[2].lstrip())
            yield start, start + len(value), "assignment"

    def cards(self):
        for match in DIGITS.finditer(self.plain):
            groups = list(re.finditer("[0-9]+", match[0]))
            index = 0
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
                yield (
                    match.start() + groups[index].start(),
                    match.start() + groups[found].end(),
                    "payment-card",
                )
                index = found + 1

    def urls(self):
        for match in URL.finditer(self.plain):
            if match[1].lower() != "git":
                yield *match.span(1), "url-credentials"

    def phones(self):
        for match in PHONE.finditer(self.plain):
            digits = sum(char.isdigit() for char in match[0])
            if not match[0].startswith("+") or 8 <= digits <= 15:
                yield *match.span(), "phone"

    def run(self):
        self.matches(PRIVATE_KEY, "private-key")
        self.apply(self.keys(True))
        self.apply(self.following(NAMED, "assignment"))
        self.matches(VALUED, "assignment", 2)
        self.apply(self.urls())
        self.matches(JWT, "jwt")
        self.matches(API_KEY, "api-key")
        self.apply(self.keys(False))
        self.matches(ELEMENT, "assignment", 1)
        self.apply(self.cells())
        self.apply(self.following(FLAG, "assignment"))
        self.matches(USER_FLAG, "assignment", 1, 2)
        self.matches(QUERY, "assignment", 1)
        self.matches(STATED, "assignment", 1, 2)
        self.matches(BARE_SCHEME, "header", 1)
        self.matches(EMAIL, "email")
        self.apply(self.cards())
        self.apply(self.phones())
        self.matches(LABELED_PHONE, "phone", 1)
        return self.text, self.counts


def redact(text):
    return Scan(text).run()


def sanitize(text, *, multiline=False):
    """Return inert text plus counts per class. Never return a removed value."""
    return redact(clean(text, multiline=multiline))
