"""Remove supported secret formats and display controls before anything is stored.

Matching runs on a folded copy that has the same length as the text, so lookalike
characters cannot hide a key. Only the matched spans of the original are replaced.
Each pass knows one structure: tables, markup, name and value fields, assignments.
This is a safety net. possible_secret says when the result still looks doubtful.
"""

import html
import re
import unicodedata
from bisect import bisect_right
from collections import Counter

from .findings_words import (
    EXTENSIONS,
    ODD,
    PLAIN,
    bare,
    familiar,
    guessable,
    kind,
    location,
    prose,
    random_looking,
    switches,
    words,
)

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
    "Redaction removes only the secret formats that docs/findings.md lists. It does not "
    "recognize personal names, postal addresses, confidential facts or encoded secrets. "
    "Other secrets can remain, also in items that are not marked."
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
    "\u2010\u2011\u2012\u2013\u2014\u2015\u2212\u2192\u2236"
    "\u2500\u2501\u2502\u2503\u2550\u2551\u253c\u251c\u2524\u256a\u2560\u2563",
    'aeopcxysidwktAEOPCXYSIKTBHaeopkitvAEOPKITis""""\x27\x27\x27\x27------->:'
    "--||=|++++++",
)

PRIVATE_KEY = re.compile(
    r"(?i)-{4,5} ?BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)? ?-{4,5}.*?"
    r"(?:-{4,5} ?END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)? ?-{4,5}|\Z)",
    re.S,
)
PUTTY = re.compile(
    r"Private-Lines: ?[0-9]{1,4}\n((?:(?!Private-MAC)[^\n]{1,200}(?:\n|\Z)){1,200})"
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

LOGIN_WORDS = (
    r"pass[ ._-]?(?:word|wd|phrase|code)|pwd|"
    r"(?<![a-z])(?:require|store|key|ssh|user|db|root|admin|my|ssl|smtp|mail|login|ftp)"
    r"pass(?![a-z])|(?<=[a-z0-9][_-])pass(?![a-z])|(?-i:(?<=[a-z0-9])Pass(?![a-z]))|"
    r"(?<![a-z])pass(?=[_-]|[0-9]{0,3}\\{0,3}[\"'`]?\]?\s{0,3}(?:=|:|,\s{0,3}[\"'])|</)"
)
KEY_WORDS = (
    rf"{LOGIN_WORDS}|(?<!lib)secret|token|credential|(?<![a-z])creds?(?![a-z])|(?<![a-z])psk(?![a-z])|"
    r"(?:api|access|private|account|shared|master|storage|signing|encryption|auth|"
    r"service|session|client|subscription)[ ._-]{0,2}key"
)
HEADER_WORDS = r"authorization|cookies?2?"
SENSITIVE = rf"(?:{KEY_WORDS}|{HEADER_WORDS})"
CLOSE = r"(?:\\{0,3}[\"'`]|</[a-z]{1,10}>|\*{1,2}|\]|>|%5d){0,4}"
SEPARATOR = (
    r"(?::\s?=>|:=|=>|->|<<<|[?+/~!|.]?={1,3}|~(?=\s)|(?<=\s)>(?=\s)|:(?!:|//)|:{2,3}(?=\s)|%3[ad]|"
    r"(?<=\s)-{1,2}(?=\s)|\.{4,40}(?=\s))"
)
# Every key word contains one of these. Text without any skips the slow passes.
HEADER_HINTS = ("authorization", "cookie")
HINTS = ("pass", "pwd", "secret", "token", "cred", "key", "psk", "bearer")
KEY = re.compile(
    rf"(?i)(?P<word>{SENSITIVE})"
    r"(?P<tail>[a-z0-9_-]{0,40}(?:\.[a-z0-9_-]{1,40}){0,3})"
    r"(?P<more>(?: {1,2}(?:\([^()\n]{0,60}\)|\[[^\[\]\n]{0,40}\]|[\w./'&#-]{1,40}(?:\([0-9, ]{1,9}\))?)){0,8})"
    r"(?:\.{2,40})?"
    rf"(?P<close>{CLOSE})(?:\s?\{{[^{{}}\n]{{1,30}}\}})?[^\S\n]{{0,12}}"
    rf"(?:(?P<sep>{SEPARATOR})|(?P<comma>,)(?=\s{{0,5}}\\{{0,3}}[\"'`]))"
)
NAMED_KEY = (
    rf"[\w .:\[\]/-]{{0,60}}?(?:{SENSITIVE}|(?<![a-z])pass(?![a-z]))[\w .:\]-]{{0,40}}"
)
SHORT_PAIR = re.compile(
    rf"(?i)[\"']k[\"']\s{{0,3}}:\s{{0,3}}[\"']{NAMED_KEY}[\"']\s{{0,3}},\s{{0,3}}"
    r"[\"']v[\"']\s{0,3}:"
)
NAME_FIELD = re.compile(
    r"(?i)(?<![a-z])(?:(?:parameter|variable|setting|property|header|field|env|option)"
    r"[ _-]?(?:name|key)?|name|key|id|label|type|class)[\"'`\\]{0,5}\s{0,5}"
    rf"(?:[:=]|=>)\s{{0,5}}(?:\\{{0,3}}[\"'`]{NAMED_KEY}\\{{0,3}}[\"'`]|"
    rf"{NAMED_KEY}(?=\s*(?:[,;\n]|\Z)))"
    rf"|--name[ =]{{1,3}}[\"']?[\w./-]{{0,60}}?(?:{KEY_WORDS})[\w./-]{{0,40}}[\"']?"
    rf"|(?<![a-z])(?:variable|output|resource)[^\S\n]{{1,5}}\"{NAMED_KEY}\"\s{{0,5}}(?=\{{)"
)
FORM_PART = re.compile(
    rf"(?i)content-disposition:[^\n]{{0,80}}\bname=\"{NAMED_KEY}\"[^\n]{{0,80}}\n"
    r"(?:content-type:[^\n]{0,80}\n)?\n"
)
VALUE_FIELD = re.compile(
    r"(?i)(?<![a-z])(?:(?:parameter|secret|default|env|current|new|old|raw|plain|header|"
    r"field|setting|property|variable|initial)[ _-]?)?(?:value|content|string|default|val|example|"
    r"plaintext|data)[\"'`\\]{0,5}(?:\s{0,5}(?:=>|[:=])|(?<=--value)[ ])\s{0,5}"
)
TAG = re.compile(r"<(/?)([A-Za-z][\w:.-]{0,60})((?:\s[^<>]{0,2000})?)>")
TAG_NAME = re.compile(rf"(?i)[\w:.-]*?(?:{KEY_WORDS}|(?<![a-z])pass(?![a-z]))[\w:.-]*")
TAG_LABEL = re.compile(
    rf"(?i)\s(?:name|id|key|type|class)\s?=\s?[\"'][^\"'<>]{{0,60}}?(?:{KEY_WORDS})"
)
TAG_VALUE = re.compile(r"(?i)\svalue\s?=\s?([\"'])([^\"'<>]+)")
LABEL = re.compile(
    rf"(?i)(?P<word>{KEY_WORDS}|(?<![a-z])pass(?![a-z]))(?P<tail>[\w-]{{0,40}})"
)
CONNECTS = frozenset(
    "is was are were be been has have now set to changed from equals either value the of "
    "as new old current turned out reads plain text clear encrypted by for in with reset updated".split()
)
QUOTED = re.compile(
    rf"(?i)(?P<word>{SENSITIVE})(?P<tail>[a-z0-9_.-]{{0,40}})(?P<gap>(?:[^\S\n]|=>\n?|"
    r"[,;:=>(\[{@&|~)\]}\"'`]|N(?=')|s:[0-9]{1,6}:|string\([0-9]{1,6}\)|</?[a-z]{1,10}>|"
    rf"\b(?:{'|'.join(sorted(CONNECTS))}|or|and)\b){{0,16}})(?P<quote>\\{{0,3}}[\"'`])(?=[^\s])"
)
CHAIN = re.compile(
    r"\s{0,3}(?:->|=>|\|\||\?\?|\bor\b|\band\b|\bto\b|:|\+|&|\\|(?P<list>,))(?:\s{0,5}\\?\n)?"
    r"\s{0,8}(?P<quote>\\{0,3}[\"'`])"
)
STATED = re.compile(
    rf"(?i)(?P<word>{KEY_WORDS})(?P<tail>[a-z0-9_-]{{0,40}})"
    r"[\"'`]?(?:[^\S\n]{1,20}(?=\S)|(?=[(\[]))"
)
CONFIGURES = re.compile(
    r"(?i)(?:^|\n)[\s>$#+-]*(?:(?:env|setenv|export|enable|set(?: -[a-z]{1,3}){0,2})\s+)?$|"
    r"(?:login|user(?:name)?)\s*(?:[/&]\s*|\s\S{1,60}\s+(?:\S*-)?)$"
)
STATEMENTS = re.compile(
    r"(?i)\b(?:identified\s+(?:with\s+\S{1,60}\s+)?(?:by|as)\s+(?:password\s+)?(?=[\"'])|"
    r"(?-i:IDENTIFIED\s+(?:WITH\s+\S{1,60}\s+)?(?:BY|AS)\s+))[\"']?([^\s\"';]+)|"
    r"[\"']([^\"'\n]{3,200})[\"']\s*={2,3}\s*[\w.]{0,40}(?:password|passwd|secret|token|key)|"
    r"\bassert\w{0,20}\(\s*[\"']([^\"'\n]{3,200})[\"'],[^\"'\n]{0,40}(?:password|secret|token)|"
    r"\b(?:credentials?|auth)\s*[=:]?\s*[(\[]\s*[\"'][^\"'\n]{0,100}[\"']\s*,\s*[\"']([^\"'\n]+)|"
    r"\bjdbc:oracle:[a-z]{2,6}:([^\s@/]{1,60}/\S{1,200})@|"
    r"(?<!\S)-pass(?:in|out)?\s+pass:([^\s]+)|securestring\s+[\"']([^\"'\n]+)|"
    r"\bauth\s+(?:plain|login)\s+(\S{6,})|"
    r"\blogin:\s{1,3}[\w.@-]{1,60}[:/](?!/|[0-9]+\b)(\S+)|"
    r"cookie\w{0,20}\(\s*[\"'][^\"'\n]{1,60}[\"']\s*,\s*[\"']([^\"'\n]+)|"
    r"[\"']([^\"'\n]{3,200})[\"']\.equals\w{0,12}\([\w.]{0,40}(?:password|secret|token|key)|"
    r"(?:^|\n)(?:[<>CS:]{1,2}\s)?user\s+\S+\s*\n[^\n]{0,80}\n?(?:[<>CS:]{1,2}\s)?pass\s+(\S+)|"
    r"\+ok[^\n]{0,80}\n(?:[<>CS:]{1,2}\s)?pass\s+(\S+)"
)
INSERTS = re.compile(
    r"(?i)\binsert\s+into\s+[^\s(]{1,80}\s*\(([^()]{1,2000})\)\s*values\s*(?=\()"
)
LITERAL = re.compile(
    r"\s*(?:[NnEe]?'((?:[^']|'')*)'|\"([^\"]*)\"|([^,()'\"]*))\s*([,)])"
)
SCHEMA = re.compile(r"(?i)[\"']?(?:type|format|required|enum|min_?length)[\"']?\s?:")
HEREDOC = re.compile(r"<<[-~]?\s{0,3}\\?[\"']?([A-Za-z_]\w{0,40})")
BLOCK_SCALAR = re.compile(r"(?:[!&][\w!.:/-]*\s+)*[|>][+-]?[0-9]?[+-]?\s*(?:#.*)?")
TYPED = re.compile(
    r"&?(?:'static )?(?:str|string|int|bytes|char|text|any|object|secretstr|"
    r"optional\[\w+\])(?:\s?\|\s?\w+)?\s{0,3}=\s{0,3}",
    re.I,
)
PLACEHOLDER = re.compile(
    r"\$?\{\{[^{}\n]{1,80}\}\}|\$\{[a-z_][\w.]*\}|\$[a-z_]*(?:pass|secret|token|key|cred|auth)[a-z_]*|"
    r"\*{3,}|x{4,}|\.{3}|\?|%s|\$[0-9]|s[0-9]{3,5}|"
    r"[\[<(]?(?:redacted|removed|hidden|masked|omitted|filtered)[\])>]?",
    re.I,
)
ANGLED = re.compile(r"[<\[]([a-z][a-z0-9 _-]{1,40})[>\]]", re.I)
CODE = re.compile(
    r"(?:await |new |not |!)?[A-Za-z_$][\w$]*(?:(?:\.|->|::|\?\.)[A-Za-z_$][\w$]*|"
    r"\[[\"']?[A-Za-z_]\w*[\"']?\]|\((?P<arguments>[^()]*(?:\([^()]*\))?[^()]*)\))+[;,)}\s]*"
)
READS = re.compile(
    r"(?i)(?:get|env|fetch|param|parameter|item|header|prompt|input|read|getpass|resolve|"
    r"lookup|require|find|cookie|query|field)\w{0,20}\($"
)
QUERY = re.compile(
    r"(?i)[?&;](?:sig|signature|x-amz-signature|key|auth|code|sid|session_?id|jsessionid)="
    r"([^\s&#\"'<>?]+)|"
    r"(?<![a-z])(?:phpsessid|jsessionid|asp\.net_sessionid|connect\.sid|sessionid|"
    r"session_id|_auth)\s?=\s?[\"']?([^\s&#\"'<>;,?]+)|"
    r"(?:--cookie|\s-b)[ =]{1,3}[\"']?(?=[^\s\"'=]{1,60}=)([^\"'\n]+)|"
    r"[\"']auth[\"']\s{0,3}:\s{0,3}[\"']([^\"'\n]+)"
)
FLAG = re.compile(
    rf"(?i)(?<![a-z0-9-])--?[a-z0-9_-]{{0,40}}?(?:{KEY_WORDS}|bearer)[a-z0-9_-]{{0,40}}"
    r"[^\S\n]{1,5}(?:\\\n\s{0,20})?(?![-=:|])(?=\S)|(?<!\S)/pass(?:word)?:(?=\S)"
)
USER_FLAG = re.compile(
    r"(?i)(?<!\S)(?:-u|--user|--proxy-user|-a)[ =]{0,3}[\"']?(?![0-9]+:[0-9]+\b)"
    r"[^\s:\"'/]{1,100}:(?!//)([^\s\"']+)|"
    r"\bmysql[a-z]{0,8}\b[^\n|;]{0,200}?\s-p([^\s]+)|"
    r"\b(?:sshpass|(?:docker|podman|registry|nerdctl)\s+login|rdesktop|(?:evil-)?winrm|"
    r"crackmapexec|netexec|sqlcmd|mongo(?:sh|dump|restore)?|mosquitto_(?:pub|sub))\b"
    r"[^\n|;]{0,200}?\s-p\s{1,3}[\"']?([^\s\"']+)|"
    r"\bredis-cli\b[^\n|;]{0,200}?\s-a\s{1,3}[\"']?([^\s\"']+)|"
    r"\bldap[a-z]{3,8}\b[^\n|;]{0,200}?\s-w\s{1,3}[\"']?([^\s\"']+)|"
    r"\bsmbclient\b[^\n|;]{0,200}?\s-U\s{1,3}[\"']?[^\s%]{1,60}%([^\s\"']+)|"
    r"\bxfreerdp\b[^\n|;]{0,200}?\s/p:([^\s]+)|"
    r"\bnet\s+(?:user|use)\b[^\n|;]{0,100}?\s(?:/user:)?[a-z][\w.\\-]{0,40}\s+(?!/)(\S+)|"
    r"\becho\s+[\"']?[^\s:\"']{1,60}:([^\s\"']+)[\"']?\s{0,3}\|\s{0,3}(?:sudo\s+)?chpasswd|"
    r"\bhtpasswd\b[^\n|;]{0,100}?-\w*b\w*\s+\S+\s+\S+\s+(\S+)"
)
SCHEME_VALUE = re.compile(
    r"(?i)(?<![a-z])authorization[\"'`]?[\s,:=(\[]{1,6}[\"'`]?(?:basic|bearer|token|apikey)"
    r"\s{1,5}([^\s\"'`]{4,})"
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

SCHEMES = frozenset(
    "apikey aws4 basic bearer digest hawk hoba mutual negotiate ntlm oauth scram "
    "signature token vapid".split()
)
DESCRIPTIVE = frozenset(
    "age algorithm algorithms attempts audience authentication autocomplete change changes "
    "check checking checks complexity count counts creation detected detection disabled "
    "disclosure enabled days encryption endpoint endpoints entropy expiration expired expires "
    "expiry exposed exposure failure failures field fields file files flags flow format generation handling "
    "hashing hint hints history input issue issued issuer leak leakage length lifetime limit "
    "limits logged management manager missing name names path policies policy problem prompt "
    "replay requirement requirements required reset resets reuse reused review revocation "
    "risk rotation rule rules scanner scanning scope scopes spraying status storage store "
    "stored strength stuffing theft ttl type types uri url usage validation verification "
    "version vulnerability".split()
)
SOURCE_FILES = frozenset(
    "c cfg conf cpp cs css go h html ini java js json jsx kt lock md patch php py rb rs sarif "
    "scala symbols sh sql swift toml ts tsx txt xml yaml yml".split()
)
LITERALS = frozenset(
    "disabled empty enabled false missing n/a nil no none null optional required true "
    "undefined unknown unset yes".split()
)
WEAK = frozenset(
    "admin administrator changeit changeme default guest letmein password qwerty root "
    "secret test toor welcome".split()
)
# Single words a table may hold in a password column without being one.
CELL_WORDS = LITERALS | frozenset(
    "absent active bad fail failed good hashed high inactive invalid info "
    "low medium n/a ok owner partial pass passed present rejected salted severity strong "
    "unused user valid value weak".split()
)
MARKER = re.compile(r"\[redacted:[a-z-]{1,20}\]")
QUOTE = re.compile(r"(\\{0,3})([\"'`])")
ENTITY = re.compile(r"(?i)&(?:quot|apos|lt|gt|#0*3[49]|#x0*2[27]);|\\u002[27]")
STRICT, LOOSE, TOPIC = range(3)


def hidden(text):
    """Report characters that can alter a terminal or disguise text."""
    return any(unicodedata.category(char) in HIDDEN for char in text)


def clean(text, *, multiline=False, tabs=False):
    if text.isascii() and text.isprintable():
        return text.strip()
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if not tabs:
        text = text.replace("\t", " ")
    if not multiline:
        text = text.replace("\n", " ")
    kept = "".join(
        char
        for char in text
        if char in "\n\t" or unicodedata.category(char) not in HIDDEN
    )
    return unicodedata.normalize("NFC", INVISIBLE.sub("", kept)).strip()


def fold(text):
    """Return a plain copy of the same length, for matching only."""
    text = text.replace("\t", " ")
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


def mark(name):
    return f"[redacted:{name}]"


def harmless(value):
    """A literal, a placeholder or a reference that names a secret but holds none."""
    if len(value) > 200:
        return False
    value = value.strip().strip(",;").strip()
    if not value or value.lower() in LITERALS or PLACEHOLDER.fullmatch(value):
        return True
    found = ANGLED.fullmatch(value)
    return bool(found) and all(
        kind(word) > PLAIN for word in re.split(r"[ _-]", found[1])
    )


def retained(value, strength):
    """Decide if text in the place of a value is ordinary writing instead."""
    if harmless(value) or location(value.strip(" .,;")):
        return True
    if prose(value, topic=strength == TOPIC):
        return True
    if strength == TOPIC and re.fullmatch(r"[A-Za-z_]+", value.strip()):
        return LABEL.search(value) is not None or familiar(value)
    if strength != STRICT and re.fullmatch(r"(?:[\w.-]+/)+", value.strip()):
        return True
    if strength == STRICT or not familiar(value):
        return False
    return strength == TOPIC or len(words(value)) > 1


def topic(tail, more=""):
    """Keys such as "password policy" name a topic and not a secret."""
    spread = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", tail)
    attached = re.split(r"[ _.-]+", spread.lower())
    if "." in tail and attached[-1] in SOURCE_FILES:
        return True
    return any(part in DESCRIPTIVE for part in attached) or any(
        word in DESCRIPTIVE for word in re.findall("[a-z]+", more.lower())
    )


def other_word(tail):
    """Tokenizer, secretary and passwordless only contain a key word."""
    return re.match(r"(?i)(?:i[sz](?:er|ed|ation|ing)|ary|less|ly)", tail)


def label(text):
    """Rate a short cell, element or line that names a secret. None if it does not."""
    if text.lower().endswith("pass") and " " in text:
        return None
    if len(text) > 80 or not (found := LABEL.search(text)) or other_word(found["tail"]):
        return None
    if len(text.split()) > 8 or re.search(r"[=<>]|[.!?]\s", text):
        return None
    return TOPIC if topic(found["tail"], text[found.end() :]) else LOOSE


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


def _quoted(text, start, quote, most=None):
    """Return where a quoted value ends. The same escaping must close it.

    A value longer than most counts as not closed.
    """
    slashes, char = quote[1], quote[2]
    position = checked = start
    last = len(text) if most is None else start + most + len(slashes)
    while True:
        position = text.find(char, position, last + 1)
        # A quote that spans an empty line was never closed. Look at each part once.
        if position < 0 or (
            char != "`" and slashes == "" and text.find("\n\n", checked, position) >= 0
        ):
            return _line(text, start), False
        checked = position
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


def _bracketed(text, start):
    depth = 0
    for match in re.compile(r"[\[{()}\]]").finditer(text, start, start + 4000):
        depth += 1 if match[0] in "[{(" else -1
        if depth == 0:
            return match.end()
    return len(text)


def _listed(text, start, end):
    """End an unquoted key=value early only where another field clearly begins."""
    first = re.compile(r"\S+").match(text, start, end)
    stop = first.end()
    for match in re.compile(
        r"([;&,]\s{0,3}|%26)[A-Za-z_][\w .\[\]%-]{0,40}(?:=|%3[Dd])"
    ).finditer(text, start, stop):
        return match.start()
    if match := re.compile(r";\s{0,3}[A-Za-z_][\w .-]{0,40}=").search(text, start, end):
        end = match.start()
    word = text[start:stop]
    strong = not word.isalpha() or not (word.islower() or word.istitle())
    for match in re.compile(r"\s+(\S+)").finditer(text, start, end):
        following = match[1]
        if re.match(r"-{1,2}[A-Za-z]|[A-Za-z_][\w.-]{0,40}=", following) or (
            strong
            and following.strip(".,;:!?").lower() not in ("and", "or", "not")
            and kind(bare(following)) > PLAIN
            and following.strip(".,;:!?").isalpha()
        ):
            return match.start()
    return end


def _reference(value):
    """Code that reads a value from elsewhere, with no literal of its own."""
    if len(value) > 400 or not CODE.fullmatch(value.strip()):
        return False
    for call in re.finditer(r"[\w$]+\(", value):
        arguments = value[call.end() :].split(")")[0]
        literals = re.findall(r"[\"'`]([^\"'`]*)[\"'`]?", arguments)
        literals = [literal for literal in literals if literal.strip()]
        if literals and (
            len(literals) > 1
            or not READS.search(call[0])
            or not (label(literals[0]) is not None or familiar(literals[0]))
        ):
            return False
    rest = re.sub(r"[\"'`][^\"'`]*[\"'`]", "", value)
    return (
        "(" in value
        or LABEL.search(value) is not None
        or any(kind(word) > PLAIN for word in re.findall(r"[A-Za-z]{3,}", rest))
    )


def _cells(line, start, mark_):
    """Split a line of a table at one character and return the span of each cell."""
    if mark_ == "|":
        pattern = r"()()([^|]*)(?:\||$)"
    else:
        pattern = (
            rf"\s*(?:\"((?:[^\"]|\"\")*)\"|'([^']*)'|([^{mark_}]*))\s*(?:{mark_}|$)"
        )
    spans = []
    position = 0
    for match in re.compile(pattern).finditer(line):
        if (
            match.start() < position
            or match.start() == len(line)
            and match.end() == len(line)
            and spans
            and line[-1:] != mark_
        ):
            continue
        group = next((g for g in (1, 2, 3) if match[g]), 3)
        begin, end = match.span(group)
        while begin < end and line[begin] in " \t*`":
            begin += 1
        while end > begin and line[end - 1] in " \t*`":
            end -= 1
        spans.append((start + begin, start + end))
        position = match.end()
        if len(spans) > 60:
            break
    return spans


BRACE = re.compile(r"\"|(?<=[:,{\[=(\s])'(?:[^'\\\n]|\\.)*'(?=\s*[:,}\])])|[{}]")
STRING = re.compile(r"\"(?:[^\"\\\n]|\\.)*+(\")?")


class Scan:
    """Apply one pass at a time to the text and its folded copy."""

    def __init__(self, text):
        self.text, self.plain = text, fold(text)
        self.counts = Counter()

    def apply(self, spans):
        """Replace (start, end, class) spans. They are ordered and never overlap."""
        texts, plains, position = [], [], 0
        for start, end, name in spans:
            if start < position or start >= end:
                continue
            if MARKER.fullmatch(self.plain[start:end].strip(" .,;)}]\n") + "]"):
                continue
            self.counts[name] += 1
            for source, output in ((self.text, texts), (self.plain, plains)):
                output += [source[position:start], mark(name)]
            position = end
        if position:
            self.text = "".join([*texts, self.text[position:]])
            self.plain = "".join([*plains, self.plain[position:]])

    def matches(self, pattern, name, *groups):
        def spans():
            for match in pattern.finditer(self.plain):
                group = next((g for g in groups if match[g] is not None), 0)
                yield *match.span(group), name

        self.apply(spans())

    # One value after a key

    def value(self, start, strength, *, natural=False, header=False, outer=""):
        """Return the spans of the value that starts here. Empty if it is no secret."""
        text, begin = self.plain, _skip(self.plain, start)
        if outer and text.startswith(outer, begin):
            return []
        if typed := TYPED.match(text, begin):
            begin, natural = typed.end(), False
        if closing := re.compile(
            r"(?:</?[A-Za-z]{1,10}>\s{0,3}){1,4}|\[\][\w.]{1,40}(?=\{)"
        ).match(text, begin):
            begin = closing.end()
        end = _line(text, begin)
        rest = text[begin:end]
        if heredoc := HEREDOC.search(rest):
            return self.heredoc(heredoc[1], end)
        if not rest.strip(" \\") or BLOCK_SCALAR.fullmatch(rest.strip()):
            return self.below(end, _indent(text, start), strength)
        if rest[:3] in ('"""', "'''", "```"):
            finish = text.find(rest[:3], begin + 3)
            return [(begin + 3, len(text) if finish < 0 else finish)]
        escaped = QUOTE.match(text, begin)
        nested = escaped and len(escaped[0]) > len(outer)
        if outer and not nested and (found := text.find(outer, begin, end)) >= 0:
            inner = text[begin:found]
            if self.scheme(inner, header) or not header and retained(inner, strength):
                return []
            return [(begin, found)]
        prefix = re.compile(r"(?:[NnBbUuRrFf]|@|\$)(?=[\"'])").match(text, begin)
        begin = prefix.end() if prefix else begin
        quote = QUOTE.match(text, begin)
        if quote and not (header and natural):
            return self.literal(quote, end, strength, header, natural)
        if text[begin] in "[{(" and not MARKER.match(text, begin):
            finish = _bracketed(text, begin)
            whole = text[begin:finish]
            described = SCHEMA.search(whole[:400]) and all(
                kind(word) > PLAIN for word in re.findall(r"[A-Za-z0-9_]+", whole[:400])
            )
            if (
                described
                or harmless(whole)
                or harmless(rest)
                or natural
                and retained(rest, strength)
            ):
                return []
            return [(begin, max(finish, end) if natural else finish)]
        if (
            harmless(rest)
            or harmless(rest.strip().rstrip(".,;)}]"))
            or self.scheme(rest, header)
        ):
            return []
        first = words(rest[:80])[:1]
        if not (header and first and first[0].lower() in SCHEMES) and retained(
            rest, strength
        ):
            return []
        if not natural and not header:
            opening = re.match(r"[^\s,;)\]}]+", rest)
            if (
                opening
                and opening[0].lower() in LITERALS
                and not re.search(r"[\"'`]", rest)
            ):
                return []
            if _reference(rest):
                return []
        while text[begin:end].endswith("\\") and end < len(text):
            end = _line(text, end + 1)
        if header:
            while end < len(text) and text[end + 1 : end + 2] == " ":
                end = _line(text, end + 1)
            return [(begin, end)]
        if rest.rstrip()[-1:] in tuple("([{"):
            return [
                (
                    begin,
                    max(end, _bracketed(text, begin + rest.rindex(rest.strip()[-1]))),
                )
            ]
        return [(begin, end if natural else _listed(text, begin, end))]

    @staticmethod
    def scheme(value, header):
        """An example such as Bearer <token> or session=<value> holds nothing."""
        if not header or len(value) > 200:
            return False
        parts = re.split(r"[\s;=]+", value.strip().strip("\"'`,;"))
        return (
            len(parts) > 1
            and harmless(parts[-1])
            and all(harmless(part) or kind(part) > PLAIN for part in parts)
        )

    def literal(self, quote, end, strength, header, natural):
        """A quoted value, and the quoted values that continue it."""
        text, begin = self.plain, quote.start()
        finish, closed = _quoted(text, quote.end(), quote)
        after = finish + len(quote[0])
        joined = re.compile(r"\s{0,3}[+.&]\s{0,3}[\"'`$A-Za-z]").match(text, after)
        if closed and (text[after : after + 1].isalnum() or joined and not quote[1]):
            return [(begin, end)]
        inner = text[quote.end() : finish]
        spans = []
        if not harmless(inner) and not self.scheme(inner, header):
            if not (natural and retained(text[begin:end], strength)):
                spans = [(quote.end(), finish)]
        return spans + (self.chained(after, listed=False) if closed else [])

    def chained(self, position, *, listed):
        """Follow "a" -> "b", "a" or "b" and, in lists, "a", "b"."""
        text, spans = self.plain, []
        while match := CHAIN.match(text, position):
            if match["list"] and not listed:
                break
            quote = QUOTE.match(text, match.start("quote"))
            finish, closed = _quoted(text, quote.end(), quote)
            position = finish + len(quote[0])
            if re.compile(r"\s{0,3}[:=]").match(text, position):
                break
            if not retained(text[quote.end() : finish], LOOSE):
                spans.append((quote.end(), finish))
            if not closed:
                break
        return spans

    def heredoc(self, delimiter, end):
        text = self.plain
        found = re.compile(rf"\n[ \t]*{delimiter}\b").search(text, end)
        finish = found.start() if found else len(text)
        return [(min(end + 1, finish), finish)]

    def below(self, end, indent, strength, lines=200):
        """A value under its key: the next line, then deeper or listed lines."""
        text, spans = self.plain, []
        fenced, first, sentence = False, True, False
        position = end + 1
        while position < len(text):
            stop = _line(text, position)
            content = text[position:stop].strip()
            if re.fullmatch(r"`{3,}\w*|~{3,}|[-=]{3,}", content):
                if fenced and content[0] in "`~":
                    break
                fenced = fenced or content[0] in "`~"
                position = stop + 1
                continue
            if not content:
                if not first and not fenced:
                    break
                position = stop + 1
                continue
            bullet = re.compile(r"\s*(?:[-*+]\s+|[0-9]{1,3}[.)]\s+)?").match(
                text, position
            )
            deeper = _indent(text, position) > indent
            listed = bullet[0].strip() != ""
            if not (first or fenced or deeper or listed):
                break
            field = re.match(r"[\w .-]{1,40}[:=](?:\s|$)", content)
            if first and field and not deeper and not listed:
                break
            line = text[bullet.end() : stop]
            if first and not listed:
                sentence = len(line.split()) > 3 and retained(line, strength)
            if sentence and not listed or strength != STRICT and len(line.split()) > 5:
                plain = not any(map(_doubtful, words(line)))
            else:
                plain = retained(line, strength if first and not field else LOOSE)
            if not plain:
                spans.append((bullet.end(), stop))
            first = False
            position = stop + 1
            lines -= 1
            if not lines:
                break
        return spans

    def keys(self, header):
        text = self.plain
        wanted = re.compile(rf"(?i)(?:{HEADER_WORDS})")
        position = 0
        while match := KEY.search(text, position):
            position = match.end("word")
            if bool(wanted.fullmatch(match["word"])) is not header:
                continue
            spans = self.key(match, header)
            for span in spans:
                yield *span, "header" if header else "assignment"
                position = max(position, span[1])

    def key(self, match, header):
        """Decide what one key and separator assign."""
        text, start = self.plain, match.end()
        tail, more, sign = match["tail"], match["more"], match["sep"] or ""
        if other_word(tail):
            return []
        before = text[max(0, match.start() - 60) : match.start()]
        quoted = re.search(r"\\{0,3}[\"'`]$|[\"'`][^\"'`\n]{1,60}$", before)
        closed = re.search(r"[\"'`]", match["close"])
        if match["comma"] and not (closed and re.search(r"\(\s*[\"'][\w.-]*$", before)):
            return []
        natural = sign in (":", "::", "-", "--") and not closed
        extra = re.sub(r"\([^()]*\)|\[[^\[\]]*\]", " ", more).split()
        if len(extra) > 3 and not natural and sign != "=":
            return []
        if odd := next((word for word in extra if kind(bare(word)) == ODD), None):
            begin = text.index(odd, match.start("more"))
            return [(begin, _line(text, begin))]
        if match["word"].lower() == "pass" and not tail and not self.is_pass(match):
            return []
        if sign == ":" and re.search(rf"\.(?:{EXTENSIONS})$", (tail + more).lower()):
            if re.compile(r"\s*[0-9]+(?::[0-9]+)?\b").match(text, start):
                return []
        if header and text[match.start() - 1 : match.start() + 1].isalpha():
            if match.start() and text[match.start() - 1 : match.start() + 1].islower():
                return []
        strength = STRICT
        if topic(tail, more) or (
            re.search(r"(?i)token$", match["word"])
            and tail.lower() == "s"
            and re.compile(r"\s*[0-9]+\b").match(text, start)
        ):
            strength = TOPIC
        elif extra or sign in ("-", "--"):
            strength = LOOSE
        if header and natural and strength != TOPIC:
            strength = LOOSE if extra else STRICT
        outer = ""
        if quoted and not closed:
            count = len(
                re.findall(r"(?<!\w)[\"'`]|[\"'`](?!\w)", before.split("\n")[-1])
            )
            if header or count % 2:
                found = re.search(r"\\{0,3}[\"'`](?=[^\"'`\n]{0,60}$)", before)
                outer = found[0]
        if (
            not header
            and sign.lower() in ("=", "%3d")
            and re.search(r"(?:[?&]|%26)[\w.\[\]%-]{0,60}$", before)
        ):
            query = re.compile(r"(?:(?!%26)[^\s&#\"'<>])+").match(text, start)
            return [query.span()] if query and not harmless(query[0]) else []
        spans = self.value(start, strength, natural=natural, header=header, outer=outer)
        number = spans and re.fullmatch(r"[0-9]+\W*", text[slice(*spans[0])])
        if number and re.search(r"tokens$", (match["word"] + tail).lower()):
            return []
        if (
            spans
            and re.match(r"\s*[A-Za-z_]+\s*[,)]", text[start:])
            and re.search(r"[(,]\s*[\w.]*$", before)
            and (name := re.match(r"\s*([A-Za-z_]+)", text[start:])[1])
            and (LABEL.search(name) or name.lower() in ("str", "string", "bytes"))
        ):
            return []
        return [span for span in spans if span[0] < span[1]]

    def is_pass(self, match):
        """Take "pass:" for a key only when quoted or next to a user."""
        if match["close"] or "=" in match["sep"]:
            return True
        near = self.plain[max(0, match.start() - 200) : match.end() + 200]
        return re.search(
            r"(?i)(?<![a-z])(?:user(?:name)?|login|usr|email|host|smtp)[\"']?\s{0,3}[:=/&]",
            near,
        )

    # A name in one field and its value in another

    def braces(self):
        """Return (opening, closing, index of the enclosing one) for each brace.

        If a string never ends, no quote inside it ends one either. They are not tried
        again, because that would take quadratic time.
        """
        found, stack = [], []
        position = unclosed = 0
        while match := BRACE.search(self.plain, position):
            position = match.end()
            if match[0] == '"' and match.start() >= unclosed:
                string = STRING.match(self.plain, match.start())
                if string[1]:
                    position = string.end()
                else:
                    unclosed = string.end()
            if match[0] == "{":
                found.append(
                    [match.start(), len(self.plain), stack[-1] if stack else -1]
                )
                stack.append(len(found) - 1)
            elif match[0] == "}" and stack:
                found[stack.pop()][1] = match.end()
        return found

    def scope(self, start, end, braces, opens):
        """The tag, object or list entry that holds a name field."""
        text = self.plain
        tag = text.rfind("<", max(0, start - 500), start)
        if tag >= 0 and text.find(">", tag, start) < 0 and text[tag + 1].isalpha():
            return tag, _find(text, ">", end, 2000)
        if text[end : end + 1] == "{":
            return end, min(_bracketed(text, end), end + 4000)
        index = bisect_right(opens, start) - 1
        for _ in range(30):
            if index < 0 or braces[index][1] > start:
                break
            index = braces[index][2]
        if (
            index >= 0
            and braces[index][1] > start
            and braces[index][1] - braces[index][0] < 6000
        ):
            return braces[index][0], braces[index][1]
        first = text.rfind("\n", 0, start) + 1
        for _ in range(8):
            if text[_skip(text, first) : _skip(text, first) + 2] == "- " or first == 0:
                break
            above = text.rfind("\n", 0, first - 1) + 1
            if not text[above : first - 1].strip():
                break
            first = above
        last = _line(text, end)
        for _ in range(8):
            below = _skip(text, last + 1)
            if (
                text[below : below + 2] == "- "
                or not text[below : _line(text, below)].strip()
            ):
                break
            last = _line(text, below)
        return first, last

    def named(self):
        text = self.plain
        names = list(NAME_FIELD.finditer(text))
        braces = self.braces()
        opens = [entry[0] for entry in braces]
        spans, seen, done = [], set(), set()
        for name in names:
            found = LABEL.search(name[0]) or re.search(rf"(?i){HEADER_WORDS}", name[0])
            strength = (
                TOPIC if topic(name[0][found.end() :].strip("\"'`\\ ")) else LOOSE
            )
            first, last = self.scope(name.start(), name.end(), braces, opens)
            if (first, last) in done:
                continue
            done.add((first, last))
            for value in VALUE_FIELD.finditer(text, first, last):
                if value.start() in seen or name.start() <= value.start() < name.end():
                    continue
                seen.add(value.start())
                for begin, end in self.value(value.end(), strength):
                    if (
                        text[begin - 1] not in "\"'`"
                        or text[end : end + 1] != text[begin - 1]
                    ):
                        end = min(end, max(last, begin))
                    spans.append((begin, end))
        for part in FORM_PART.finditer(text):
            spans.append((part.end(), _line(text, part.end())))
        for pair in SHORT_PAIR.finditer(text):
            spans += self.value(pair.end(), LOOSE)
        yield from ((*span, "assignment") for span in sorted(spans))

    # Tables, CSV and markup

    def columns(self, rows):
        """Yield the cells below a header that names a secret."""
        header, size = None, 0
        for row in rows:
            if len(row) != size:
                header, size = self.header(row), len(row)
                continue
            for (start, end), strength in zip(row, header or (), strict=False):
                if strength is not None and not self.plain_cell(start, end, strength):
                    yield start, end

    def header(self, row):
        cells = [self.plain[start:end] for start, end in row]
        if len(cells) < 2 or not all(
            re.fullmatch(r"[\w .()#/&'-]{0,40}", cell) and not random_looking(cell)
            for cell in cells
        ):
            return None
        if any(re.fullmatch(r"[0-9.]+", cell) for cell in cells):
            return None
        rated = [label(cell) if len(cell.split()) < 5 else None for cell in cells]
        return rated if any(rate is not None for rate in rated) else None

    def plain_cell(self, start, end, strength, exact=True):
        value = self.plain[start:end]
        if not re.search(r"\w", value):
            return True
        if exact and strength == LOOSE and re.fullmatch(r"[\w@.-]+", value):
            return value.lower() in CELL_WORDS or location(value)
        if strength == TOPIC and not any(kind(word) == ODD for word in words(value)):
            return True
        if strength == LOOSE and re.fullmatch(r"[0-9]{4,}", value):
            return False
        return harmless(value) or prose(value) or familiar(value)

    def tables(self):
        """Read runs of lines as pipe tables, separated values or aligned columns."""
        text, spans = self.plain, []
        lines, position = [], 0
        for line in text.split("\n"):
            lines.append((position, line))
            position += len(line) + 1
        for separator in ("|", "\t", ";", ","):
            source = self.text if separator == "\t" else text
            if separator not in source:
                continue
            rows, block, ruled = [], [], False
            for start, line in [*lines, (len(text), "")]:
                line = source[start : start + len(line)]
                if separator == "|" and re.fullmatch(r"[\s|+:=-]{3,}", line):
                    ruled = True
                    continue
                ruled = ruled or separator == "|" and line.startswith("||")
                if separator in line:
                    if separator == "|":
                        shift = len(line) - len(line.lstrip(" |"))
                        kept = line[shift:].rstrip(" |")
                        kept = re.sub(r"\|\|", "| ", kept)
                    else:
                        shift, kept = 0, line
                    block.append(_cells(kept, start + shift, separator))
                elif block:
                    rows.append((block, ruled))
                    block, ruled = [], False
                if not line.strip():
                    ruled = False
            for block, ruled in rows:
                if separator != "|" or ruled or len(block[0]) > 2 or len(block) == 1:
                    if separator != "|" or len(block) > 1:
                        spans += self.columns(block)
                if separator == "|":
                    spans += self.pairs(block)
        spans += self.aligned(lines)
        return sorted(set(spans))

    def pairs(self, rows):
        """A cell that names a secret, followed by a cell with its value."""
        for row in rows:
            if self.header(row) and len(rows) > 1 and row is rows[0]:
                continue
            for (first, last), (start, end) in zip(row, row[1:], strict=False):
                name = self.plain[first:last]
                if name.endswith(":"):
                    continue
                exact = LABEL.fullmatch(name.strip(" :*`")) is not None
                strength = label(name)
                if strength is not None and not self.plain_cell(
                    start, end, strength, exact
                ):
                    yield start, end

    def aligned(self, lines):
        """Columns made with spaces, as many command-line tools print them."""
        rows = []
        for start, line in lines:
            if re.fullmatch(r"[\s=+-]{3,}", line):
                continue
            wide = re.search(r"\S {2,}\S", line)
            pattern = r"\S+(?: \S+)*" if wide else r"\S+"
            row = [
                (start + match.start(), start + match.end())
                for match in re.finditer(pattern, line[:2000])
            ]
            if not 2 <= len(row) <= 20 or not wide and len(row) > 8:
                yield from self.aligned_rows(rows)
                rows = []
                continue
            rows.append((row, wide))
        yield from self.aligned_rows(rows)

    def aligned_rows(self, rows):
        header = None
        for row, wide in rows:
            if header and len(row) == len(header):
                for (start, end), strength in zip(row, header, strict=True):
                    if strength is not None and not self.plain_cell(
                        start, end, strength
                    ):
                        yield start, end
                continue
            cells = [self.plain[start:end] for start, end in row]
            header = None
            if wide or any(
                re.fullmatch(
                    r"(?i)user(?:name)?|login|email|host|name|id|account", cell
                )
                for cell in cells
            ):
                if all(re.fullmatch(r"[\w -]{1,30}", cell) for cell in cells):
                    header = self.header(row)

    def markup(self):
        """Elements and attributes that name a secret, and the text or value beside it."""
        text = self.plain
        if "<" not in text:
            return
        tags = list(TAG.finditer(text))
        rows, row, spans, waiting = [], [], [], None
        for index, tag in enumerate(tags):
            limit = tags[index + 1].start() if index + 1 < len(tags) else len(text)
            begin, end = tag.end(), limit
            if text.startswith("<![CDATA[", begin):
                begin, end = begin + 9, _find(text, "]]>", begin, end - begin)
            while begin < end and text[begin].isspace():
                begin += 1
            while end > begin and text[end - 1].isspace():
                end -= 1
            closing, name, attributes = tag[1], tag[2].lower(), tag[3]
            value = TAG_VALUE.search(attributes)
            if closing:
                if name in ("tr", "table"):
                    rows.append(row)
                    row = []
                continue
            if name in ("td", "th"):
                row.append((begin, end))
            strength = None
            if found := TAG_NAME.fullmatch(name) and LABEL.search(name):
                strength = TOPIC if topic(found["tail"]) else STRICT
            elif found := TAG_LABEL.search(attributes):
                strength = LOOSE
            if value:
                place = tag.start(3) + value.start(2), tag.start(3) + value.end(2)
                if (strength, waiting) != (None, None) and not retained(
                    text[slice(*place)], LOOSE
                ):
                    spans.append(place)
                waiting = None
            if begin >= end:
                continue
            content = text[begin:end]
            named = label(content)
            if strength is None:
                strength = waiting
            waiting = None
            if strength == STRICT or strength is not None and not familiar(content):
                named = None
            if named is not None and not random_looking(content):
                waiting = named
            elif strength is not None and not self.element(content, strength):
                spans.append((begin, end))
        spans += self.columns([*rows, row])
        yield from ((*span, "assignment") for span in sorted(set(spans)))

    @staticmethod
    def element(content, strength):
        if not re.search(r"\w", content):
            return True
        return retained(content, strength) or strength != STRICT and familiar(content)

    def headings(self):
        """A line that only names a secret, with the value on the next line."""
        text = self.plain
        for match in re.finditer(
            r"(?m)^[ \t>#*_-]*([A-Za-z][\w ./()&'-]{2,60}?)[ \t*_#:]*$", text
        ):
            strength = label(match[1])
            rest = (
                match[1][LABEL.search(match[1]).end() :] if strength is not None else ""
            )
            if strength is None or "." in match[1] or len(rest.split()) > 2:
                continue
            listed = re.compile(r"\s*(?:[-*+]|[0-9]{1,3}[.)])\s").match(
                text, match.end()
            )
            found = self.below(
                match.end(), _indent(text, match.start()), LOOSE, 12 if listed else 1
            )
            for span in found:
                content = text[slice(*span)]
                between = text[match.end() : found[0][0]]
                if (
                    len(content.split()) < 4
                    and not familiar(content)
                    and not re.search(r"\w[^\n]*\n", between)
                ):
                    yield *span, "assignment"

    # Values that follow a key without a separator

    def quoted(self):
        text, position = self.plain, 0
        while match := QUOTED.search(text, position):
            position = match.end("word")
            if other_word(match["tail"]):
                continue
            quote = QUOTE.match(text, match.start("quote"))
            finish, closed = _quoted(text, quote.end(), quote, 500)
            after = finish + len(quote[0])
            inner = text[quote.end() : finish]
            header = re.fullmatch(rf"(?i){HEADER_WORDS}", match["word"])
            if not closed or not inner or "\n" in inner or len(inner) > 500:
                continue
            if re.compile(r"\s{0,3}(?::(?!:)|=(?!=)|=>)").match(text, after):
                continue
            if "," in match["gap"] and (
                quote[2] == "`"
                or not re.search(
                    r"[(\[{][^\n]*$", text[max(0, match.start() - 200) : match.start()]
                )
            ):
                continue
            strict = (
                match["gap"].strip(" N(") == ""
                and re.fullmatch(rf"(?i){LOGIN_WORDS}", match["word"])
                and not match["tail"]
            )
            many = match["tail"].endswith("s") or match["word"].lower() == "credential"
            following = self.chained(after, listed=many)
            if header and kind(bare(inner)) == PLAIN:
                continue
            if not retained(inner, STRICT if strict else LOOSE) and (
                strict or not familiar(inner)
            ):
                if not LABEL.search(inner) or guessable(inner) or random_looking(inner):
                    yield quote.end(), finish, "header" if header else "assignment"
            for span in following:
                yield *span, "assignment"
            position = max(position, *(span[1] for span in following), finish)

    def stated(self):
        """Password X, the password is X, was set to X, is either X or Y."""
        text, position = self.plain, 0
        while match := STATED.search(text, position):
            position = match.end("word")
            if other_word(match["tail"]):
                continue
            before = text[max(0, match.start() - 80) : match.start()]
            head = re.search(r"[\w.:-]*$", before)[0]
            before = before[: len(before) - len(head)]
            name = head + match["word"] + match["tail"]
            setting = (
                "_" in name
                or re.search("[a-z][A-Z]", name)
                or name.lower() in ("requirepass", "passwd")
                or CONFIGURES.search(before + head)
            )
            login = re.fullmatch(rf"(?i){LOGIN_WORDS}", match["word"])
            led = again = False
            tokens = re.compile(r"\S+").finditer(
                text, match.end(), _line(text, match.end())
            )
            for count, token in enumerate(tokens):
                raw, word = token[0], bare(token[0]).lower()
                if count > 9 or MARKER.search(raw) or raw[0] == "-" and len(raw) > 2:
                    break
                if (
                    word in CONNECTS
                    or word in ("or", "and", "=")
                    or not re.search(r"\w", raw)
                ):
                    led = led or word in ("to", "now", "equals")
                    led = led or login and word in ("is", "was")
                    again = again or word in ("or", "and")
                    continue
                if setting and re.fullmatch("[0-9]", raw):
                    continue
                rating = ODD if guessable(raw) else kind(bare(raw))
                last = token.end() == _line(text, token.end()) or raw[-1:] in ".;"
                if rating == ODD:
                    hit = guessable(raw) or (
                        len(word) > 3
                        and not re.search(r"[(<{\[$]|://|^[<>=~v]*[0-9]+\.[0-9]", word)
                    )
                elif rating == PLAIN:
                    hit = last and (led or setting) and not re.search(r"[(\[]", raw)
                    hit = hit and not topic(match["tail"])
                else:
                    pair = re.fullmatch(r"[\w.@-]{2,60}[/:][^\s/]{2,60}", bare(raw))
                    hit = last and (
                        (led or setting and raw[0] != "(")
                        and (word in WEAK or re.fullmatch("[0-9]{4,5}", word))
                        or (led or not count)
                        and match["word"].lower() in ("credential", "creds", "cred")
                        and pair
                        and not location(bare(raw))
                    )
                if not hit:
                    break
                size = len(raw.rstrip(".,;:!?)\"'"))
                shift = len(raw) - len(raw.lstrip("(\"'"))
                yield (
                    token.start() + shift,
                    token.start() + max(size, shift + 1),
                    "assignment",
                )
                position = token.end()

    def files(self):
        """A heredoc on a line that names a secret, such as cat > token.txt <<EOF."""
        text = self.plain
        for match in HEREDOC.finditer(text):
            first = text.rfind("\n", 0, match.start()) + 1
            if LABEL.search(text, max(first, match.start() - 200), match.start()):
                for start, end in self.heredoc(match[1], _line(text, match.end())):
                    if not retained(text[start:end], LOOSE):
                        yield start, end, "assignment"

    def statements(self):
        text = self.plain
        for match in STATEMENTS.finditer(text):
            group = match.lastindex
            if group and not harmless(match[group]) and not familiar(match[group]):
                yield *match.span(group), "assignment"
            elif group == 1 and not harmless(match[1]):
                yield *match.span(1), "assignment"

    def inserts(self):
        """The values of an SQL insert, by the names of its columns."""
        text = self.plain
        for match in INSERTS.finditer(text):
            rated = [label(name) for name in match[1].split(",")]
            if not any(rate is not None for rate in rated):
                continue
            position, index = match.end() + 1, 0
            while found := LITERAL.match(text, position):
                group = next((g for g in (1, 2, 3) if found[g]), 3)
                if (
                    index < len(rated)
                    and rated[index] is not None
                    and not harmless(found[group] or "")
                ):
                    yield *found.span(group), "assignment"
                position, index = found.end(), index + 1
                if found[4] == ")":
                    following = re.compile(r"\s*,\s*\(").match(text, position)
                    if not following:
                        break
                    position, index = following.end(), 0

    def queries(self):
        for match in QUERY.finditer(self.plain):
            group = match.lastindex
            value = match[group]
            if group == 1 and (
                harmless(value)
                or kind(bare(value)) > PLAIN
                and not guessable(value)
                or len(value) < 5
            ):
                continue
            if not harmless(value) and not self.scheme(value, True):
                yield *match.span(group), "assignment"

    def scheme_values(self):
        for pattern in (SCHEME_VALUE, BARE_SCHEME):
            for match in pattern.finditer(self.plain):
                word = bare(match[1])
                if not harmless(word) and kind(word) <= PLAIN:
                    yield *match.span(1), "header"

    def flags(self):
        """Take the value that comes directly after a command-line option."""
        for match in FLAG.finditer(self.plain):
            quote = QUOTE.match(self.plain, match.end())
            if quote:
                yield (
                    quote.end(),
                    _quoted(self.plain, quote.end(), quote)[0],
                    "assignment",
                )
            elif found := re.compile(r"[^\s<>]+").match(self.plain, match.end()):
                word = bare(found[0])
                if (kind(word) <= PLAIN or guessable(word)) and not harmless(word):
                    yield *found.span(), "assignment"

    # Values that need no key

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
        lower = self.plain.lower()
        header = any(word in lower for word in HEADER_HINTS)
        named = header or any(word in lower for word in HINTS)
        self.matches(PRIVATE_KEY, "private-key")
        self.matches(PUTTY, "private-key", 1)
        if named:
            self.apply((*span, "assignment") for span in self.tables())
        if header:
            self.apply(self.keys(True))
        if named:
            self.apply(self.named())
            self.apply(self.markup())
            self.apply(self.inserts())
        self.apply(self.urls())
        self.matches(JWT, "jwt")
        self.matches(API_KEY, "api-key")
        self.apply(self.statements())
        if named:
            self.apply(self.keys(False))
            self.apply(self.headings())
            self.apply(self.files())
            self.apply(self.flags())
            self.apply(self.quoted())
            self.apply(self.stated())
        self.matches(USER_FLAG, "assignment", *range(1, 11))
        self.apply(self.queries())
        self.apply(sorted(self.scheme_values()))
        self.matches(EMAIL, "email")
        self.apply(self.cards())
        self.apply(self.phones())
        self.matches(LABELED_PHONE, "phone", 1)
        return self.text, self.counts


def _indent(text, position):
    start = text.rfind("\n", 0, position) + 1
    return _skip(text, start) - start


def _find(text, wanted, start, size):
    found = text.find(wanted, start, start + size)
    return min(len(text), start + size) if found < 0 else found


def redact(text):
    """Read encoded quotes and brackets as the marks they stand for.

    The encoded form is kept only when nothing was removed from the decoded one.
    """
    if ENTITY.search(text):
        decoded = re.sub(r"(?i)\\u0022", '"', re.sub(r"(?i)\\u0027", "'", text))
        result, counts = Scan(html.unescape(decoded)).run()
        if counts:
            return clean(result, multiline=True), counts
    return Scan(text).run()


def sanitize(text, *, multiline=False):
    """Return inert text plus counts per class. Never return a removed value.

    Line and tab structure is read before it is dropped.
    """
    result, counts = redact(clean(text, multiline=True, tabs=True))
    result = result.replace("\t", " ")
    return (result if multiline else result.replace("\n", " ")).strip(), counts


NEAR = re.compile(
    rf"(?i)(?:{KEY_WORDS}|{HEADER_WORDS})[\w-]{{0,40}}|"
    r"(?<![a-z])(?:pin|otp|salt|seed|bearer|recovery code|licen[cs]e(?: key)?|session id|"
    r"pass|signature)(?![a-z])|"
    r"\[redacted:(?:assignment|header|private-key|api-key|url-credentials)\]"
)


def possible_secret(text):
    """Say whether stored text still looks as if it may hold a secret.

    Only two signs count: a long value that looks random, and a value nobody can
    explain right after a word such as password. False is not a promise.
    """
    text = fold(text)
    bared = MARKER.sub(" . ", text)
    if random_looking(bared):
        return True
    for match in NEAR.finditer(text):
        before = text[max(0, match.start() - 60) : match.start()].split()[-3:]
        if any(map(_doubtful, map(bare, before))) and "as" in before:
            return True
        window = text[match.end() : match.end() + 120]
        for token in window.split()[:6]:
            if MARKER.search(token):
                break
            word = bare(token)
            if _doubtful(word):
                return True
    return False


SEASONED = re.compile(r"[A-Za-z]{5,}[0-9]{1,4}[!@#$%*]?")


def _doubtful(word):
    """Unexplained, and neither code nor a link nor a version."""
    if len(word) < 6 or kind(word) != ODD:
        return False
    if re.search(r"[(){}<>\[\]$\"'`|]|://|\\n", word):
        return False
    if word.isalpha():
        return word.islower() and not LABEL.search(word)
    if SEASONED.fullmatch(word):
        return True
    return any(
        switches(part) > 1
        and not re.fullmatch(
            r"[0-9]+[a-z]+[0-9.]+(?:[a-z]+[0-9]+)?|g?[0-9a-f]{7,12}", part
        )
        for part in re.split(r"[-_./:=+~,]", word)
        if len(part) > 5
    ) or bool(
        re.search(r"[A-Za-z][!@#%^*][A-Za-z0-9]", word) and re.search("[0-9]", word)
    )
