"""Tell ordinary technical words from values that could be a secret.

Nothing here knows whether a value is a secret. It only knows what common security
writing looks like, so anything it does not recognize counts as unexplained.
"""

import re
from functools import lru_cache

COMMON = frozenset(
    "a about after again against all also although always an and another any are as at "
    "be because been before being below between both but by can cannot could did do does "
    "doing during each either even every few for from further had has have here how if in "
    "into is it its itself just least less like likely many may might more most much must "
    "neither never no nor not of off often on once one only or other our out over own per "
    "rather same several she should since so some still such than that the their them then "
    "there these they this those through to too two under until up upon use very via was we "
    "were what when where whether which while who whose will with within without would yet "
    "you your".split()
)
# Words that review notes use. Add a word only when it would make a poor passphrase.
VOCABULARY = frozenset(
    "above accept access account action active add address admin administrator affect alert algorithm "
    "allow already anonymous anyone api app application argument array assume attack "
    "attacker attempt attribute audience audit auth authenticate authorize autocomplete "
    "backend backup bad base basic bearer below bit block body boolean browser brute "
    "bucket bug build bundle bypass byte cache call certificate change character characteristic check "
    "claim class clear client clipboard code column command commit compare comparison compromise "
    "config configure confirm connect console container contain content context control "
    "cookie copy cost count create credential critical cross csrf current customer daily "
    "database date day debug decode decrypt default delete deny deploy derive detect "
    "developer device digest digit directly directory disable disclose document domain "
    "download draft email empty enable encode encrypt endpoint enforce ensure enter entry "
    "entropy environment error escape event example exist expect expire expiry explicit "
    "expose external factor fail failure false feature field file filter find first fix "
    "fixture flag flow follow force forge form format found frontend full function gateway "
    "generate get give global go grant group guess guest guide handle handler hard hardcode "
    "hash header hide high hint history home host hour http human ignore image impact "
    "implementation import include incorrect info inject input insecure inside install "
    "instead integer interface internal invalid invoice issue issuer iteration job keep key "
    "keychain keyring language large last later layer leak leave length let level library "
    "lifetime limit line link list listen load local lock lockout log login logout long "
    "low lower machine mail main maintainer make manager manual match maximum mechanism "
    "medium member memory message method middle migrate minimum minute miss mobile mode "
    "module month move name need network new next none note nothing notice notify null "
    "number obtain old open operation operator optional option order origin original "
    "output outside override owner package page pair parameter parse part party pass "
    "passcode passphrase password path patch payload pending period permission permit "
    "person pin place plain plaintext plugin point policy port possible post predict "
    "prefix present prevent previous print private privilege process product production "
    "profile project prompt proper property protect protocol provide provider proxy public "
    "publish query random rate raw read reader reason receive recommend recover redirect "
    "reduce refer reference referer referrer refresh regular reject release reload rely "
    "remain remote remove repeat replace replay report repository request require reset "
    "resource respond response rest restrict result return reuse review revoke right risk "
    "role root rotate route rule run runtime safe salt sample save scan scope screen script "
    "search second secret section secure security see send sensitive sent separate serve "
    "server service session set setting setup severity shared short show sid sign signature "
    "simple single site size skip slash small software source specific staff stage staging "
    "standard start state statement static status step stolen storage store stored string "
    "strong submit subject succeed success support switch symbol syntax system table task "
    "team template temporary tenant test text theft third time timeout timestamp token tool "
    "top trailing traffic transfer transit transport true trust try type unique unit update "
    "upgrade upload url usage user username validate value variable vault vendor verify "
    "version victim view visible visit volume vulnerability vulnerable wait warn way weak "
    "weakness web website week while whole widget wildcard window word work worker workflow "
    "world write wrong year yes "
    "accident ago android anywhere arbitrary assert assign authority automatic aware ban "
    "beta binary blank box branch bridge bucket business button bytes cancel capture card "
    "category chain cipher classic cli clock close cloud cluster collect comment common "
    "company constant constraint consumer convert cors count crash cron css custom "
    "dashboard db decision definition demo dependency deprecate description detail dev "
    "difference different dir discover dns done double drop duplicate dynamic early easy "
    "edge effect employee enough entire env environ epoch equal europe exact except exec "
    "exploit export extension extra extract familiar family fast fetch fixed folder forgot "
    "fresh front future general gone good half happen hook httponly https iam id idea "
    "identity idor idp inactive index individual instance int integrate interval ios ip "
    "item its jenkins jsessionid kernel kind lack lax lib live localhost loop mac map "
    "mark master max measure media menu merge meta metadata mfa min mix model modern "
    "multiple native network nonce normal object observe offline online openid ordinary "
    "os otp own panel parent peer perform persist phase phpsessid picture pipeline "
    "platform pod pool pre preference presence prevent price prior priority problem prod "
    "program promise purpose push quality quick quote race ram range rare reach real "
    "register relevant rename report reproduce reserve resolve retry reverse rewrite risky "
    "same samesite sandbox schema sdk seed select self sentence sequence shell side smtp "
    "sms socket soon space special split sql sqli src ssrf sso stack stale stay stdin stdout "
    "steal stop strict structure sub subdomain such sudden surface swap sync tab tag "
    "target technique tell tenants tests thing thread throttle tier tmp together topic total "
    "totp trace track triage trigger trivial ttl turn typical ui unsafe utf valid various "
    "vary via vpn waf warning wide wifi wipe wise wordpress workspace wrap xss xxe zero zone "
    "able actual additional agent alias alternative appear apply appropriate archive ask "
    "avoid behavior behaviour beyond big bound buffer callback candidate cause channel "
    "child clarify clean complete component concurrent consider consistent const continue "
    "core correct crypto demand depend determine digital disallow drive dump effective "
    "ephemeral essential exchange experimental fallback fido fill final flush frame free "
    "generic hostname improve increase infinite inherit inline item keyboard keystore kill "
    "label lookup mask member mismatch monitor negative newline overflow owner packet "
    "particular past pattern persistent physical pointer positive potential power prefer "
    "privacy properties queue record recovery ref registry removal restart restore resume "
    "retain retrieve revert share signal signer similar simplify strip suitable superuser "
    "supply technical terminate truncate twice underlying unfortunately unix unnecessary "
    "unlimited uri vs waste wrapper please third-party etc "
    "better easier earlier fewer greater higher larger later longer lower newer older "
    "shorter smaller stronger weaker wider aws azure gcp rce s3 cdn ci cd cpu "
    "began broke broken built came chosen done gave given gone got held hidden kept knew "
    "known left lost made met put reads ran seen shown sees taken thrown took understood "
    "unknown unset went written wrote "
    "bash bcrypt chrome curl docker firefox git github gitlab gzip java javascript json "
    "jwt kubernetes ldap linux mysql nginx node npm oauth openssl php postgres python redis "
    "ruby saml scrypt sqlite ssh ssl sudo tls windows xml yaml".split()
)
NUMBERED = frozenset(
    "angular argon bootstrap centos chapter debian drupal example fedora figure finding "
    "group host issue level method monitor openssl option page phase python release score "
    "section server spring stage struts table tenant ubuntu version windows worker".split()
)
ENDING = re.compile(
    r"[a-z]{2,}(?:ing|ed|tions?|sions?|able|ible|ments?|ly|ness|ity|ities|ized?|izes|ised?|"
    r"ifies|ified|less|ful|ship|ware|word|words)"
)
# A word after one of these is probably the value itself.
INTRODUCES = frozenset("are be called equals is now to was were".split())
NAMES = frozenset("by using value with".split())

EXTENSIONS = (
    r"bak|bat|c|cc|cert|cfg|cnf|conf|config|cpp|crt|cs|css|csv|db|dll|ejs|env|erb|exe|go|"
    r"gradle|h|hcl|html?|ini|jar|java|jks|jsx?|json|jsp|key|kts?|lock|log|lua|md|mjs|"
    r"pem|php|pl|plist|properties|ps1|py|rb|rs|sarif|scala|sh|so|sql|swift|tar|tf|tfvars|"
    r"toml|tsx?|txt|vue|xml|ya?ml|zip"
)
HASHES = (
    r"(?:hmac-?|hkdf-?|scram-?|pbkdf2-?|rsa-?|ecdsa-?)*(?:sha-?(?:0|1|2|3|224|256|384|512)"
    r"(?:/(?:224|256))?|md[245]|ripemd-?160|blake[23][bs]?)(?:-?(?:rsa|crypt|sums?))?"
)
STRONG = re.compile(
    rf"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)|"
    rf"(?i:{HASHES}|pbkdf2|argon2(?:id?|d)?|bcrypt|scrypt|hkdf|hmac|jw[tske]s?|"
    r"(?:hs|rs|es|ps)(?:256|384|512)|ed(?:25519|448)|x(?:25519|509)|(?:3|triple-)?des|rc4|"
    r"aes(?:-?(?:128|192|256))?(?:-?(?:cbc|ctr|ecb|gcm|ccm|xts))?|"
    r"(?:rsa|dsa|ecdsa|ecdh|dh)-?[0-9]{0,4}|base(?:16|32|58|64)(?:url)?|"
    r"(?:tls|ssl)(?:v?[0-9](?:\.[0-9])?)?|oauth(?:[12](?:\.[01])?)?|http/[0-9.]{1,3}|"
    r"(?:cwe|cve|capec|rfc|ghsa|cvss|cis|iso|nist|owasp|wasc|usn|dsa|dla|lp|bz|b|g|s|zap|"
    r"ms|kb|sp|a|m|v)[-:_#]?[0-9]{1,7}(?:[-:.][0-9]{1,7}){0,3}|"
    r"ghsa(?:-[a-z0-9]{4}){3}|cvss:[0-9.]+(?:/[a-z]{1,3}:[a-z])+)"
)
NUMBER = re.compile(
    r"[<>=~^v#$+-]{0,2}[0-9]{1,5}(?:[.,:/x-][0-9]{1,5}){0,5}(?:\.[xX*])?"
    r"(?:%|\+|[a-z]{1,3}|[a-zA-Z]{1,2}B|-[a-z]{2,10}|[-~+.]?(?:rc|beta|alpha|dev)[0-9.]*)?|"
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:t[0-9:.]{5,15}z?)?|"
    r"0x[0-9a-f]{1,4}|(?:[0-9a-f]{2}:){2,40}[0-9a-f]{2}",
    re.I,
)
HOST = re.compile(
    r"(?:[a-z0-9*](?:[a-z0-9-]{0,40})\.){1,6}(?:[a-z]{2,12})(?::[0-9]{1,5})?", re.I
)
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
PIECE = re.compile(
    r"(?:v[0-9]+|[A-Za-z]{1,24}[0-9]{0,2}|[0-9]{1,5}|[a-z]{1,8}[0-9][a-z]{1,8}|)"
)
WORD = re.compile(r"(?:[A-Za-z]?[a-z]+|[A-Z]{1,12}s?)(?:['-][a-z]+)?", re.A)
ATTRIBUTE = re.compile(r"-{0,2}[A-Za-z][\w.-]{0,40}=([^=]*)")
WRAPS = ("()", "[]", "{}", "<>")
ODD, PLAIN, KNOWN, TECHNICAL = range(4)
LONGEST = 400


def bare(token):
    """Drop the punctuation around a word, and brackets that wrap or dangle."""
    return _bare(token) if len(token) > 200 else _short(token)


def _bare(token):
    token = token.strip(".,;:!?\"'`*\\")
    for first, last in WRAPS:
        if token[:1] == first and (token[-1:] == last or last not in token):
            token = token[1:]
        if token[-1:] == last and first not in token:
            token = token[:-1]
    return token.strip(".,;:!?\"'`*\\").lstrip("-")


_short = lru_cache(maxsize=20000)(_bare)


def _word(word):
    word = word.lower()
    return (
        word in COMMON
        or word in VOCABULARY
        or word.endswith("s")
        and (word[:-1] in VOCABULARY or word[:-2] in VOCABULARY)
        or ENDING.fullmatch(word) is not None
    )


def known(word):
    parts = re.split(r"['-]", word)
    if parts[-1] in ("t", "s", "re", "ve", "ll", "d") and "'" in word:
        return parts[-1] != "s" or _word(parts[0])
    return _word(word) or len(parts) > 1 and any(map(_word, parts))


def _path(token):
    """A route, path or file whose every part is a short name or number."""
    token = re.sub(r"(?i)^(?:https?|file|s3|ssh|git|ftp)://", "/", token)
    token, _, query = token.partition("?")
    token = re.sub(r"(?::[0-9]{1,5}){1,2}$", "", token)
    if query and not all(
        kind(value) > PLAIN or len(value) < 5
        for value in re.split(r"[&=]", query)
        if value
    ):
        return False
    pieces = re.split(r"[/\\]", token)
    return all(
        re.fullmatch(r"[:{<*~.]?[\w.*-]{0,40}[}>]?", piece)
        and (
            re.search(r"[{<*:]", piece)
            or HOST.fullmatch(piece)
            or all(PIECE.fullmatch(part) for part in re.split(r"[-_.~]", piece))
        )
        for piece in pieces
    )


def _identifier(token):
    """A name from code. Only one with a familiar part explains itself."""
    if not re.fullmatch(
        r"@?[$A-Za-z][\w$]*(?:(?:\.|::|->|#|-)[$A-Za-z][\w$]*)*(?:\(\))?", token
    ):
        return None
    if "_" in token.strip("_") and all(
        re.fullmatch(r"(?:[A-Za-z]{1,20}[0-9]{0,2}|[0-9]{1,3})?", part)
        for part in token.split("_")
    ):
        return KNOWN if any(map(_word, token.split("_"))) else PLAIN
    parts = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|[0-9]+", token)
    digits = sum(part.isdigit() for part in parts)
    if digits > 1 or digits and len(parts) < 2 or len(parts) < 2 and "(" not in token:
        return None
    letters = [part for part in parts if not part.isdigit()]
    explained = sum(len(part) for part in letters if len(part) > 1 and _word(part))
    if 2 * explained >= sum(map(len, letters)) and explained:
        return KNOWN
    return None if digits or len(parts) > 5 else PLAIN


def kind(token):
    """Rate one bare word: ODD could be a secret, TECHNICAL is review jargon."""
    return ODD if len(token) > 200 else _kind(token)


@lru_cache(maxsize=20000)
def _kind(token):
    if STRONG.fullmatch(token):
        return TECHNICAL
    if token.endswith("()") and len(token) > 2:
        token = token[:-2]
        if STRONG.fullmatch(token):
            return TECHNICAL
    if not token or NUMBER.fullmatch(token) or UUID.fullmatch(token):
        return KNOWN
    if WORD.fullmatch(token):
        if known(token):
            return KNOWN
        return PLAIN if len(token) < 14 else ODD
    if (named := _identifier(token)) is not None:
        return named
    if match := ATTRIBUTE.fullmatch(token):
        value = bare(match[1])
        return KNOWN if value and (len(value) < 3 or kind(value) > PLAIN) else ODD
    if re.search(r"[/\\]", token) or re.search(
        rf"(?i)\.(?:{EXTENSIONS})(?::[0-9]+){{0,2}}$", token
    ):
        if _path(token):
            rooted = re.match(r"[/~.{]|[A-Za-z]:|[a-z0-9]{2,8}://", token)
            named = re.search(rf"(?i)\.(?:{EXTENSIONS})(?::[0-9]+){{0,2}}$", token)
            words = [w for w in re.findall("[A-Za-z]+", token) if len(w) > 1]
            if rooted or named:
                return TECHNICAL
            return KNOWN if any(map(_word, words)) else PLAIN
        return ODD
    if HOST.fullmatch(token):
        return KNOWN
    if numbered := re.fullmatch(r"([A-Za-z]{2,12})-?[0-9]{1,3}", token):
        # db1 and python3 are names. Summer12 is how people write a password.
        short = len(numbered[1]) < 5
        return PLAIN if short or numbered[1].lower() in NUMBERED else ODD
    parts = [part for part in re.split(r"[-+&,=:|()\[\]]", token) if part]
    if len(parts) > 1 and all(
        WORD.fullmatch(part) or NUMBER.fullmatch(part) or STRONG.fullmatch(part)
        for part in parts
    ):
        return KNOWN if any(kind(part) > PLAIN for part in parts) else PLAIN
    return ODD


def words(text):
    return [word for word in map(bare, text.split()) if re.search(r"\w", word)]


def prose(value, *, topic=False):
    """Recognize a technical sentence. One unexplained word makes it something else.

    An unfamiliar word where a value would stand also does, except after a topic
    such as "password policy", which names no value.
    """
    found = words(value[:LONGEST])
    if len(value) > LONGEST:
        found = found[:-1]
    if len(found) < 2:
        return False
    score = strange = 0
    before = "is"
    for word in found:
        rating = kind(word)
        if rating == ODD:
            return False
        if rating == PLAIN:
            if not topic and (
                before in INTRODUCES or before in NAMES and len(word) > 9
            ):
                return False
            strange += 1
        elif rating == TECHNICAL:
            score += 2
        elif not word[0].isdigit():
            score += 1
        before = word.lower()
    return score >= 2 and strange <= max(1, len(found) // 3)


def location(value):
    """A file with a folder or a line number points at code and is no value."""
    return bool(
        re.fullmatch(
            rf"(?i)(?:[\w.-]+/)+[\w-]+\.(?:{EXTENSIONS})(?::[0-9]+){{0,2}}|"
            rf"[\w-]+\.(?:{EXTENSIONS})(?::[0-9]+){{1,2}}|(?:~?/)?\.[a-z]{{2,12}}",
            value,
        )
        and _path(value)
    )


GUESSABLE = re.compile(
    r"(?=\D*[0-9])(?![A-Z0-9]+(?:_[A-Z0-9]+)+$)(?:"
    r"(?i:[a-z_-]*(?:passw(?:or)?d|passphrase|secret|admin|welcome))[\w!@#$%^&*.+-]*|"
    r"(?i:[a-z_-]*(?:token|key))(?=\D*[0-9]\D*[0-9])[\w!@#$%^&*.+-]*)"
)


# Letters, digits and a sign such as $ or ( inside, but no call, type or template.
SIGNED = re.compile(
    r"(?=\D*[0-9])(?=[^A-Za-z]*[A-Za-z])(?!.*(?:\$\{|\(\)|\]\(|://))(?![\w.]*\([^()]*$)"
    r"[\w!@#$%^&*~+.?-]+[$(){}<|][\w!@#$%^&*~+.?(){}<>|$-]*[\w!@#$%^&*~+?-]"
)


def guessable(value):
    """A lone word that explains nothing where a value stands.

    Password1 is what people type as one, and a UUID often is a key.
    """
    value = value.strip(" \"'`,;()")
    return bool(
        GUESSABLE.fullmatch(value)
        or UUID.fullmatch(value)
        or 8 <= len(value) <= 200
        and SIGNED.fullmatch(value)
    )


def familiar(value):
    """Every word is explained, also when they do not form a sentence."""
    if len(value) > LONGEST or guessable(value):
        return False
    return all(kind(word) > PLAIN for word in words(value))


RUN = re.compile(r"[A-Za-z0-9]{10,}")
BASE64 = re.compile(r"(?<![\w+/=.-])[A-Za-z0-9+/_-]{16,}={0,2}(?![\w+/=])")
MIXED = re.compile(
    r"(?<![^\s/=:])[\"'`(]?([A-Za-z0-9!@#$%^&*~+-]{10,40})(?=[\"'`).,;]{0,3}(?:\s|\Z))"
)
HEX = re.compile(r"(?i)(?<![0-9a-z])(?:[0-9a-f]{32}|[0-9a-f]{40,128})(?![0-9a-z])")
SHORT_HEX = re.compile(r"g?[0-9a-f]{7,16}|[0-9]{8}t[0-9]{4,6}z?", re.I)
IDENTIFIED = re.compile(
    r"(?i)[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|-[a-z0-9]{8,10}-[a-z0-9]{5}\b"
)
DIGESTS = re.compile(
    r"(?i)(?:sha-?[0-9]{0,3}|md5|digest|hash(?:es)?|checksums?|commits?|revision|rev|etag|"
    r"trace|span|request|build|uuid|guid|fingerprint|thumbprint|serial|blob|tree|compare|"
    r"integrity|signature|object|image|layer|changeset|patch|git|snapshot|upstream|fix(?:ed)?|"
    r"id)\b(?:\s(?:is|was))?(?:\s(?:in|by|with))?[\s\"'`:=@/([{#-]{0,6}(?:[\w./-]{1,40}@)?$"
)


def switches(run):
    """Count the places where letters and digits meet."""
    return len(re.findall(r"(?<=[a-zA-Z])(?=[0-9])|(?<=[0-9])(?=[a-zA-Z])", run))


def random_looking(text):
    """Find the first long value that no writer would have made up of words."""
    for match in RUN.finditer(text):
        run = match[0]
        if (
            switches(run) >= (4 if len(run) < 20 else 3)
            and not HEX.fullmatch(run)
            and not SHORT_HEX.fullmatch(run)
            and not IDENTIFIED.search(
                text[max(0, match.start() - 40) : match.end() + 14]
            )
        ):
            return match
    for match in BASE64.finditer(text):
        value = match[0]
        if (
            not STRONG.fullmatch(value)
            and switches(value) >= 5
            and re.search("[A-Z]", value)
            and re.search("[a-z]", value)
            and not _path(value)
        ):
            return match
    for match in MIXED.finditer(text):
        value = match[1]
        if (
            len(set(re.findall(r"(?<=[A-Za-z0-9])[!@#$%^&*~](?=[A-Za-z0-9])", value)))
            > 1
            and switches(value) > 1
        ):
            return match
    for match in HEX.finditer(text):
        after = text[match.end() : match.end() + 12]
        if not DIGESTS.search(
            text[max(0, match.start() - 60) : match.start()]
        ) and not re.match(r"(?i)\.[a-z]{2,4}\b", after):
            return match
    return None
