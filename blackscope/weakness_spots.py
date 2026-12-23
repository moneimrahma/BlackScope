"""What the settings rules give back, and the words and values they share."""

import hashlib
import re
from dataclasses import dataclass, field

FOUND, CHECK = "found", "check"
BROKEN = "broken-syntax"
COMPLEX = "too-complex"
UNSUPPORTED = "unsupported-language"

SECRET_NAME = re.compile(
    r"(?i)(?:.*[_-])?(?:pass(?:word|wd|phrase)?|secrets?|(?:auth|access|api|deploy|npm|"
    r"github|gh|pypi|bot|refresh|session|service|private|publish|registry|sentry|vault)?"
    r"[_-]?token|api[_-]?key|private[_-]?key|access[_-]?key|secret[_-]?key|"
    r"signing[_-]?key|encryption[_-]?key|service[_-]?role[_-]?key|credentials?)"
    r"(?:[_-](?:key|base|value|prod|production|v?[0-9]+))*"
)
PUBLIC_NAME = re.compile(
    r"(?i)(?:next_public|vite|react_app|expo_public|nuxt_public|gatsby|public)_.*|"
    r".*(?:public|publishable|anon|site)[_-]?key.*"
)
SAMPLE = re.compile(
    r"(?i)change|replace|example|sample|dummy|placeholder|fake|mock|your|insert|todo|"
    r"xxx|\*\*\*|test|build|insecure|\.\.\.|not[-_]?(?:a|real|used|set)|redacted|"
    r"local|develop|<|>|\$|\{\{|%\(|0123456789|123456789|abcdefgh|(.)\1{5}"
)
# Values that anyone would try first.
WEAK = frozenset(
    " admin root postgres postgresql password passwd pass secret mysql mongo redis test "
    "example changeme change-me changeit default user 123456 12345678 123456789 1234 "
    "qwerty letmein dev app db database guest rabbitmq minio minioadmin neo4j".split(
        " "
    )
)


@dataclass(slots=True)
class Spot:
    """One result. kind is a key of weakness_settings_words.KINDS. Nothing is text of a file.

    steps are other places that belong to it: (path, line, column, what is there).
    """

    kind: str
    line: int
    column: int
    certainty: str
    reason: str
    steps: list = field(default_factory=list)
    follows: bool = False  # only for workflows: another one has to end first
    scripts: tuple = ()  # only for runs-as-root: start scripts that can change the user
    mark: bytes = b""  # only for secrets in Compose files: the same for the same value


def mark_of(value):
    """Three bytes that tell whether two values are the same, and not what they are."""
    return hashlib.blake2b(value.encode("utf-8", "replace"), digest_size=3).digest()


@dataclass(slots=True)
class Reading:
    """What one file showed. facts are only for the rules that look at several files."""

    language: str
    spots: list = field(default_factory=list)
    problem: str | None = None
    facts: object = None


def secret_name(name):
    if len(name) > 200:
        return False
    return bool(SECRET_NAME.fullmatch(name)) and not PUBLIC_NAME.fullmatch(name)


def real_value(value):
    """Whether a fixed value looks like a real credential and not like a sample."""
    if len(value) < 10 or value.lower() in WEAK or SAMPLE.search(value):
        return False
    if any(char.isspace() for char in value) or value.startswith(("/", "./")):
        return False
    kinds = sum(
        any(test(char) for char in value)
        for test in (str.islower, str.isupper, str.isdigit)
    )
    return kinds >= 2 and len(set(value)) >= 7


SWITCHES = {
    "NODE_TLS_REJECT_UNAUTHORIZED": ("0",),
    "GIT_SSL_NO_VERIFY": ("1", "true", "yes", "on"),
    "PYTHONHTTPSVERIFY": ("0",),
    "NPM_CONFIG_STRICT_SSL": ("false", "0"),
}
DEBUG = {
    "FLASK_DEBUG": ("1", "true", "on", "yes"),
    "FLASK_ENV": ("development",),
    "DJANGO_DEBUG": ("1", "true", "on", "yes"),
    "APP_DEBUG": ("1", "true", "on", "yes"),
}


def switched(name, value):
    """The kind of result that a variable with this value is, or None."""
    value = value.strip().lower()
    if value in SWITCHES.get(name.upper(), ()):
        return "certificate-check-off"
    if value in DEBUG.get(name.upper(), ()):
        return "debug-variable"
    return None


COMMAND = re.compile(r"(?:\\\n|[^\n;|&])+")
TOOL = re.compile(r"(?<![\w./-])(?:curl|wget|pip3?|npm|yarn|pnpm|git)(?![\w-])")
UNCHECKED = {
    "curl": re.compile(
        r"\s(?:-[a-jl-zA-Z]*k[a-zA-Z]*|--insecure|--proxy-insecure)(?=\s|\Z)"
    ),
    "wget": re.compile(r"\s--no-check-certificate(?=\s|\Z)"),
    # pip does not ask pypi.python.org any more, so that name changes nothing.
    "pip": re.compile(
        r"\s--trusted-host(?=[\s=]|\Z)(?![\s=\\]+[\"']?pypi\.python\.org(?![\w.-]))"
    ),
    "npm": re.compile(r"strict-ssl[\s=]+[\"']?false"),
    "git": re.compile(r"(?i)http\.sslverify[\s=]+[\"']?(?:false|0)"),
}
UNCHECKED |= {
    "pip3": UNCHECKED["pip"],
    "yarn": UNCHECKED["npm"],
    "pnpm": UNCHECKED["npm"],
}
SET = re.compile(r"(?<![\w$])([A-Z][A-Z_]{4,40})=[\"']?(\w+)")
PLAIN = re.compile(r"[\s\"']http://(?!localhost|127\.|\[::1|0\.0\.0\.0|\$)")
LOCAL = r"(?:(?:[\w-]+\.)*localhost|127\.0\.0\.1|\[?::1\]?|0\.0\.0\.0)(?![\w.-])"
HERE = re.compile(rf"(?:https?://|(?<!:)\s)[\"']?{LOCAL}")
# Values that a call only sends or stores. An address in them is not the one it asks.
PASSED = {
    "curl": re.compile(
        r"(\s(?:-[a-zA-Z]*[AbcdeFHKoTuwx]|--(?:header|data[a-z-]*|referer|user-agent|form|"
        r"cookie|output|user|proxy|write-out))[\s=]+)(?:\"[^\"]*\"|'[^']*'|[^\s\"']+)"
    ),
    "wget": re.compile(
        r"(\s(?:-[OU]|--(?:header|referer|user-agent|post-data|output-document))[\s=]+)"
        r"(?:\"[^\"]*\"|'[^']*'|[^\s\"']+)"
    ),
}
# Not an address inside another one, as in https://shop.example/a?next=https://b.example
START = r"(?:(?<![^\s\"'])|(?<=--url=))"
ASKED = re.compile(
    START
    + r"(?i:(https?)://)(?:[^\s/@\"']*@)?(\[[^\]\s]*\]|[^\s\"'/:?#\\]+)(?::([^\s\"'/?#\\]+))?"
)
# curl can be told where a name leads: --resolve name:port:address
LED = re.compile(
    r"\s--(?:resolve|connect-to)[\s=]+[\"']?\+?([^\s\"':]*):([^\s\"':]*):" + LOCAL
)
# Only an address that is written out shows that the call leaves the machine.
AWAY = re.compile(START + r"https://[\w-]+(?:\.[\w-]+)+(?=[:/?\s\"']|\Z)")
SHELL = re.compile(r"\s*(?:sudo\s+(?:-\S+\s+)*)?(?:ba|z|da|k)?sh(?=\s|\Z)")


def here(tool, part):
    """Whether a command only asks this computer."""
    if tool not in PASSED:
        return bool(HERE.search(part))
    asked = {
        (host.lower(), port or ("443" if scheme.lower() == "https" else "80"))
        for scheme, host, port in ASKED.findall(part)
    }
    led = {(name.lower(), port) for name, port in LED.findall(part)}
    if not asked:
        return bool(led or HERE.search(part))
    return all(
        re.fullmatch(LOCAL, host)
        or not led.isdisjoint(
            (name, number) for name in (host, "", "*") for number in (port, "")
        )
        for host, port in asked
    )


def shell(text):
    """Yield (offset, kind, certainty) for commands that trust an unchecked answer."""
    fetched = None
    for match in COMMAND.finditer(text):
        part, start = match[0], match.start()
        if part.lstrip().startswith("#"):
            continue
        piped = text[start - 1 : start] == "|" and text[start - 2 : start - 1] != "|"
        if fetched is not None and piped and SHELL.match(part):
            yield fetched, "script-over-http", FOUND
        fetched = fetched if piped else None
        tool = TOOL.search(part)
        bare = part
        if tool and tool[0] in PASSED:
            bare = PASSED[tool[0]].sub(
                lambda m: m[1] + "-" * (len(m[0]) - len(m[1])), part
            )
        if tool and not here(tool[0], bare):
            if UNCHECKED[tool[0]].search(bare, tool.end()):
                sure = tool[0] not in PASSED or AWAY.search(bare)
                certainty = FOUND if sure else CHECK
                yield start + tool.start(), "certificate-check-off", certainty
            if tool[0] in PASSED and PLAIN.search(bare, tool.end()):
                fetched = start + tool.start()
        for setting in SET.finditer(part):
            kind = switched(setting[1], setting[2])
            if kind == "certificate-check-off":
                yield start + setting.start(), kind, FOUND


SERVER = re.compile(
    r"(?<![\w-])(?:(?P<flask>flask\s+(?:\S+\s+)*?run\b)|(?P<django>manage\.py\s+runserver\b)|"
    r"(?P<node>(?:npx\s+|pnpm\s+|yarn\s+|bunx\s+)?next\s+dev\b|(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?dev(?![\w:-])))"
)


def development_server(command):
    """Whether a start command runs a server that is made for development."""
    command = " ".join(command.split())[:2000]
    match = SERVER.search(command)
    if not match:
        return None
    if match["flask"]:
        return "debug-server" if "--debug" in command else None
    return "debug-server"


DEV_PART = re.compile(
    r"(?i)(?:^|[/._-])(?:dev|devel|develop|development|local|test|tests|testing|ci|e2e|"
    r"example|examples|sample|samples|demo|override|debug|devcontainer|docs|playground|"
    r"integration|benchmark|benchmarks|playwright|cypress|circleci|codesandbox|gitpod|builder)(?=[/._-]|\Z)"
)
LIVE_PART = re.compile(
    r"(?i)(?:^|[/._-])(?:prod|production|live|release|deploy|staging)(?=[/._-]|\Z)"
)


def for_development(path):
    return bool(DEV_PART.search(path)) and not LIVE_PART.search(path)
