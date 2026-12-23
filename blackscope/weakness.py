"""What every detector of the weakness scan takes and gives back.

A detector is a module with a name in weakness_registry and these parts:

    NAME                    its name, for facts and messages
    wants(path, head)       -> bool       whether it reads this file
    read(file)              -> facts      what it learns from one file, or None
    connect(project)        -> Weaknesses, judged with the facts of all files

read sees one File and nothing else. Its facts are plain data that pickle can copy:
strings, numbers, tuples, lists, dicts and dataclasses. connect sees the Project after
every file was read. If a file was only partly understood, the facts have an attribute
problem with one of PROBLEMS, or connect calls project.partial. Neither opens a file, contacts anything or runs anything, and both
need time in proportion to what they get. All content is untrusted data.

A Weakness says what BlackScope saw, in BlackScope's own words. Text from the scanned
code never goes into it, except a name in subject. A secret never goes anywhere.
"""

from dataclasses import dataclass, field

FOUND, CHECK = "found", "check"
CERTAINTIES = (FOUND, CHECK)
HIGH, MEDIUM, LOW = "high", "medium", "low"
SEVERITIES = (HIGH, MEDIUM, LOW)
# What a detector knows that changes the severity. Missing means not known.
FACTS = (
    "needs-sign-in",
    "needs-admin",
    "read-only",
    "development-only",
    "browser-only",
    "malicious",
    "advisory-critical",
    "advisory-high",
    "advisory-moderate",
    "advisory-low",
    "changes-rights",
    "others-ask",
    "from-service",
)
# Reasons for a file that was read in part, besides those of crypto_analysis.
PROBLEMS = (
    "unsupported-lock-file",
    "no-lock-file",
    "no-advisory-data",
    "package-not-compared",
)
MAX_STEPS = 12
MAX_SUBJECT = 120
# rule: (title, CWE numbers)
RULES = {
    "sql-injection": ("Input becomes part of a database command", (89, 943)),
    "command-injection": ("Input becomes part of a shell command", (78,)),
    "code-injection": ("Input is run as code or as a template", (94, 1336)),
    "path-traversal": ("Input chooses a file path", (22,)),
    "ssrf": ("Input chooses the address of a request the server makes", (918,)),
    "xss": ("Input reaches a page as markup", (79,)),
    "open-redirect": ("Input chooses where a visitor is sent", (601,)),
    "unsafe-deserialization": (
        "Input is loaded with a loader that can run code",
        (502, 611),
    ),
    "missing-sign-in-check": ("No sign-in check was seen", (306, 862)),
    "missing-role-check": ("No check of the needed role was seen", (862, 863, 269)),
    "missing-owner-check": ("A record is not tied to the signed-in user", (639,)),
    "unverified-token-or-webhook": (
        "A token or webhook is accepted without checking its signature",
        (345, 347),
    ),
    "secret-in-code": ("A secret is written in the code", (798, 200)),
    "open-database-rules": ("Database or storage rules are open", (284,)),
    "unsafe-transport": ("A connection is not protected", (295, 319)),
    "unsafe-cookie-or-cors": (
        "Cookie or cross-site settings are unsafe",
        (1004, 614, 942, 352),
    ),
    "missing-frame-or-content-rule": (
        "Other sites can show the app in a frame",
        (1021,),
    ),
    "spoofable-or-shared-client-address": (
        "A limit depends on an address that a visitor can choose",
        (348, 307),
    ),
    "weak-random": ("A secret value comes from predictable random numbers", (338,)),
    "debug-in-production": ("Debug mode is on in settings that go live", (489, 209)),
    "unsafe-container": ("A container has more rights than it needs", (250, 538)),
    "unsafe-workflow": ("A workflow runs text or code of strangers", (94, 829)),
    "known-vulnerable-dependency": ("A package has a published advisory", (1395,)),
    "client-decides": (
        "The visitor sets a field that the server should set",
        (915, 602),
    ),
    "unsafe-upload": ("An uploaded file is stored without enough limits", (434, 400)),
    "private-data-exposed": ("Private data is returned or logged", (200, 532)),
}


@dataclass(slots=True, frozen=True)
class Step:
    """One place on the way of a value. what is BlackScope's own text."""

    path: str
    line: int
    what: str


@dataclass(slots=True, frozen=True)
class Weakness:
    """One result.

    what: one sentence, what was seen. A detector sets no severity: weakness_recommend
    does, from the rule, the certainty and facts.
    api: the dangerous call or setting as a fixed name, with the library first, such as
    pg.query. It chooses the fix together with framework, the web framework or None.
    steps: where input enters, what it passes and where it ends, in this order.
    question: what a person has to find out. A check needs one, and only a check.
    subject: a name such as a package, shown as data. note: more in our own words.
    cwe: one of the rule's numbers, if one fits better than the others.
    key: tells results with the same rule and path apart when lines move.
    """

    rule: str
    path: str
    line: int
    certainty: str
    what: str
    api: str | None = None
    column: int = 1
    steps: tuple = ()
    question: str | None = None
    framework: str | None = None
    facts: tuple = ()
    subject: str | None = None
    note: str | None = None
    cwe: int | None = None
    key: str = ""

    def __post_init__(self):
        ok = (
            self.rule in RULES
            and self.certainty in CERTAINTIES
            and self.what
            and set(self.facts) <= set(FACTS)
            and bool(self.question) == (self.certainty == CHECK)
            and (self.cwe is None or self.cwe in RULES[self.rule][1])
            and len(self.subject or "") <= MAX_SUBJECT
            and len(self.steps) <= MAX_STEPS
            and self.line > 0
            and self.column > 0
        )
        if not ok:
            raise ValueError("A weakness is not complete")


@dataclass(slots=True, frozen=True)
class Route:
    """One function that a visitor can reach. The route finder makes these.

    path, name and line: the function, named as in weakness_names, or name "" and its
    line if it has none. inputs: its parameters that hold what the visitor sent.
    method and address are shown as data. checks: what was seen in front of it.
    """

    path: str
    name: str
    line: int
    framework: str
    inputs: tuple = ()
    method: str | None = None
    address: str | None = None
    checks: tuple = ()


@dataclass(slots=True)
class File:
    """One file as a detector gets it. language is None for anything but code."""

    path: str
    content: bytes
    language: str | None = None
    test: bool = False
    _code: object = field(default=None, repr=False)

    def text(self):
        return self.content.decode("utf-8", "replace")

    def code(self):
        """The Code of a Python, JavaScript or TypeScript file, read once for all."""
        if self._code is None:
            from . import weakness_code

            self._code = weakness_code.read(self)
        return self._code
