"""What every analyzer of the code scan takes and gives back.

An analyzer is a module with a name in crypto_registry and two functions:

    wants(path, head)       -> bool
    analyze(path, content)  -> Analysis

path is relative to the scanned directory and uses "/". head is the first 4096 bytes.
content is the whole file as bytes, at most MAX_SOURCE of them. Both are untrusted. An
analyzer opens no file, contacts nothing, runs nothing and needs time in proportion to
the size of the content. It returns fixed names only and never text from the file.
"""

from dataclasses import dataclass, field

from .crypto_catalog import (
    ALGORITHMS,
    CERTIFICATE,
    POST_QUANTUM,
    SIGNATURE,
    UNKNOWN,
    classify,
)

MAX_SOURCE = 1024 * 1024
# Problems an analyzer may report. The file is then listed as not fully examined.
BROKEN = "broken-syntax"
NESTED = "nested-too-deeply"
COMPLEX = "too-complex"
KEY_STORE = "unsupported-key-store"
UNSUPPORTED = "unsupported-language"
PROBLEMS = (BROKEN, NESTED, COMPLEX, KEY_STORE, UNSUPPORTED)
# Allowed keys of Use.parameters.
PARAMETERS = ("key_bits", "curve", "set", "signature_hash", "mode", "long_lived")
COMBINED = "Combined with ML-KEM in the same code, so it is one half of a hybrid."


@dataclass(slots=True, eq=False)
class Use:
    """One use of cryptography at one place. api and note are BlackScope's own text."""

    api: str
    algorithm: str
    purpose: str | None = None
    parameters: dict = field(default_factory=dict)
    note: str | None = None
    line: int = 1
    column: int = 1
    # Only crypto_flow uses the rest.
    loose: bool = False
    absorbed: bool = False
    hybrid: bool = False
    purposes: set = field(default_factory=set)

    def settled(self):
        """The purpose, if the algorithm, the call or all later calls show one."""
        purpose = self.purpose or ALGORITHMS[self.algorithm][1]
        if purpose is None and self.purposes == {SIGNATURE, CERTIFICATE}:
            purpose = SIGNATURE
        elif purpose is None and len(self.purposes) == 1:
            (purpose,) = self.purposes
        return purpose or UNKNOWN

    def classes(self):
        """The contract's classes. Empty means inventory only, not a finding."""
        if self.hybrid:
            return [POST_QUANTUM]
        return classify(self.algorithm, self.parameters)


@dataclass(slots=True, frozen=True)
class Hint:
    """A dependency, or an import without a use. name is a known package name."""

    name: str
    kind: str  # "dependency" or "import"
    line: int = 1


@dataclass(slots=True)
class Analysis:
    """uses also holds what belongs in the inventory only, such as AES."""

    language: str
    uses: list = field(default_factory=list)
    hints: list = field(default_factory=list)
    problem: str | None = None
