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
    EXCHANGE,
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
# An error in BlackScope itself. Only the scan sets it.
FAILED = "examination-failed"
PROBLEMS = (BROKEN, NESTED, COMPLEX, KEY_STORE, UNSUPPORTED, FAILED)
# Allowed keys of Use.parameters.
PARAMETERS = ("key_bits", "curve", "set", "signature_hash", "mode", "long_lived")
BESIDE = "ML-KEM is used in the same file. If the two are combined by hand, prefer a standard hybrid."
SIGNS_TOO = "The same key also signs. Use a key of its own for each purpose."
# Why something is a hint and not a result.
DEPENDENCY = "dependency"
IMPORT = "import"
LOADED_KEY = "loaded-key"
DEFAULT = "library-default"
PROGRAM = "openssl-program"
UNUSED = "unused-name"
HINTS = (DEPENDENCY, IMPORT, LOADED_KEY, DEFAULT, PROGRAM, UNUSED)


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
    purposes: set = field(default_factory=set)
    possible: dict = field(default_factory=dict)
    # The call that passed the name of the algorithm to a function, if one did.
    caller: object = None
    # The numbers of the files whose calls showed this use, if several are followed.
    sites: set = field(default_factory=set)

    def settled(self):
        """The purpose, if the algorithm, the call or a later call shows one.

        A key with several purposes gets the one that is urgent first.
        """
        only = self.purpose or ALGORITHMS[self.algorithm][1]
        if only and not self.both():
            return only
        order = (EXCHANGE, SIGNATURE, CERTIFICATE)
        shown = {self.purpose, *self.purposes}
        return next((p for p in order if p in shown), UNKNOWN)

    def both(self):
        """Whether one key, which can do both, encrypts and signs."""
        shown = {self.purpose, *self.purposes}
        both = EXCHANGE in shown and bool(shown & {SIGNATURE, CERTIFICATE})
        return both and ALGORITHMS[self.algorithm][1] is None

    def remark(self):
        """The note, or that a key for encryption also signs."""
        return self.note or (SIGNS_TOO if self.both() else None)

    def shown(self):
        """The algorithm. A curve key is named by its purpose once that is known."""
        if self.algorithm != "EC" or self.settled() == UNKNOWN:
            return self.algorithm
        return "ECDH" if self.settled() == EXCHANGE else "ECDSA"

    def classes(self):
        """The contract's classes. Empty means inventory only, not a finding."""
        return classify(self.algorithm, self.parameters)


@dataclass(slots=True, frozen=True)
class Hint:
    """Something that is not a result. name is a fixed name, kind one of HINTS."""

    name: str
    kind: str
    line: int = 1
    note: str | None = None


@dataclass(slots=True)
class Analysis:
    """uses also holds what belongs in the inventory only, such as AES."""

    language: str
    uses: list = field(default_factory=list)
    hints: list = field(default_factory=list)
    problem: str | None = None
    # What other files need to know about this one, see crypto_project.
    outline: object = None
    # The lines of calls that need a value which other files may decide.
    wanting: tuple = ()
    # The names of the module that hold something of a library, see Flow.carried.
    carried: dict = field(default_factory=dict)
