"""The form of one fix, shared by the tables of the languages."""

from typing import NamedTuple


class Fix(NamedTuple):
    """How to repair one mistake with one library or framework.

    code is a short example in fixed text, or "" if words are enough.
    """

    text: str
    code: str
    sources: tuple


def fix(text, code, *sources):
    return Fix(text, code, sources)
