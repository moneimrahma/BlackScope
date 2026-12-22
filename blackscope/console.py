"""Results on stdout. Messages, progress and hints on stderr. Plain when piped."""

import os
import sys

STYLES = {"bold": "1", "dim": "2", "red": "31", "green": "32", "yellow": "33"}


class OutputLost(Exception):
    """The command finished its work but stdout did not accept the result."""


def terminal(stream):
    try:
        return stream is not None and stream.isatty()
    except ValueError:
        return False


def paint(text, style, stream):
    if (
        not terminal(stream)
        or os.environ.get("NO_COLOR")
        or os.environ.get("TERM", "dumb") == "dumb"
    ):
        return text
    return f"\033[{STYLES[style]}m{text}\033[0m"


def result(text):
    stream = sys.stdout
    try:
        if stream is None:
            raise OSError("closed")
        stream.write(text if text.endswith("\n") else text + "\n")
        stream.flush()
    except (OSError, ValueError) as error:
        _silence(stream)
        raise OutputLost from error


def _silence(stream):
    """Stop the interpreter from failing again when it flushes at exit."""
    try:
        target = stream.fileno()
        sink = os.open(os.devnull, os.O_WRONLY)
        os.dup2(sink, target)
        os.close(sink)
    except (AttributeError, OSError, ValueError):
        return


def message(text, style=None):
    stream = sys.stderr
    if stream is None:
        return
    try:
        print(paint(text, style, stream) if style else text, file=stream, flush=True)
    except (OSError, ValueError):
        _silence(stream)


def progress(text):
    if terminal(sys.stderr):
        message(f"... {text}", "dim")
