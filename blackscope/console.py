"""One look for every command: arguments, help, results, messages and hints.

Results go to stdout. Messages, progress and hints go to stderr. Plain when piped.
"""

import argparse
import os
import re
import sys
import textwrap

from . import stopping
from .errors import Usage

EXIT_CODES = """exit codes:
  0    done
  1    doctor found something to fix, or a check could not read a single file
  2    refused; the message says why and what was changed
  3    stopped unexpectedly, or the result could not be delivered
  130  interrupted with Ctrl-C (143: terminated, 129: terminal closed)
"""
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
        with stopping.showing():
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


def styled(lines):
    """Print (text, style) pairs. A plain string has no style."""
    pairs = [(line, None) if isinstance(line, str) else line for line in lines]
    result(
        "\n".join(
            paint(text, style, sys.stdout) if style else text for text, style in pairs
        )
    )


class Overview:
    """Help that lists commands by task, with one example each."""

    def __init__(self, title, groups, commands, footer):
        self.title, self.groups, self.commands = title, groups, commands
        self.footer = footer

    def text(self, prog):
        text = f"{self.title}\n\nusage: {prog} COMMAND [options]\n"
        width = max(10, *(len(name) for _, names in self.groups for name in names))
        for title, names in self.groups:
            text += f"\n{title}\n"
            for name in names:
                command = self.commands[name]
                summary = command.get_default("summary") or command.description or ""
                text += f"  {name:<{width}} {summary}\n"
                example = command.get_default("example")
                if example:
                    first, *more = example.splitlines()
                    first = first.removesuffix(" \\") + (" ..." if more else "")
                    text += f"  {'':<{width}} $ {first}\n"
        return f"{text}\n{self.footer}\n{EXIT_CODES}"


class Parser(argparse.ArgumentParser):
    overview = None

    def format_help(self):
        return self.overview.text(self.prog) if self.overview else super().format_help()

    def _print_message(self, message, file=None):
        """Help that cannot be delivered fails like any other lost result."""
        if message and file is sys.stdout:
            result(message)
        else:
            super()._print_message(message, file)

    def error(self, message):
        raise Usage(self._safe(message), f"{self.prog} --help")

    def _safe(self, message):
        """Never repeat what was typed. argparse quotes it in most messages."""
        group = self.prog.removeprefix("blackscope").strip()
        if message in (
            "the following arguments are required: command",
            "the following arguments are required: action",
        ):
            return f"Choose a {group} command." if group else "Choose a command."
        if message.startswith("the following arguments are required: "):
            return f"This command also needs: {message.partition(': ')[2]}."
        match = re.match(
            r"argument ([a-zA-Z0-9/, -]+): (expected|not allowed|invalid)", message
        )
        if match and match[2] == "expected":
            return f"{match[1]} needs a value."
        if match and match[2] == "not allowed":
            return f"{match[1]} cannot be combined with another option you gave."
        if match and match[1] in ("command", "action"):
            return f"That is not a {self.prog.replace('blackscope', 'BlackScope')} command."
        if match:
            return f"{match[1]} has a value that is not accepted."
        if message.startswith("one of the arguments "):
            return "Choose one of: " + message[21:].removesuffix(" is required") + "."
        return "An argument is not recognized here."


def add_command(commands, name, summary, example, details):
    """Add one command whose help has the same parts as every other command."""
    command = commands.add_parser(
        name,
        help=summary,
        description=textwrap.fill(f"{summary[0].upper()}{summary[1:]}. {details}", 78),
        epilog=f"example:\n  {example}\n\n{EXIT_CODES}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    command.set_defaults(summary=summary, example=example)
    return command
