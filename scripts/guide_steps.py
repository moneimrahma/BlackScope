"""Print the commands of a guide that CI runs, or fail if any are missing."""

import re
import sys
from pathlib import Path

START = (
    "git clone https://github.com/moneimrahma/BlackScope.git",
    "python3 scripts/install.py",
)
REQUIRED = {
    "README.md": (*START, "python3 scripts/demo.py"),
    "docs/install.md": (
        *START,
        "blackscope rehearse",
        "git pull",
        "python3 scripts/install.py --uninstall",
        "python3 scripts/install.py --offline wheels",
        "python -m unittest discover -s tests",
    ),
}


def steps(text, required):
    """Blocks marked sh run; blocks marked console hold placeholders."""
    commands, language = [], None
    for line in text.splitlines():
        fence = re.fullmatch(r"\s*(?:`{3,}|~{3,})(.*)", line)
        if fence and language is None:
            language = fence[1]
            if language not in ("sh", "console"):
                raise SystemExit(f"Mark this block sh or console: {line}")
        elif fence:
            language = None
        elif language == "sh":
            commands.append(line)
    if language is not None:
        raise SystemExit("A command block is not closed")
    missing = [command for command in required if command not in commands]
    if missing:
        raise SystemExit("The guide no longer runs: " + "; ".join(missing))
    return "\n".join(commands)


if __name__ == "__main__":
    print(steps(Path(sys.argv[1]).read_text(), REQUIRED[sys.argv[1]]))
