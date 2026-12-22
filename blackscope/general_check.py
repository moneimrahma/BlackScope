"""Run Opengrep, if the user installed it, with rules from a folder the user names.

BlackScope has no rules of its own for general weaknesses. It starts the program without
a shell, reads what it wrote and passes on a smaller SARIF file, as somebody else's
report. That file holds the text of the rules and never text of the scanned code.
"""

import json
import os
import re
import shutil
import signal
from collections import Counter
from hashlib import sha256
from pathlib import Path

from . import programs, stopping
from .crypto_walk import FOLDERS, shown
from .findings_import import LEVELS as SEVERITY
from .findings_import import MAX_BYTES, MAX_FINDINGS, SEVERITIES
from .guidance import many
from .policy import require

NAME = "opengrep"
TESTED = ("2.2.0",)
INSTALL = (
    "curl -fL -o ~/.local/bin/opengrep https://github.com/opengrep/opengrep/releases/"
    "download/v2.2.0/opengrep_linux_x86 && echo "
    '"c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74 '
    '$HOME/.local/bin/opengrep" | sha256sum -c && chmod 755 ~/.local/bin/opengrep'
)
GUIDE = "docs/general-check.md in the source checkout"

SECONDS = 900
FILE = 64 * 1024 * 1024
LARGEST = 1024 * 1024
RULE_FILES = 20_000
RULE_BYTES = 64 * 1024 * 1024
TEXT = 4000
SHORT = 500
# A record repeats the rule's text for each result, and one import has a size limit.
STORED = 24 * 1024 * 1024
LONGEST = 1000
# The program still scanned and wrote its results: some files or rules had problems.
PARTLY = (2, 3, 4, 5, 8)
IGNORED_RULE_FILE = re.compile(rb"(?m)^.{0,40}skipping invalid rule config ")
EXCLUDED = "cli_exclude_flags_match"
BROKEN = "analysis_failed_parser_or_internal_error"

NOTHING = (
    "Other weaknesses, such as injection, missing access checks and leaked keys, "
    "were not checked"
)
PROBLEMS = {
    "time": "it needed more than 15 minutes and was stopped",
    "output": "it wrote more than BlackScope reads. Check a smaller folder",
    "missing": "it could not be started",
    "stopped": "it ended before it was done",
    "refused": "it reported an error and gave no result",
    "unreadable": "its result could not be read",
}


def arguments(add):
    add(
        "--general-rules",
        metavar="FOLDER",
        help="local folder with rules for Opengrep, to look for other weaknesses too",
    )
    add(
        "--scanner",
        metavar="PATH",
        help="the opengrep program, if it is not on PATH or not a tested version",
    )
    add(
        "--no-general",
        action="store_true",
        help="do not look for other weaknesses",
    )


def _program(chosen, directory):
    if chosen is None:
        path = programs.find(NAME)
    else:
        path = os.path.abspath(chosen)
        require(
            os.path.isfile(path) and os.access(path, os.X_OK),
            "The scanner is not a program",
        )
    if path is None:
        return None
    real = Path(path).resolve()
    require(
        not real.is_relative_to(directory) and not Path(path).is_relative_to(directory),
        "The scanner is inside the code to be checked",
    )
    return str(real)


def _rules(folder):
    """Return the folder and one hash over all rule files, so a run can be repeated."""
    root = Path(folder).resolve()
    require(root.is_dir(), "The rules folder is not a folder")
    names, total, result = [], 0, sha256()
    for path, folders, files in os.walk(root):
        stopping.check()
        folders[:] = [name for name in folders if name != ".git"]
        names += [Path(path, n) for n in files if n.endswith((".yml", ".yaml"))]
        require(len(names) <= RULE_FILES, "The rules folder is too big")
    require(names, "The rules folder holds no rules")
    for path in sorted(names):
        if not path.is_file():
            continue
        total += path.stat().st_size
        require(total <= RULE_BYTES, "The rules folder is too big")
        name = os.fsencode(path.relative_to(root))
        result.update(sha256(name).digest() + sha256(path.read_bytes()).digest())
    return root, result.hexdigest()


def _options(folder):
    """Its own empty home and no other program within reach. No proxy, no login."""
    return {
        "env": {
            "HOME": str(folder / "home"),
            "TMPDIR": str(folder / "temporary"),
            "PATH": str(folder / "none"),
            "LC_ALL": "C",
            # Version 2.2.0 has neither. Other versions and Semgrep know these names.
            "SEMGREP_SEND_METRICS": "off",
            "SEMGREP_ENABLE_VERSION_CHECK": "0",
        },
        "cwd": folder / "home",
        "file_size": FILE,
    }


def _version(program, options):
    code, out, _ = programs.run(
        [program, "--version"], seconds=60, output=4096, **options
    )
    found = re.fullmatch(rb"\s*([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})\s*", out)
    if code or not found:
        raise programs.Failed("missing")
    return found[1].decode()


def _inside(folder, directory):
    """The pattern that leaves out one of BlackScope's own folders, if it is in there."""
    if not folder.is_relative_to(directory):
        return []
    name = str(folder.relative_to(directory))
    return ["--exclude=/" + re.sub(r"([][\\*?!# ])", r"\\\1", name)]


def _command(program, directory, rules, folder):
    own = [(Path.home() / ".blackscope").resolve(), folder.parent.resolve()]
    return [
        program,
        "scan",
        f"--config={rules}",
        "--sarif",
        f"--output={folder / 'result.sarif'}",
        f"--json-output={folder / 'result.json'}",
        # What the scanned code says about itself decides nothing.
        f"--project-root={directory}",
        "--no-git-ignore",
        "--x-ignore-semgrepignore-files",
        *(f"--exclude={name}" for name in sorted(FOLDERS)),
        *(word for path in own for word in _inside(path, directory)),
        f"--max-target-bytes={LARGEST}",
        "--no-rewrite-rule-ids",
        "--skip-invalid-configs",
        "--timeout=5",
        "--timeout-threshold=3",
        "--max-memory=2048",
        "--no-autofix",
        "--no-error",
        "--verbose",
        str(directory),
    ]


def _read(path):
    with open(path, "rb") as stream:
        data = stream.read(FILE + 1)
    if len(data) >= FILE:
        raise programs.Failed("output")
    # Names of files and messages can hold any bytes.
    return json.loads(data.decode("utf-8", "replace"))


def _relative(path, root):
    if not path.startswith(root + "/"):
        raise ValueError
    return shown(path[len(root) + 1 :])


def _rule(rule):
    """The rule's own words. Results repeat them with pieces of the code filled in."""
    name = rule["id"]
    if not (isinstance(name, str) and name.isprintable() and 0 < len(name) <= 500):
        raise ValueError
    text = rule["fullDescription"]["text"].strip()
    title = rule["shortDescription"]["text"].strip()
    if not title or title.startswith("Opengrep Finding: "):
        title = text.partition("\n")[0] or name
    level = rule.get("defaultConfiguration", {}).get("level", "warning")
    return {"id": name, "title": title[:300], "text": text, "level": level}


def _results(run, root):
    """Name, level, place and marks of each result, the most severe first."""
    found = []
    for entry in run["results"]:
        (place,) = entry["locations"]
        place = place["physicalLocation"]
        path = _relative(place["artifactLocation"]["uri"], root)
        if len(path) > LONGEST:
            path = path[:LONGEST] + "..."
        line, column = (place["region"][n] for n in ("startLine", "startColumn"))
        if type(line) is not int or type(column) is not int:
            raise TypeError
        found.append(
            {
                "rule": entry["ruleId"],
                "level": entry.get("level"),
                "path": path,
                "line": max(1, line),
                "column": max(1, column),
                "marked": bool(entry.get("suppressions")),
            }
        )
    return found


def _sarif(version, rules, found, length):
    listed = [rules[name] for name in sorted({entry["rule"] for entry in found})]
    results = []
    for entry in found:
        place = {
            "artifactLocation": {"uri": entry["path"]},
            "region": {"startLine": entry["line"], "startColumn": entry["column"]},
        }
        result = {
            "ruleId": entry["rule"],
            "level": entry["level"],
            "message": {"text": rules[entry["rule"]]["title"]},
            "locations": [{"physicalLocation": place}],
        }
        if entry["marked"]:
            result["suppressions"] = [{"kind": "inSource"}]
        results.append(result)
    driver = {
        "name": "Opengrep",
        "version": version,
        "rules": [
            {
                "id": rule["id"],
                "shortDescription": {"text": rule["title"]},
                "help": {"text": rule["text"][:length]},
            }
            for rule in listed
        ],
    }
    document = {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": driver}, "results": results}],
    }
    return json.dumps(document).encode()


def _collect(folder, root, version, code, errors):
    """Turn what the program wrote into counts and a file without any source text."""
    try:
        (run,) = _read(folder / "result.sarif")["runs"]
        other = _read(folder / "result.json")
        driver = run["tool"]["driver"]
        if (driver["name"], other["version"]) != ("Opengrep", version):
            raise ValueError
        rules = {rule["id"]: _rule(rule) for rule in driver["rules"]}
        found = _results(run, root)
        for entry in found:
            rule = rules[entry["rule"]]
            entry["level"] = entry["level"] or rule["level"]
            entry["severity"] = SEVERITY[entry["level"]]
        scanned = {_relative(path, root) for path in other["paths"]["scanned"]}
        skipped = {
            _relative(entry["path"], root): entry["reason"]
            for entry in other["paths"].get("skipped", ())
        }
        partly = {path for path, why in skipped.items() if why == BROKEN}
        unusable = set()
        for entry in other["errors"]:
            if entry.get("path"):
                partly.add(_relative(entry["path"], root))
            else:
                unusable.add(entry.get("rule_id") or "")
    except programs.Failed:
        raise
    except FileNotFoundError:
        raise programs.Failed("refused") from None
    except (
        OSError,
        ValueError,
        LookupError,
        TypeError,
        AttributeError,
        RecursionError,
    ):
        raise programs.Failed("unreadable") from None
    if not rules or code and not scanned:
        full = any("File too large" in str(e.get("message")) for e in other["errors"])
        raise programs.Failed("output" if full else "refused")
    order = {name: number for number, name in enumerate(SEVERITIES)}
    found.sort(
        key=lambda e: (
            order[e["severity"]],
            e["path"],
            e["line"],
            e["column"],
            e["rule"],
        )
    )
    kept = found[:MAX_FINDINGS]
    data = None
    if kept:
        data = _sarif(version, rules, kept, TEXT)
        size = {
            name: len(json.dumps(rule["text"][:TEXT])) for name, rule in rules.items()
        }
        stored = sum(size[entry["rule"]] for entry in kept)
        if len(data) > MAX_BYTES or stored > STORED:
            data = _sarif(version, rules, kept, SHORT)
        if len(data) > MAX_BYTES:
            raise programs.Failed("output")
    files_not_usable = len(IGNORED_RULE_FILE.findall(errors))
    not_read = [why for why in skipped.values() if why not in (EXCLUDED, BROKEN)]
    problems = code, partly, unusable, files_not_usable, len(kept) < len(found)
    whole = not any(problems)
    return {
        "status": "done" if whole else "incomplete",
        "findings": len(kept),
        "severities": dict(Counter(entry["severity"] for entry in kept)),
        "marked_in_code": sum(entry["marked"] for entry in kept),
        "not_kept": len(found) - len(kept),
        "files": {
            "read": len(scanned - partly),
            "partly_read": len(partly),
            "not_read": len(not_read),
        },
        "rules": {
            "used": len(rules),
            "not_usable": len(unusable),
            "files_not_usable": files_not_usable,
        },
        "sarif": data,
    }


def run(directory, workspace, *, scanner=None, rules=None, progress=lambda text: None):
    """Return a status, numbers and SARIF bytes. A missing or failing program is a status."""
    directory = Path(directory).resolve()
    result = {"status": "not-installed", "findings": 0, "version": None, "sarif": None}
    chosen = _rules(rules) if rules is not None else None
    program = _program(scanner, directory)
    if program is None:
        return result
    if chosen is None:
        return result | {"status": "no-rules"}
    folder = Path(workspace) / "general"
    for name in ("home", "temporary", "none"):
        (folder / name).mkdir(mode=0o700, parents=True)
    options = _options(folder)
    try:
        result["version"] = version = _version(program, options)
        result["tested"] = version in TESTED
        if not result["tested"] and scanner is None:
            return result | {"status": "untested-version"}
        progress(f"Running Opengrep {version} with your rules (up to 15 minutes)")
        code, _, errors = programs.run(
            _command(program, directory, chosen[0], folder),
            seconds=SECONDS,
            output=1024 * 1024,
            **options,
        )
        if code < 0:
            raise programs.Failed("output" if code == -signal.SIGXFSZ else "stopped")
        if code and code not in PARTLY:
            raise programs.Failed("refused")
        root = os.fsencode(directory).decode("utf-8", "replace")
        found = _collect(folder, root, version, code, errors)
        found["rules"]["sha256"] = chosen[1]
        return result | found
    except programs.Failed as error:
        return result | {"status": "failed", "problem": error.kind}
    finally:
        with stopping.held():
            shutil.rmtree(folder, ignore_errors=True)


def _scan_text(result):
    files, rules, version = result["files"], result["rules"], result["version"]
    seen = files["read"] + files["partly_read"]
    if result["findings"]:
        levels = ", ".join(
            f"{result['severities'][name]} {name}"
            for name in SEVERITIES
            if name in result["severities"]
        )
        yield (
            f"Opengrep {version} reported {many(result['findings'], 'result')} in "
            f"{many(seen, 'file')}, with {many(rules['used'], 'rule')} you chose: {levels}."
        )
        yield "They come from Opengrep and your rules, not from BlackScope. Nobody has confirmed them."
    elif seen:
        yield (
            f"Opengrep {version} reported nothing in {many(seen, 'file')}, with "
            f"{many(rules['used'], 'rule')} you chose. That does not mean that nothing is there."
        )
    else:
        yield f"{NOTHING}: your rules cover no file of this code."
    if result["status"] == "incomplete":
        yield "The run was not complete:"
    for number, text in (
        (files["partly_read"], "could be read only in part"),
        (files["not_read"], "not read, most often because of a size over 1 MiB"),
    ):
        if number:
            yield f"  {many(number, 'file')} {text}"
    for number, thing, text in (
        (rules["not_usable"], "rule problem", "reported by Opengrep"),
        (rules["files_not_usable"], "file", "in the rules folder held no usable rules"),
        (result["not_kept"], "more result", "left out, the least severe ones"),
    ):
        if number:
            yield f"  {many(number, thing)} {text}"
    if result["marked_in_code"]:
        yield (
            f"{many(result['marked_in_code'], 'result')} marked in the code as to be ignored. "
            "Included here."
        )
    yield "Rules see few missing access checks. Look at those yourself."


def text(result):
    """Fixed words and numbers only."""
    status, version = result["status"], result["version"]
    if status == "not-installed":
        return [
            f"{NOTHING}: Opengrep is not installed. To install it:",
            f"  {INSTALL}",
            f"Then name a folder with rules: --general-rules FOLDER. See {GUIDE}.",
        ]
    if status == "no-rules":
        return [
            f"{NOTHING}: Opengrep needs rules, and none were named.",
            f"Add --general-rules FOLDER. Where to get rules: {GUIDE}.",
        ]
    if status == "untested-version":
        return [
            f"{NOTHING}: Opengrep {version} is installed, and only {', '.join(TESTED)} was tested.",
            "Install that version, or name this one with --scanner PATH to use it anyway.",
        ]
    if status == "failed":
        return [
            f"{NOTHING}: Opengrep did not finish, {PROBLEMS[result['problem']]}.",
            "Nothing of this run was kept.",
        ]
    lines = list(_scan_text(result))
    if not result["tested"]:
        lines.append(f"Version {version} was not tested with BlackScope.")
    return lines
