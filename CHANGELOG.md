# Changelog

0.6.0 is the first published version, an early preview. [What was measured](docs/measurements.md) names the
commit of each result.

## 0.6.0 · early preview, 2026-12-23

**Added**

- [`blackscope paste`](docs/check.md#fix-it-with-your-coding-assistant) prints one text that tells
  your coding assistant to fix everything the last check found, and nothing else.
- `blackscope again` checks the same project once more and compares: what is new, still there, gone,
  or could not be compared. Gone means only that the scan no longer sees it.
  If nothing changed, it says what a person has to decide instead of asking for another round.
- BlackScope runs on Linux with ARM and on macOS with Apple silicon, there with Python 3.13 or
  newer. Only `rehearse` and `collect` still need Linux with x86-64. What is
  [weaker on macOS](docs/limitations.md#systems) is listed.

**Changed**

- `check`, `again` and `crypto scan` exit with 1 if there are files of code or settings but not one
  was read. Before, they exited with 0.
- `doctor` checks only what the system can do, and names the rest in one sentence.
- `brief.txt` of a check asks for all steps in one go, with rules against hiding code from the scan,
  weakening tests and made-up repairs. Before, it asked to stop after each step.
  It says each rule once, and leaves reasons, most example code and tests to the `brief-NAME.txt` files.
- The [example shop](examples/code_check) has a few weaknesses on purpose, so that each part of the result shows
  something. Before, it had only cryptography.
- The documents are shorter: ten pages in `docs` instead of 23. Figures and known gaps are kept.
- A check keeps one more private file, `check-state.json`. Version 0.5 refuses such records and
  leaves them as they are.

**Fixed**

- `check` asks about debug mode in Django and Flask if another line or file sets it too. It
  reports `curl -k` to another computer even if an option or a header names this one, and a
  cookie without protection even if the file sets `secure` for something else.
- In a project with more than 10,000 results, each kind of result keeps a share of the places.
- A group of packages in the terminal shows the one with the most serious advisory.
- `check` finds keys in UTF-16 files of every kind that it reads, as some Windows programs write them.

## 0.5.0.dev0

**Added**

- [`blackscope check`](docs/check.md) is one scan with one result: weaknesses found by rules
  of its own, first what the code shows and what is probably a weakness, then questions for a
  person, then cryptography, then what was not read. `--sarif` prints the results for CI,
  `--track` puts them into a findings record, and `--jobs` sets how many processes read files.
  `blackscope show` prints a saved result again.
- [What it looks for](docs/check.md#what-it-looks-for): input of a visitor that reaches a
  dangerous place, missing checks of the sign-in, the role and the owner, secrets, private data,
  and unsafe settings of the app, containers, workflows and databases. It follows input from
  file to file in Python, JavaScript, TypeScript, Go and Java. Only what the code
  shows in one place is called a problem. An input that seems to reach a dangerous call is
  probably a weakness, and the rest is a question. The README says [what was
  measured](docs/measurements.md), the [limitations](docs/limitations.md#code-scan) name
  known mistakes, and a [comparison](docs/measurements.md) shows other scanners beside it.
- A fix brief for each recommendation of the check, with an example for common frameworks.
- `check` compares the versions in [lock files](docs/check.md#packages-with-known-advisories) with published
  advisories that `blackscope advisories update` keeps on your computer. The report says how
  new they are, and which lists of packages could not be compared.
- Lists of packages up to 32 MiB are read, also from GitHub.

**Changed**

- The files of a check are called `check-report` and `check-findings`. Records of 0.4 stay
  readable. Version 0.4 refuses the new ones and leaves them as they are.

**Removed**

- Running Opengrep, with `--general-rules`, `--scanner` and `--no-general`. Its results in
  records of 0.4 can still be read, exported and deleted.

**Fixed**

- A weaker key size or algorithm is no longer hidden behind a stronger one when a loop counts
  through a list, a function sets a variable or a table of the file, a field is changed
  through its class, a Java enum or record changes what it gets, an entry of a list is
  replaced or added, or a size is changed in a branch.
- A TLS cipher list that is made longer in the code keeps the names it had, and `!kRSA` and
  similar parts take out what they exclude.
- A code scan of 0.4 that holds results of Opengrep can be inspected and deleted. Version 0.4
  itself refused, because its report also names the findings record with those results.

## 0.4.0.dev0

**Added**

- [`blackscope check`](docs/crypto-scan.md): reads a directory and lists cryptography that
  is weak today or that a large quantum computer could break, with an order for the changes
  and a source for each recommendation. It reads Python, JavaScript, TypeScript, Go and
  Java, settings of nginx, Apache, OpenSSL and OpenSSH, certificates, keys and lists of
  packages. It is offline and runs none of the code. `crypto scan` is this part alone, and
  `crypto show` prints a saved result again.
- Fix briefs: plain text for a developer or a coding assistant, with the places, what to use
  instead, what else must change and how to test it.
- `crypto-findings.json`, which `findings import` accepts, to track each result to its fix.
- [GitHub addresses](docs/check.md#check-a-github-repository): `check` can download one state of a repository, after
  you confirm the address, and removes the copy at the end.
- Other weaknesses: `check` can run Opengrep if you install it and
  name rules. BlackScope includes neither.
- [Evaluation of the code scan](evaluation/README.md), with labels frozen before the
  first run. [On real public projects](docs/measurements.md) the scan misses most uses
  that go through a project's own classes, constants or files.
- An [example project](examples/code_check) with its [reports](examples/reports).

**Changed**

- `status`, `recover`, `retention` and `delete` also handle the records of code scans.
  `status` names temporary folders that a killed `check` left behind.

**Fixed**

- `delete`, `recover` and `findings export` no longer remove a review file of another record
  that was moved into a findings record under the name of a findings file.

**Next**

- Follow names across files and through a project's own classes and constants.

## 0.3.0.dev0

**Added**

- [Findings from elsewhere](docs/findings.md): import SARIF or JSON, remove
  listed secret formats, flag text that may still hold a secret, find
  duplicates, record decisions, fixes and closure by another reviewer, and export.
  Findings records made by earlier development builds that hold no import are refused.
  Delete them and start again.
- [`status`, `recover` and `doctor`](docs/cli.md), `status` and `doctor` with `--json`.
- `retention` and `delete`, also after permission ended. `--unverified` covers
  your own records that this version cannot check, and `--unidentified` those in which
  no file holds the record ID.
- `findings suggest`: what to review next, likely repeats and unsupported claims, by fixed
  rules.
- `explain --provider local`: an optional choice by a local service you run. Sends one
  observation, only with `--confirm-local`, and says whether it was sent. No model is
  included.
- Reports start with what matters, the first action and what was not checked. Each
  finding says when it may not apply and how to check a change.
- [Installer](docs/install.md) with upgrade, rollback, offline use and removal;
  identical builds from one commit; dependency inventory; upgrade and advisory checks.
- [Findings evaluation](evaluation/README.md) with labels frozen before scoring.
- Issue templates. CI on Python 3.12 to 3.15 and on OpenSSL 3.5.

**Changed**

- Snapshot files must belong to you and have mode 0600.
- `report.json` has `"schema": "blackscope-report/2"`. Reports from 0.2.0 still work and
  are not rewritten. 0.2.0 cannot approve or delete a record with a new report.
- Refusals still exit with 2 and start with `Denied:`. More lines may follow. Faults and
  lost output exit with 3, Ctrl-C with 130.
- Permission is checked again before each save and before output.
- Approvals of demo and rehearsal records are labeled as simulated.

**Fixed**

- The rehearsal application ends its TLS session properly, which OpenSSL 3.5 needs.

**Fixed since the first 0.3 development builds**

- Redaction reads the structure around a value instead of single patterns, and the guide
  lists the exact tested formats and their exceptions.
- Findings that one file lists apart are no longer suspected later. Results without a
  location are merged only when their messages and details agree. SARIF rules are read from
  extensions too.
- A shortened findings history is refused. If the disk fails just after a change was saved,
  the message says so. Exports no longer hold the hash of an imported file.
- An unfinished withdrawal blocks reviews and findings commands. `recover`, `delete`,
  `findings import` and `findings export` never remove or replace a file that names another
  record, also after a folder was renamed. A recovery that cannot finish names the way to
  delete.
- A stop signal no longer hangs the rehearsal while it waits for its application.
- A stop signal is remembered when Python loses its exception. The command then stops
  before its next request, step or save, and never reports plain success.
- `init` keeps a record once its permission is saved, even if `init` is then stopped, so a
  used attempt is never given back.
- Builds are identical across Python 3.12 to 3.15. The installer refuses a damaged install
  marker, the root user and a second run at the same time, and leaves files it did not
  create alone.
- The evaluation scorer notices 21 of 22 versions broken on purpose. The first scorer
  noticed 6. The published figures did not change.
