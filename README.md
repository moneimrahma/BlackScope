# BlackScope

**You build it. I test it. You fix it.**

BlackScope reads the code of your web application on your own computer, tells you what to fix, and writes the text that
lets your coding assistant fix it. Then it looks again:

```console
cd YOUR_PROJECT
blackscope check . --confirm-permission   # what to fix, and what only you can answer
blackscope paste                          # one text for Claude Code, Cursor or another assistant
blackscope again --confirm-permission     # what is new, still there or gone
```

It runs in the terminal, works offline and never runs or changes your code. **It does not find every vulnerability**, and
it does not crawl, attack or sign in anywhere. [Gone](docs/check.md#what-the-comparison-says) means that the scan no longer
sees it, not that it is repaired.

It is an [early development version](CHANGELOG.md) without a published release, for founders and small teams
who want a short, honest list of what to look at.

## Try it

You need Git and one of these:

- **Linux** on x86-64 or ARM, with Python 3.12 or newer, and on x86-64 also OpenSSL. On a fresh Ubuntu, first run
  `sudo apt-get update` and `sudo apt-get install -y git openssl python3-venv`.
- **A Mac with Apple silicon**, with Python 3.13 or newer. The Python that Apple brings along is too old. Get one from
  [python.org](https://www.python.org/downloads/macos/) or with `brew install python`, and Git with
  `xcode-select --install`. Run the installer with the new Python, for example `python3.13 scripts/install.py`.

```sh
git clone https://github.com/moneimrahma/BlackScope.git
cd BlackScope
python3 scripts/install.py
export PATH="$HOME/.local/bin:$PATH"
blackscope doctor
blackscope check examples/code_check --confirm-permission
```

**Do not skip the `export` line**, and run it again in each new terminal. Without it the terminal answers
`blackscope: command not found`. The last command checks a [small fictional shop](examples/code_check) that is
unsafe on purpose. Its [summary](examples/reports/code-check.txt), [report](examples/reports/code-check.md) and
[text for your coding assistant](examples/reports/code-check-brief.txt) can be read here without installing.

## Check your own code

Go to the folder of a project that you own or may review, and run the three commands from the top. `check` also takes a
[GitHub repository](docs/check.md#check-a-github-repository). Save the state of your code before your assistant
changes it, for example with a Git commit. Then
[paste the text, let it work and look again](docs/check.md#fix-it-with-your-coding-assistant).

- **It reads** Python, JavaScript, TypeScript, Go and Java, containers, workflows, database rules, server
  settings, certificates and [lock files](docs/check.md#packages-with-known-advisories).
- **It looks for** input of a visitor that reaches a dangerous place, missing checks of who may do what, secrets,
  unsafe settings, packages with known advisories, and [cryptography](docs/crypto-scan.md) that is outdated or that
  a quantum computer could break.
- **It shows** in separate parts what to fix, what is probably a weakness, what only you can answer, and what was
  not read.

## What it cannot do

- **It misses most weaknesses.** Of 111 published ones in real Python and JavaScript projects it reported 21, as
  many as the scanner Opengrep, and mostly different ones. In the last round on projects that no builder had seen,
  21 of 24 results under "Fix" were right, which narrowly missed the goal of 90 percent. Without settings of
  containers it was 3 of 5. On 20 real web apps, with a stricter rule, only 11 of 22 were right. The reader was the
  same AI model that wrote BlackScope, and no person checked it. [What was measured](docs/measurements.md) has all
  figures.
- **It misses most cryptography** that goes through a project's own classes, constants or files.
- **No result does not mean that your code is safe**, and a result can be wrong. Read each place before you act.
- It does not check whether a fix works. It is no penetration test and no proof of security or compliance.
- It is built for projects of up to about 2,000 files. Far larger ones are read only in part.

The [limitations](docs/limitations.md) list what is known to be missed or wrong.

## What else it does

- [Review a security configuration](docs/reviews.md), such as HTTPS, browser headers and cookies, with the owner's
  permission. Tested with fictional data only.
- [Manage findings](docs/findings.md) from a manual review or another scanner until each fix is reviewed under a
  second name. Tested with fictional data only.

The demonstration shows both in about ten seconds, and the [tutorial](docs/tutorial.md) explains it. The demonstration,
`rehearse` and the HTTPS request of a review work only on Linux with x86-64.

```sh
python3 scripts/demo.py
```

**Your data stays with you.** Results are plain files in `~/.blackscope` that only your account can read. They are not
encrypted, and nothing is published or deleted for you. Only three things use the network, each after you
confirm it: downloading a GitHub repository, downloading public advisories, and [one HTTPS
request](docs/reviews.md#one-https-request) in a review. No AI model is included. An experimental
option can [ask a local one](docs/architecture.md#optional-advice).

## More

| To | Read |
| --- | --- |
| Install, upgrade, remove, or work without a network | [Install](docs/install.md) |
| Understand a result, or use the check in CI | [Check](docs/check.md) |
| Look up commands, exit codes and recovery | [Command line](docs/cli.md) |
| Judge the design | [Architecture and threat model](docs/architecture.md) |
| Report a flaw in BlackScope | [Security](SECURITY.md), not an issue |
| Change something | [Contributing](CONTRIBUTING.md) |

Reviewing for someone else? Read [Responsible use](SECURITY.md#responsible-use) and the
[checklist](docs/reviews.md#checklist-for-a-real-request) first.

[Apache License 2.0](LICENSE) · [Notice](NOTICE) · [Third-party inventory](THIRD_PARTY_LICENSES.md)
