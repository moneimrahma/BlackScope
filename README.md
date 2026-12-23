# BlackScope

**You build it. I test it. You fix it.**

BlackScope reads your code for common weaknesses of web applications and for cryptography
that needs a change, reviews security configuration and manages findings that others
prepared. **It does not find every vulnerability.** It does not crawl, attack or sign in
anywhere.

It is a command-line tool that does three jobs, privately and offline:

1. **Checks your code.** [`blackscope check`](docs/check.md) follows what a visitor sends
   to the places where it can do harm, and looks at settings, packages and cryptography. It
   says what to fix, what is probably a weakness and what only you can answer, the most
   serious first, and writes a brief for your developer or coding assistant.
2. **Reviews a security configuration.** It takes the settings you or a permitted
   check recorded, such as HTTPS, browser headers and cookies, and writes a private
   report: what is missing, why it may matter, what to do first and what is unknown.
3. **Manages findings that others prepared.** It imports results from a manual
   review or a scanner, shows which ones name evidence, helps you merge
   duplicates, and tracks each one until the fix is reviewed under a second name.

A missing setting in a report is a point to decide on, not a proven weakness.

| It is for | It is not for |
| --- | --- |
| Founders and small teams who want a short, honest list of what to look at | Anyone looking for a penetration test, or for proof that nothing is wrong |
| Reviewers who have written permission and need to keep evidence, decisions and consent in order | Reviewing a system without its owner's permission |
| Teams with scanner output or review notes that nobody has sorted yet | Proving that a product is secure or compliant |

This is a [development version](CHANGELOG.md) without a published release. Reviews and
imported findings have been tested with fictional data only. The code check has also
been tried on [real public projects](#what-was-measured), where it missed a lot.

## Try it in ten minutes

You need Linux on x86-64 with Python 3.12 or newer, Git and OpenSSL. On a fresh Ubuntu,
first run `sudo apt-get update` and `sudo apt-get install -y git openssl python3-venv`.

```sh
git clone https://github.com/moneimrahma/BlackScope.git
cd BlackScope
python3 scripts/install.py
export PATH="$HOME/.local/bin:$PATH"
blackscope doctor
python3 scripts/demo.py
```

**Do not skip the `export` line.** Without it the terminal answers
`blackscope: command not found`. Run it again in each new terminal, or log out and
in once if your system adds `~/.local/bin` by itself, as Ubuntu does.

The installer downloads one build tool and checks its hash. `doctor` checks that
your computer has what BlackScope needs. The demo uses no network and only fictional
data. It prints every command it runs, reviews a small web application before and
after a fix, takes imported findings from first report to closure, and ends with the
paths of the reports. Afterwards, `blackscope status` lists your records and what
to do next with each.

The [tutorial](docs/tutorial.md) explains what you saw, what to try next and how to
clean up. To look before you install, open the example reports:

- Code check of [a small fictional shop](examples/code_check): [summary](examples/reports/code-check.txt),
  [report](examples/reports/code-check.md), [text for your coding assistant](examples/reports/code-check-brief.txt)
- Configuration review: [Markdown](examples/reports/configuration-review.md),
  [JSON](examples/reports/configuration-review.json)
- Imported findings: [Markdown](examples/reports/findings.md),
  [JSON](examples/reports/findings.json), [SARIF](examples/reports/findings.sarif)

## Check your own code

Start with the small fictional shop that comes with BlackScope:

```sh
cd examples/code_check
blackscope check . --confirm-permission
blackscope paste
cd ../..
```

`paste` prints one text. Paste it into Claude Code, Cursor or another coding assistant that has your
project open, and it is told to fix everything. When it is done, look again:

```console
blackscope again --confirm-permission
```

This says [what is new, still there or gone](docs/check.md#fix-it-with-your-coding-assistant). Gone
means that the scan no longer sees it, not that it is repaired.

For your own code, name a directory, or the address of a GitHub repository that you own
or may review:

```console
blackscope check DIRECTORY --confirm-permission
blackscope check https://github.com/OWNER/REPO --confirm-permission --confirm-download https://github.com/OWNER/REPO
```

- **It reads** Python, JavaScript, TypeScript, Go and Java, containers, workflows, database
  rules, settings of servers, certificates, keys and lock files. The guide lists
  [what it looks for](docs/check.md#what-it-looks-for) in each.
- **It shows** in [separate parts](docs/check.md#read-the-result) what to fix, what is probably a
  weakness and needs a check, what only a person can answer, and what was not read. Each part
  starts with the most serious, and each result has its place, the reason and the fix.
- **It writes** a private report and [the text to paste](docs/check.md#fix-it-with-your-coding-assistant):
  which places, what to use instead, what else must change and how to test it.
- **Packages** are compared with public advisories once you have
  [downloaded those](docs/dependencies.md). Without them, the report says that it did not compare.
- **From GitHub** it downloads [one state of the files](docs/github.md) into a private
  temporary folder and removes it at the end.
- **For CI** it prints [SARIF or JSON](docs/check.md#use-it-in-ci).

**What it does not do.** It never runs or changes your code, and it does not check whether a
fix works. For cryptography it follows names
[inside one file only](docs/crypto-scan.md#what-is-not-found). It cannot tell you that
your code is safe: no result means that nothing known was seen in the files it read.

### What was measured

**Weaknesses, on real code.** In each round, the check read public projects that no builder had
seen. What it listed under "Fix" was then read at its place:

| Round | Commit | Right under "Fix" | Without container settings |
| --- | --- | --- | --- |
| 1 | `159bc52` | 74 of 150, weighted 55 percent | 65 of 138 |
| 2 | `5525060` | 72 of 91, 79 percent | 41 of 57 |
| 3 | `578802b` | 57 of 86, 66 percent | 31 of 60 |
| 4 | `9c0f8be` | 40 of 42, 95 percent (39 with a stricter reading of one result) | 12 of 14 |
| 5 | `9c0f8be` | 38 of 50, 76 percent | 10 of 22 |
| 6 | `a1f49c7` | 21 of 24, 88 percent | 3 of 5 |

The goal, set before round 6, was 90 percent. **Round 6 narrowly missed it.** Its 24 results came
from 16 of 40 projects. So few results say little: the true share may lie anywhere between 71
and 100 percent. Of 60 questions read in that round, 23 were worth asking.

After round 3, "Fix" was narrowed to what the code shows in one place. Since then, 99 of 116
results were right, 85 percent. Most of them, 75, were settings of containers, and 74 of those
were right. Of the other 41, only 25 were, so read those with more care. Adding up these three
rounds was not planned beforehand.

An open database port counts as right here even in a file that is only for development, a test or
a demo. Counted as wrong there, at most 59 of the 75 settings of containers were right, because 3
of the 59 are unclear. Of all 116 results it is then at most 84, 72 percent.

In round 1, 150 of 384 results were read: 63 were wrong and 13 stayed undecided. The 55 percent
take into account how often each kind of result came up. In round 5, one mistake made 9 of the
12 wrong results. It was repaired before round 6. The reader was the same AI model that wrote
the scanner, and no person checked it.

**Compared with other scanners.** On published weaknesses of real projects, BlackScope does not
beat Opengrep: of 111 in Python and JavaScript, each reported 21, and BlackScope missed the
other 90. A second run gave 23 and 21, because the computer was faster. Only 5 are the same. For
workflows, zizmor is clearly better.

On 20 real web apps, 11 of 40 results of BlackScope were right, counting the questions too, and at
most 2 of 40 of each other tool. Of the 22 results under "Fix", **only half were right there**: 11
of 17 container settings and none of the other five. After the repair it was 11 of 21. That is
worse than in the rounds above, mostly because open database ports in files for development
count as wrong here. The [comparison](docs/comparison.md) has all tools, figures and limits.

**Weaknesses, on a set kept apart from the builders.** It has 393 planted weaknesses and 423
harmless places that look like one. At `9c0f8be`, the check reported 252 of the 393 (64 percent)
and missed 141. Only 70 of the 252 stood under "Fix". The other 182 were something to check. The
252 include 21 of 22 packages with a known weakness. The check also reported 6 of the harmless
places. After the repair, at `a1f49c7`, it reported the same places, but three open database
tables moved from "Fix" to the questions, which makes 67 and 185. It was weakest here:

| Kind | Reported |
| --- | --- |
| A check of the role is missing | 4 of 16 |
| Private data is shown | 5 of 17 |
| A check of the sign-in is missing | 10 of 28 |
| A record is not tied to its owner | 11 of 27 |

An input that seems to reach a dangerous call is not called a problem, but probably a weakness
that you must check. Read each result at its place before you act on it.

**Size.** BlackScope is built for projects of up to about 2,000 files. They typically take less
than a minute and less than 1 GiB of memory, sometimes somewhat more. Very large ones are read
only in part and [can need several GiB](docs/capabilities.md#measured-time-and-memory). The
report lists what was not read.

**Cryptography.** There are two results, which belong together. Both are for commit
`5c75277`:

| Tried on | Result |
| --- | --- |
| **Real public projects** | It misses most uses that go through a project's own classes, constants or files. Of the uses that a quantum computer could break, it found 0 of 41 in Python (40 of them in one project), 4 of 12 in JavaScript, 6 of 18 in Java and 24 of 25 in Go. Of 82 reported places drawn for a check, 2 were wrong |
| **Fictional code**, first run on a set kept apart from the builders | It found 190 of 198 uses. Of 202 reported items, 5 were false |

The same AI model wrote the fictional code and the scanner, and no person checked the
labels. The set was kept apart by a rule, not by a lock. Expect less from your own code. The
[evaluation of the code scan](docs/quantum-evaluation.md) has the details and the limits.

**Next:** follow names across files, know more libraries, and follow names through more of a
project's own classes, because that is where most uses in real projects were missed.

## What to expect

- **Permission comes first.** Every record starts with a permission that has an
  owner, a purpose and an end date. When it ends or is withdrawn, use stops.
- **People decide.** Claims such as "fixed" or "critical" from an imported file
  never change a finding's state. BlackScope records the names and evidence
  references people type. It does not verify either.
- **Nothing is published or deleted for you.** Records stay in `~/.blackscope` as
  plain files only your account can read. They are not encrypted.
- **Offline unless you say otherwise.** Three things use the network, each after you confirm
  it: [`collect`](docs/https.md) makes a single HTTPS request to one address with a separate
  permission, [`check`](docs/github.md) downloads a GitHub repository if you give its address,
  and [`advisories update`](docs/dependencies.md) downloads public advisories. No AI model is
  included. An experimental option can
  [ask a local one](docs/prompt-injection-defenses.md#optional-local-selection) to
  choose between fixed explanations.

## Documentation

| To | Read |
| --- | --- |
| Install, upgrade, remove, or install without a network | [Install](docs/install.md) |
| Learn the commands, exit codes and recovery | [Command line](docs/cli.md) |
| Review your own configuration | [Assessment workflow](docs/assessment-workflow.md) |
| Check your own code | [Check](docs/check.md), [cryptography](docs/crypto-scan.md) |
| Import and track findings | [Findings](docs/findings.md) |
| Know what it cannot do | [Limitations](docs/limitations.md), [comparison with other scanners](docs/comparison.md), [threat model](docs/threat-model.md) |
| See how it is built and tested | [Architecture](docs/architecture.md), [code scan evaluation](docs/quantum-evaluation.md), [findings evaluation](docs/evaluation.md), [benchmark](docs/benchmark.md), [audits](docs/audits.md) |

## Take part

- Found a security flaw in BlackScope? Follow [Security](SECURITY.md), not an issue.
- Want to change something? Start with [Contributing](CONTRIBUTING.md).
- Reviewing for someone else? Read [Responsible use](RESPONSIBLE_USE.md) and the
  [pilot checklist](docs/pilot.md) first.
- Run a startup and interested in a review? Use the public interest form under
  **Issues**. Share public information only. It does not grant permission.

[Apache License 2.0](LICENSE) · [Notice](NOTICE) · [Third-party inventory](THIRD_PARTY_LICENSES.md)
