# BlackScope

**You build it. I test it. You fix it.**

BlackScope reads your code for common weaknesses of web applications and for cryptography
that needs a change, reviews security configuration and manages findings that others
prepared. **It does not find every vulnerability.** It does not crawl, attack or sign in
anywhere.

It is a command-line tool that does three jobs, privately and offline:

1. **Checks your code.** [`blackscope check`](docs/check.md) follows what a visitor sends
   to the places where it can do harm, and looks at cryptography. It puts the most serious
   problems first, says how to fix them, and writes a brief for your developer or coding
   assistant.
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
blackscope check examples/code_check --confirm-permission
```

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
- **It writes** a private report and fix briefs. A [fix brief](docs/crypto-scan.md#use-a-fix-brief)
  is plain text for your developer or coding assistant: which places, what to use instead,
  what else must change and how to test it.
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

<!-- final figures of 0.5: accuracy, time and memory -->
**Weaknesses of web applications.** An earlier state of 0.5, commit `e829613`, read eight public
projects of 102 to 7,741 files. One AI reader looked at all 48 problems it reported outside test
code:

| Reported problems | Right | Wrong | Unclear |
| --- | ---: | ---: | ---: |
| Input that reaches a redirect, a database, a request or a page: 17 | 5 | 10 | 2 |
| Everything else, such as missing checks, private data, workflows and containers: 31 | 25 | 2 | 4 |

Many of the right ones are small, such as a database port that is open in a file for
development. The rules were improved on these same projects, so expect less from your own
code. How much the check misses was not measured, and nobody judged the 60 questions it asked.
Many rules changed after this commit. An input that seems to reach a dangerous place is no longer
called a problem, but probably a weakness that you must check. Read each result at its place
before you act on it.

It took 0.5 seconds for the smallest project and up to two minutes for those with thousands
of files, [with up to 1.1 GiB of memory](docs/capabilities.md#measured-time-and-memory). In one
large project, a third of the files was too complex to finish. The report counts them.
<!-- end of final figures -->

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
| Know what it cannot do | [Limitations](docs/limitations.md), [threat model](docs/threat-model.md) |
| See how it is built and tested | [Architecture](docs/architecture.md), [code scan evaluation](docs/quantum-evaluation.md), [findings evaluation](docs/evaluation.md), [benchmark](docs/benchmark.md), [audits](docs/audits.md) |

## Take part

- Found a security flaw in BlackScope? Follow [Security](SECURITY.md), not an issue.
- Want to change something? Start with [Contributing](CONTRIBUTING.md).
- Reviewing for someone else? Read [Responsible use](RESPONSIBLE_USE.md) and the
  [pilot checklist](docs/pilot.md) first.
- Run a startup and interested in a review? Use the public interest form under
  **Issues**. Share public information only. It does not grant permission.

[Apache License 2.0](LICENSE) · [Notice](NOTICE) · [Third-party inventory](THIRD_PARTY_LICENSES.md)
