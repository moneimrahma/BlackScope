# Capabilities, before and after

**Before** is commit `5dd6e10` (0.2.0.dev0). **After** is the 0.5 candidate. The part "Your
code" came with 0.4, and 0.5 added all of it that is not cryptography.
"Works" means the named tests pass on fictional data. It does not mean the feature
was used in real life. Evaluation figures for findings are from the
[one blind run](evaluation.md#results) on commit `da5d5ef`, those for
cryptography from the [first run](quantum-evaluation.md#first-run) on `5c75277`. Read their cautions first.

| Capability | Before | After | Evidence | Status |
| --- | --- | --- | --- | --- |
| **Reviews** | | | | |
| Review your own answers offline | Yes | Yes. Snapshot files must now be private | [test_workflow](../tests/test_workflow.py) | Works |
| One permitted HTTPS request | Yes | Yes, same request. Permission is checked more often | [test_collection](../tests/test_collection.py), local sockets only | Works in tests. Real servers not measured |
| Fictional rehearsal | Yes | Yes. Also runs on OpenSSL 3.5 | [test_rehearsal](../tests/test_rehearsal.py) | Works |
| Compare two records | Yes | Yes | [test_review](../tests/test_review.py) | Works |
| Markdown and JSON reports | Yes | Adds a short summary, first action, exceptions and how to check a fix | [test_cli](../tests/test_cli.py) | Works. Not tried by founders |
| One lesson with four attestations | Yes | Yes. Simulated consent is labeled | [test_workflow](../tests/test_workflow.py), [test_retention](../tests/test_retention.py) | Works |
| **Your code** | | | | |
| Find cryptography that is weak or that a quantum computer could break | No | `check` and `crypto scan`: five languages, settings of nginx, Apache, OpenSSL and OpenSSH, certificates, keys, package lists | [Real public projects](../README.md#what-was-measured): 0 of 41 in Python, 4 of 12 in JavaScript, 6 of 18 in Java, 24 of 25 in Go, all with 0.4. [Evaluation](quantum-evaluation.md) on fictional code: 190 of 198, 5 of 202 reported items false | Partial. Misses most uses that go through a project's own classes, constants or files |
| Recommend a replacement and an order | No | Fixed rules with dated sources | [test_crypto_recommend](../tests/test_crypto_recommend.py) | Works. Does not know your partners, data or deadlines |
| Fix briefs for a developer or a coding assistant | No | One for each recommendation and one for all | [test_crypto_recommend](../tests/test_crypto_recommend.py). Five were followed on a fictional shop and then corrected | Works in that trial. Not tried by founders |
| Check a GitHub repository | No | One state of the files, after you confirm the address | [test_repository](../tests/test_repository.py), local stand-in | Works in tests. One real download compared |
| Track results to a fix | No | Import into findings, or `check --track` | [test_crypto_check](../tests/test_crypto_check.py) | Works. [Equal uses in one file](crypto-scan.md#track-a-fix) can change places |
| Find common weaknesses of web applications | No | `check`, with [rules of its own](check.md#what-it-looks-for) | [test_check](../tests/test_check.py). [Measured](../README.md#what-was-measured): 252 of 393 planted weaknesses reported at `9c0f8be`, 70 of them under "Fix". On real projects, 21 of 24 results under "Fix" were right in the last round, and 3 of 5 without container settings <!-- final figures of 0.5: accuracy --> | Partial. Finds a part of all weaknesses. An input that seems to reach a dangerous call has to be checked by a person |
| Find packages with published advisories | No | `check`, after `advisories update` | [test_dependencies](../tests/test_dependencies.py) | Works for [the listed files](dependencies.md#what-it-reads). Does not say whether your code uses the weak part |
| One result, most serious first, with probable weaknesses and questions for a person apart. Markdown, JSON and SARIF | No | Yes | [test_check](../tests/test_check.py) | Works. Not tried by founders |
| **Findings from elsewhere** | | | | |
| Import SARIF 2.1.0 or JSON | No | Yes, a [documented part](findings.md#prepare-your-own-files) of SARIF | [test_findings](../tests/test_findings.py), [evaluation](evaluation.md#results) | Works |
| Remove secrets before storage | No | Nine classes in [listed formats](findings.md#removed). Some other text is [flagged](findings.md#only-flagged) | [test_findings_redaction](../tests/test_findings_redaction.py), evaluation 45/45, [harder reviews](#how-far-redaction-goes) | Partial. A safety net, not a cleaner |
| Find duplicates | No | Exact ones joined, likely ones suggested | [test_findings_matching](../tests/test_findings_matching.py), evaluation 12/12 exact, 20/20 suspected | Works. No synonyms |
| Point out missing or conflicting evidence | No | Eight checks | [test_findings_matching](../tests/test_findings_matching.py), evaluation 52/52, without the `possible-secret` check | Works. References are never opened |
| Track decisions, fixes and closure | No | Yes. Closing needs another name | [test_findings](../tests/test_findings.py), evaluation 73/73 steps | Works. Names not authenticated. A confirmation cannot be taken back |
| Export JSON, Markdown and SARIF | No | Yes | [test_findings](../tests/test_findings.py) | Works |
| **Optional advice** | | | | |
| Fixed explanation by file exchange | Yes | Yes | [test_review](../tests/test_review.py) | Works |
| Choice by a local service | No | Yes, with separate consent | [test_local_chat](../tests/test_local_chat.py), scripted stand-in | Works in tests. No real model measured |
| Suggest which finding to look at next, likely repeats and unsupported claims | No | `findings suggest`, with fixed rules | [test_findings_suggest](../tests/test_findings_suggest.py) | Works. Relies on what sources reported |
| **Care of records** | | | | |
| Show where each record stands | No | `status`, also as JSON | [test_recovery](../tests/test_recovery.py) | Works |
| Continue after an interruption | No, half-written records stayed | `recover` shows its plan first | [test_recovery](../tests/test_recovery.py), processes stopped at each write | Works. Power loss not tested |
| Withdraw permission | Yes | Yes. An unfinished withdrawal also blocks a review | [test_workflow](../tests/test_workflow.py), [test_recovery](../tests/test_recovery.py) | Works in this home folder only |
| Inspect and delete a record | No, by hand | `retention` and `delete`, by hand, after inspection | [test_retention](../tests/test_retention.py), [test_cli](../tests/test_cli.py) | Works. Not secure erasure |
| Explain a refusal | One line, often general | What changed, why, what next; separate exit codes | [test_cli](../tests/test_cli.py) | Works |
| Check this computer | No | `doctor` | [test_cli](../tests/test_cli.py) | Works |
| **Installation and supply chain** | | | | |
| Install, upgrade, go back, remove | Manual `pip` steps | One script, old version kept on failure | CI follows [install.md](install.md), [test_install](../tests/test_install.py) | Works on [listed systems](install.md#what-was-tested) |
| Keep records across versions | Not tested | Records from 0.1.0 and 0.2.0 checked | `scripts/upgrade_check.py` in CI | Works, with [stated exceptions](install.md#upgrade) |
| Same bytes from the same commit | No, two builds differed | Yes | [test_packaging](../tests/test_packaging.py), builds with Python 3.12 and 3.15 in CI | Works. Not signed |
| Python versions tested | 3.12 | 3.12 to 3.15 | CI | Works. Linux x86-64 only |
| Dependency list and advisories | PyPI metadata only | CycloneDX inventory and a dated OSV check | CI | Works for pinned Python tools |
| Secret and workflow scan | Pattern check, optional scanners | Gitleaks and zizmor on every change | CI | Works. History not scanned |
| **Not provided** | | | | |
| Discovery, crawling, login, redirects | No | No | Redirect refusal: [test_collection](../tests/test_collection.py) | Not supported |
| Verify identity, permission or a fix | No | No | None | Not supported. Recorded as statements |
| Publish or send anything | No | No | None | Not supported |
| Results from use in a real organization | No | No | None | Not measured |

## How far redaction goes

Read these three results together. None is a rate for real files.

| Check | Version | Result |
| --- | --- | --- |
| [Evaluation](evaluation.md#results) | `da5d5ef` | 45 of 45 secrets removed |
| First privacy review, 73 secrets in common forms | `da5d5ef` | 13 stayed |
| Retest with 607 cases chosen to be difficult | `a08f6cb` | 18 stayed without a flag: 3 of 271 from tools (97 before the rewrite) and 15 of 336 written by hand (208 before) |

Later fixes closed a gap that the retest found in the documented formats. The difficult
cases were not run again. [What stays without a flag](findings.md#neither-removed-nor-flagged)
is listed in the guide.

## Measured time and memory

On 4-core Linux x86-64 cloud machines with Python 3.12, `rehearse` at `6512d23` and the
findings commands at `e657db6`:

| Command | Time | Peak memory |
| --- | ---: | ---: |
| `rehearse`, three runs | 1.3 s each (before: 1.2 s) | 26 MiB |
| `findings import`, 5,000 findings near 5 MiB, two files, two runs each | 7.3 to 8.1 s | up to 120 MiB |
| `findings status` on those records | 3.2 s and 3.5 s | up to 120 MiB |
| `findings export`, all three formats | 4.8 s and 5.4 s | up to 120 MiB |

The time depends on the text, not only on its size.

The code check on public projects at `9c0f8be`, with four processes.
Memory is that of all processes together. One run each:

| Files in the project | Mostly | Time | Peak memory | Files too complex to finish |
| ---: | --- | ---: | ---: | ---: |
| 102 | Python | 0.5 s | 102 MiB | 0 |
| 653 | Python | 6.0 s | 172 MiB | 1 |
| 1,850 | Python and Vue | 31.5 s | 371 MiB | 5 |
| 2,233 | TypeScript | 24.5 s | 500 MiB | 0 |
| 2,360 | Python | 38.1 s | 644 MiB | 8 |
| 4,878 | TypeScript | 123.3 s | 1.3 GiB | 1,054 |
| 7,741 | TypeScript | 117.4 s | 1.3 GiB | 619 |
| 19,793 | Python and TypeScript | 250 s | 4.7 GiB | 7,998 |

The last row is the whole command. The others are reading and judging without writing the
report. Other projects of the same size can need more: 2,000 generated files took 1.2 GiB with
an earlier state, `578802b`, and two large real projects 2.4 and 3.0 GiB. In the last project,
one part of the check did not finish. With one process, the first three took 0.8, 10.9 and 54.5
seconds and gave the same result. The largest ones meet time limits, so [two runs can
differ](check.md#speed-and-limits) there.
