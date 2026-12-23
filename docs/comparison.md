# Compared with other scanners

**On published weaknesses of real projects, BlackScope does not beat Opengrep.** Of 111 in Python
and JavaScript, each reported 21 at the right place. BlackScope missed the other 90. For
workflows, zizmor is clearly better.

The goal fixed before the run was to find more of these weaknesses than Opengrep and to be right
more often on real apps. Only the second half was reached.

**OPEN: the second run, at `a1f49c7`.** All figures here are of the first run, at `9c0f8be`.

## What ran

All tools ran without a network, with 4 processors and 12 GiB of memory, on the same code.

| Tool | Rules |
| --- | --- |
| BlackScope, commit `9c0f8be` | `check`, as it is |
| Opengrep 2.2.0 | Openly licensed rules of GitLab, Trail of Bits, elttam and Robusta together. Also apart: those of GitLab, and those marked ERROR |
| Bearer 2.1.3 | Its rules 0.48.4 |
| Bandit 1.9.4, njsscan 1.0.2 | As they are. Bandit reads only Python, njsscan only JavaScript |
| zizmor 1.33.1, actionlint 1.7.12, hadolint 2.17.0, Trivy 0.77.0, Checkov 3.4.15 | As they are, for workflows and containers |

BlackScope has three rows:

- **Everything** is the row to compare, because the other tools do not say how sure they are. It
  includes the questions.
- **Fix and followed input** adds to "Fix" the questions where input was followed to a dangerous
  call in at least two steps. The comparison formed this group. The report does not mark it.
- **Fix** is what the report lists under "Fix, the most serious first".

## Published weaknesses of real projects

Each tool read the code before and after the fix.

- **Reported:** the right kind of weakness at the changed place, before the fix.
- **Without protection:** the same, only for web apps that had no protection there before.
- **Right:** reported before the fix, and silent there after it.
- **Still reported:** reported there after the fix too.

### Python and JavaScript

| Tool | Reported | Without protection | Right | Still reported |
| --- | --- | --- | --- | --- |
| **BlackScope, everything** | 21 of 111 | 18 of 65 | 14 of 104 | 4 of 104 |
| BlackScope, Fix and followed input | 17 of 111 | 14 of 65 | 11 of 104 | 4 of 104 |
| BlackScope, Fix | 1 of 111 | 0 of 65 | 1 of 104 | 0 of 104 |
| Opengrep, all rules | 21 of 111 | 8 of 65 | 9 of 104 | 11 of 104 |
| Opengrep, GitLab | 14 of 111 | 6 of 65 | 8 of 104 | 5 of 104 |
| Opengrep, ERROR | 11 of 111 | 3 of 65 | 4 of 104 | 7 of 104 |
| Bearer | 17 of 111 | 10 of 65 | 6 of 104 | 14 of 104 |
| Bandit | 9 of 111 | 4 of 65 | 6 of 104 | 1 of 104 |
| njsscan | 2 of 111 | 0 of 65 | 1 of 104 | 1 of 104 |

60 of the 111 are in Python and 51 in JavaScript.

### Go

| Tool | Reported | Without protection | Right | Still reported |
| --- | --- | --- | --- | --- |
| **BlackScope, everything** | 5 of 27 | 5 of 19 | 2 of 27 | 3 of 27 |
| BlackScope, Fix and followed input | 3 of 27 | 3 of 19 | 0 of 27 | 3 of 27 |
| BlackScope, Fix | 0 of 27 | 0 of 19 | 0 of 27 | 0 of 27 |
| Opengrep, all rules or GitLab | 4 of 27 | 3 of 19 | 2 of 27 | 2 of 27 |
| Opengrep, ERROR | 0 of 27 | 0 of 19 | 0 of 27 | 0 of 27 |
| Bearer | 1 of 27 | 1 of 19 | 0 of 27 | 1 of 27 |

### Java

| Tool | Reported | Without protection | Right | Still reported |
| --- | --- | --- | --- | --- |
| **BlackScope, everything** | 3 of 15 | 1 of 7 | 2 of 14 | 0 of 14 |
| BlackScope, Fix and followed input | 1 of 15 | 1 of 7 | 1 of 14 | 0 of 14 |
| BlackScope, Fix | 0 of 15 | 0 of 7 | 0 of 14 | 0 of 14 |
| Opengrep, all rules or GitLab | 1 of 15 | 1 of 7 | 0 of 14 | 1 of 14 |
| Opengrep, ERROR | 0 of 15 | 0 of 7 | 0 of 14 | 0 of 14 |
| Bearer | 0 of 15 | 0 of 7 | 0 of 14 | 0 of 14 |

### Workflows and containers

Seven of the eight are in workflows and one is in a container.

| Tool | Reported | Right | Still reported |
| --- | --- | --- | --- |
| **BlackScope**, all three rows | 1 of 8 | 1 of 8 | 0 of 8 |
| zizmor | 6 of 8 | 3 of 8 | 3 of 8 |
| Checkov | 2 of 8 | 2 of 8 | 0 of 8 |
| actionlint | 1 of 8 | 1 of 8 | 0 of 8 |
| Opengrep, hadolint, Trivy | 0 of 8 | 0 of 8 | 0 of 8 |

## Real web apps

A fixed rule drew 20 open source web apps. Up to 40 results of each row were read at their place.

| Tool | Results | Read | Right | Unclear | Wrong |
| --- | --- | --- | --- | --- | --- |
| **BlackScope, everything** | 285 | 40 | 11 | 1 | 28 |
| BlackScope, Fix and followed input | 72 | 40 | 16 | 1 | 23 |
| BlackScope, Fix | 22 | 22 | 11 | 0 | 11 |
| Opengrep, all rules | 9,068 | 40 | 1 | 0 | 39 |
| Opengrep, GitLab | 929 | 40 | 1 | 2 | 37 |
| Opengrep, ERROR | 6,805 | 40 | 2 | 2 | 36 |
| Bearer | 3,355 | 40 | 1 | 1 | 38 |
| Bandit | 945 | 40 | 2 | 0 | 38 |
| njsscan | 415 | 40 | 0 | 0 | 40 |

**Half of the results under "Fix" were wrong here.** All 11 right ones are settings of containers.
The five about anything else were wrong.

| Tool | Seconds for one app: middle, longest | Most memory |
| --- | --- | --- |
| BlackScope | 12, 87 | 842 MiB |
| Opengrep | 81, 574 | 12,288 MiB, the limit |
| Bearer | 47, 390 | 1,044 MiB |
| Bandit | 0.5, 12 | 129 MiB |
| njsscan | 8, 225 | 581 MiB |

## Public test sets

| Tool | OWASP Benchmark for Python: weak places reported | Safe places reported |
| --- | --- | --- |
| **BlackScope, everything** | 97 of 288 | 79 of 511 |
| BlackScope, Fix and followed input | 97 of 288 | 79 of 511 |
| BlackScope, Fix | 0 of 288 | 0 of 511 |
| Opengrep, all rules | 89 of 288 | 56 of 511 |
| Opengrep, GitLab | 85 of 288 | 52 of 511 |
| Opengrep, ERROR | 18 of 288 | 16 of 511 |
| Bearer | 17 of 288 | 7 of 511 |
| Bandit | 133 of 288 | 63 of 511 |

Bandit reported more of the weak places here than BlackScope, and fewer of the safe ones.

| Tool | DynAST-Bench: weak places reported | Safe places reported | Repaired places still reported |
| --- | --- | --- | --- |
| **BlackScope, everything** | 81 of 211 | 8 of 39 | 39 of 210 |
| BlackScope, Fix and followed input | 66 of 211 | 7 of 39 | 26 of 210 |
| BlackScope, Fix | 5 of 211 | 0 of 39 | 5 of 210 |
| Opengrep, all rules | 49 of 211 | 9 of 39 | 36 of 210 |
| Opengrep, GitLab | 30 of 211 | 6 of 39 | 21 of 210 |
| Opengrep, ERROR | 30 of 211 | 5 of 39 | 15 of 210 |
| Bearer | 22 of 211 | 6 of 39 | 27 of 210 |
| Bandit, Python only | 10 of 56 | 1 of 11 | 5 of 56 |

DynAST-Bench has Python, JavaScript, Go and Java. In its JavaScript part, with 79 weak places,
njsscan reported nothing.

## What limits these figures

- A scan without results does not show that an app is safe.
- 40 results for each tool are a small sample.
- The results were judged by AI agents of the same model that wrote BlackScope. No person checked
  them.
- The results of the other tools were read in earlier rounds, those of Bearer with its name known.
  Those of BlackScope were read without its name, mixed with 23 that had been read before. 22 of
  the 23 got the same verdict again.
- The projects, the labels and the way of counting were fixed before any tool ran. Later
  corrections of the scoring are recorded. That "everything" is the row to compare was confirmed
  before this run, but after other test rounds of BlackScope.
- The two test sets are public, so the builders of BlackScope may have known them. The published
  weaknesses and the names of the apps were kept from them.
- The published weaknesses are hard cases. Of all 161, 27 had a protection that did not hold, and
  32 are in libraries.
- Opengrep, Bearer, Bandit and njsscan got only the changed files of each fix, because they judge
  file by file. BlackScope got the whole project. A check with ten whole projects gave the same
  result in 25 of 26 comparisons, and the other one changed no figure.
