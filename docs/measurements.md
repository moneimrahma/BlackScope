# What was measured

- **It misses a lot.** Of 393 planted weaknesses it reported 252. Of 111 published weaknesses of
  real Python and JavaScript projects it reported 21.
- **It does not beat Opengrep** on those 111: each reported 21, mostly different ones.
- **"Fix" was right in 21 of 24 results** in the last round on real projects. The goal of 90 percent
  was narrowly missed. On 20 real web apps, with a stricter rule, only 11 of 22 were right.
- **No person checked any of this.** The reader was the same AI model that wrote the scanner.

| Part | Go to |
| --- | --- |
| Weaknesses | [Real projects](#weaknesses-on-real-projects), [planted ones](#planted-weaknesses), [other scanners](#compared-with-other-scanners) |
| Cryptography | [Real and fictional code](#cryptography) |
| Findings from elsewhere | [Handling](#imported-findings), [removing secrets](#how-far-redaction-goes) |
| Speed | [Time and memory](#time-and-memory) |

All figures name the commit they belong to. Later versions were not measured again unless it says so.

## Weaknesses on real projects

In each round, the check read public projects that no builder had seen. What it listed under
"Fix" was then read at its place:

| Round | Commit | Right under "Fix" | Without container settings |
| --- | --- | --- | --- |
| 1 | `159bc52` | 74 of 150, weighted 55 percent | 65 of 138 |
| 2 | `5525060` | 72 of 91, 79 percent | 41 of 57 |
| 3 | `578802b` | 57 of 86, 66 percent | 31 of 60 |
| 4 | `9c0f8be` | 40 of 42, 95 percent (39 with a stricter reading of one result) | 12 of 14 |
| 5 | `9c0f8be` | 38 of 50, 76 percent | 10 of 22 |
| 6 | `a1f49c7` | 21 of 24, 88 percent | 3 of 5 |

- **The goal, set before round 6, was 90 percent. Round 6 narrowly missed it.** Its 24 results came
  from 16 of 40 projects. The true share may lie anywhere between 71 and 100 percent.
- Of 60 questions read in round 6, 23 were worth asking.
- After round 3, "Fix" was narrowed to what the code shows in one place. Since then 99 of 116
  results were right, 85 percent. Of these, 75 were settings of containers, and 74 of them were
  right. Of the other 41, only 25 were. Adding up these three rounds was not planned beforehand.
- An open database port counts as right here even in a file for development, a test or a demo.
  Counted as wrong there, at most 59 of the 75 settings of containers were right, because 3 of the
  59 are unclear. Of all 116 results it is then at most 84, 72 percent.
- In round 1, 150 of 384 results were read: 63 were wrong and 13 undecided. The 55 percent take
  into account how often each kind came up.
- In round 5, one mistake made 9 of the 12 wrong results. It was repaired before round 6.

## Planted weaknesses

A set kept apart from the builders has 393 planted weaknesses and 423 harmless places that look
like one. At `9c0f8be`, the check

- reported 252 of the 393 (64 percent) and **missed 141**;
- put only 70 of the 252 under "Fix". The other 182 were something to check;
- found 21 of 22 packages with a known weakness, which are part of the 252;
- reported 6 of the harmless places.

At `a1f49c7` it reported the same places, but three open database tables moved from "Fix" to the
questions, which makes 67 and 185. It was weakest here:

| Kind | Reported |
| --- | --- |
| A check of the role is missing | 4 of 16 |
| Private data is shown | 5 of 17 |
| A check of the sign-in is missing | 10 of 28 |
| A record is not tied to its owner | 11 of 27 |

## Compared with other scanners

The goal fixed before the first run was to report more published weaknesses than Opengrep and to be
right more often on real apps. **Only the second half was reached.** For workflows, zizmor is
clearly better.

The first run was at `9c0f8be`, the second at `a1f49c7`. The second repeated only the scans that a
repair could touch and those near the time limit. **It found two more because of a faster computer,
not because of the repair**: BlackScope stops following input after 54 seconds of processor time.
Rows without a run are the same in both.

All tools ran without a network, with 4 processors and 12 GiB of memory, on the same code:
Opengrep 2.2.0 with openly licensed rules of GitLab, Trail of Bits, elttam and Robusta, Bearer 2.1.3
with rules 0.48.4, Bandit 1.9.4 (Python only), njsscan 1.0.2 (JavaScript only), zizmor 1.33.1,
actionlint 1.7.12, hadolint 2.17.0, Trivy 0.77.0 and Checkov 3.4.15.

BlackScope has three rows. **Everything** is the one to compare, because the other tools do not say
how sure they are. It includes the questions. **Fix and followed input** adds to "Fix" the questions
where input was followed in at least two steps. The comparison formed this group, the report does
not mark it. **Fix** is that part of the report alone. Opengrep is also shown with the GitLab rules alone and
with the rules marked ERROR alone.

### Published weaknesses of real projects

Each tool read the code before and after the fix.

- **Reported:** the right kind of weakness at the changed place, before the fix.
- **Without protection:** the same, only for web apps that had no protection there before.
- **Right:** reported before the fix, and silent there after it.
- **Still reported:** reported there after the fix too.

**Python (60) and JavaScript (51).** Only 5 of the 21 are the same as those of Opengrep.

| Tool | Reported | Without protection | Right | Still reported |
| --- | --- | --- | --- | --- |
| **BlackScope, everything**, first run | 21 of 111 | 18 of 65 | 14 of 104 | 4 of 104 |
| **BlackScope, everything**, second run | 23 of 111 | 20 of 65 | 16 of 104 | 4 of 104 |
| BlackScope, Fix and followed input, first run | 17 of 111 | 14 of 65 | 11 of 104 | 4 of 104 |
| BlackScope, Fix and followed input, second run | 19 of 111 | 16 of 65 | 13 of 104 | 4 of 104 |
| BlackScope, Fix | 1 of 111 | 0 of 65 | 1 of 104 | 0 of 104 |
| Opengrep, all rules | 21 of 111 | 8 of 65 | 9 of 104 | 11 of 104 |
| Opengrep, GitLab | 14 of 111 | 6 of 65 | 8 of 104 | 5 of 104 |
| Opengrep, ERROR | 11 of 111 | 3 of 65 | 4 of 104 | 7 of 104 |
| Bearer | 17 of 111 | 10 of 65 | 6 of 104 | 14 of 104 |
| Bandit | 9 of 111 | 4 of 65 | 6 of 104 | 1 of 104 |
| njsscan | 2 of 111 | 0 of 65 | 1 of 104 | 1 of 104 |

**Go**

| Tool | Reported | Without protection | Right | Still reported |
| --- | --- | --- | --- | --- |
| **BlackScope, everything** | 5 of 27 | 5 of 19 | 2 of 27 | 3 of 27 |
| BlackScope, Fix and followed input | 3 of 27 | 3 of 19 | 0 of 27 | 3 of 27 |
| BlackScope, Fix | 0 of 27 | 0 of 19 | 0 of 27 | 0 of 27 |
| Opengrep, all rules or GitLab | 4 of 27 | 3 of 19 | 2 of 27 | 2 of 27 |
| Opengrep, ERROR | 0 of 27 | 0 of 19 | 0 of 27 | 0 of 27 |
| Bearer | 1 of 27 | 1 of 19 | 0 of 27 | 1 of 27 |

**Java**

| Tool | Reported | Without protection | Right | Still reported |
| --- | --- | --- | --- | --- |
| **BlackScope, everything** | 3 of 15 | 1 of 7 | 2 of 14 | 0 of 14 |
| BlackScope, Fix and followed input | 1 of 15 | 1 of 7 | 1 of 14 | 0 of 14 |
| BlackScope, Fix | 0 of 15 | 0 of 7 | 0 of 14 | 0 of 14 |
| Opengrep, all rules or GitLab | 1 of 15 | 1 of 7 | 0 of 14 | 1 of 14 |
| Opengrep, ERROR | 0 of 15 | 0 of 7 | 0 of 14 | 0 of 14 |
| Bearer | 0 of 15 | 0 of 7 | 0 of 14 | 0 of 14 |

**Workflows (7) and containers (1)**

| Tool | Reported | Right | Still reported |
| --- | --- | --- | --- |
| **BlackScope**, all three rows | 1 of 8 | 1 of 8 | 0 of 8 |
| zizmor | 6 of 8 | 3 of 8 | 3 of 8 |
| Checkov | 2 of 8 | 2 of 8 | 0 of 8 |
| actionlint | 1 of 8 | 1 of 8 | 0 of 8 |
| Opengrep, hadolint, Trivy | 0 of 8 | 0 of 8 | 0 of 8 |

### Real web apps

A fixed rule drew 20 open source web apps. Up to 40 results of each row were read at their place.
The last two columns give the middle and the longest time for one app, and the most memory. They are for the
tool, not for the row.

| Tool | Results | Read | Right | Unclear | Wrong | Seconds | Memory |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **BlackScope, everything**, first run | 285 | 40 | 11 | 1 | 28 | 12, 87 | 842 MiB |
| **BlackScope, everything**, second run | 285 | 40 | 11 | 1 | 28 | 11, 89 | 845 MiB |
| BlackScope, Fix and followed input, first run | 72 | 40 | 16 | 1 | 23 | | |
| BlackScope, Fix and followed input, second run | 71 | 40 | 16 | 1 | 23 | | |
| BlackScope, Fix, first run | 22 | 22 | 11 | 0 | 11 | | |
| BlackScope, Fix, second run | 21 | 21 | 11 | 0 | 10 | | |
| Opengrep, all rules | 9,068 | 40 | 1 | 0 | 39 | 81, 574 | 12,288 MiB, the limit |
| Opengrep, GitLab | 929 | 40 | 1 | 2 | 37 | | |
| Opengrep, ERROR | 6,805 | 40 | 2 | 2 | 36 | | |
| Bearer | 3,355 | 40 | 1 | 1 | 38 | 47, 390 | 1,044 MiB |
| Bandit | 945 | 40 | 2 | 0 | 38 | 0.5, 12 | 129 MiB |
| njsscan | 415 | 40 | 0 | 0 | 40 | 8, 225 | 581 MiB |

**About half of the results under "Fix" were wrong here.** All 11 right ones are settings of
containers. In the first run 17 were about containers, and the five about anything else were wrong.
That is worse than in the [rounds above](#weaknesses-on-real-projects), mostly because the rules
differ: here, an open database port is wrong if the project says that the file is only for
development, a test or a demo. By the rule used there, 15 of these 17 were right.

### Public test sets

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

### What limits the comparison

- A scan without results does not show that an app is safe.
- 40 results for each tool are a small sample.
- AI agents of the same model that wrote BlackScope judged the results. No person checked them.
- The results of the other tools were read in earlier rounds, those of Bearer with its name known.
  Those of BlackScope were read without its name, mixed with 23 that had been read before. 22 of
  the 23 got the same verdict again.
- The projects, the labels and the way of counting were fixed before any tool ran. Later
  corrections of the scoring are recorded. That "everything" is the row to compare was confirmed
  before this run, but after other test rounds of BlackScope.
- The two test sets are public, so the builders may have known them. The published weaknesses and
  the names of the apps were kept from them.
- The published weaknesses are hard cases. Of all 161, 27 had a protection that did not hold, and
  32 are in libraries.
- Opengrep, Bearer, Bandit and njsscan got only the changed files of each fix, because they judge
  file by file. BlackScope got the whole project. A check with ten whole projects gave the same
  result in 25 of 26 comparisons, and the other one changed no figure here.
- On large projects BlackScope can reach its [time limit](check.md#speed-and-limits), and a slower
  computer can find less.

## Cryptography

Two results that belong together, both for commit `5c75277`:

| Tried on | Result |
| --- | --- |
| **Real public projects** | It misses most uses that go through a project's own classes, constants or files. Of the uses that a quantum computer could break, it found 0 of 41 in Python (40 of them in one project), 4 of 12 in JavaScript, 6 of 18 in Java and 24 of 25 in Go. Of 82 reported places drawn for a check, 2 were wrong |
| **Fictional code**, first run on a set kept apart from the builders | It found 190 of 198 uses, missed 6 and gave 2 the wrong class. Of 202 reported items, 5 were false. It raised none of 61 look-alikes |

The same AI model wrote the fictional code and the scanner, and no person checked the labels. The
set was kept apart by a rule, not by a lock, and copies of it reached at least two of the builders. Expect
less from your own code. The [evaluation notes](../evaluation/README.md#cryptography) have the figures
for each language, the mistakes and how to repeat the run.

## Imported findings

This measures how BlackScope handles findings that somebody else prepared, not whether it can find
any. In the one blind run, at `da5d5ef`, it made no mistake in 13 fictional scenarios with 218 items:
it kept every item as an external report, saw 52 of 52 evidence problems (without the check `possible-secret`), 12 of 12 exact and 20 of 20
suspected duplicates, and judged 73 of 73 review steps rightly.

A set without a mistake cannot show how good a tool is, only that it broke nothing there. The same
AI model wrote the cases and the code, and no person labeled them. The
[evaluation notes](../evaluation/README.md#imported-findings) say what it cannot see.

### How far redaction goes

Read these three results together. None is a rate for real files.

| Check | Version | Result |
| --- | --- | --- |
| The evaluation above | `da5d5ef` | 45 of 45 secrets removed |
| First privacy review, 73 secrets in common forms | `da5d5ef` | 13 stayed |
| Retest with 607 cases chosen to be difficult | `a08f6cb` | 18 stayed without a flag: 3 of 271 from tools (97 before the rewrite) and 15 of 336 written by hand (208 before) |

Later fixes closed a gap that the retest found in the documented formats. The difficult cases were
not run again. [What stays without a flag](findings.md#neither-removed-nor-flagged) is listed.

## Time and memory

The code check on public projects at `9c0f8be`, with four processes. Memory is that of all processes together. One run each:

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

The last row is the whole command. The others are reading and judging without writing the report.
Other projects of the same size can need more: 2,000 generated files took 1.2 GiB at `578802b`, and
two large real projects 2.4 and 3.0 GiB. In the last project, one part of the check did not finish.
With one process, the first three took 0.8, 10.9 and 54.5 seconds and gave the same result. The
largest ones meet time limits, so [two runs can differ](check.md#speed-and-limits) there.

On 4-core Linux x86-64 cloud machines with Python 3.12:

| Other commands | Time | Peak memory |
| --- | ---: | ---: |
| `rehearse` at `6512d23` | 1.3 s | 26 MiB |
| `findings import` at `e657db6`, 5,000 findings near 5 MiB | 7.3 to 8.1 s | up to 120 MiB |
| `findings status` on those records | 3.2 and 3.5 s | up to 120 MiB |
| `findings export`, all three formats | 4.8 and 5.4 s | up to 120 MiB |

The time depends on the text, not only on its size.
