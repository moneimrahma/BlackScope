# Quantum-readiness scan evaluation

This measures how well a scan finds cryptography in source code, certificates and
settings, and whether it recommends the right kind of replacement. It says
nothing about other vulnerabilities.

The scan of commit `5c75277` found **190 of 198** uses of cryptography in fictional
projects that it was scored on for the first time. It missed 6, gave 2 the wrong class and
raised 5 false alarms. Read the limits before you use these figures.

**The held-out set is used up as a blind test.** It has been scored twice and is now
public. From now on it is a regression set: it can show that a version got worse, not how
good it is on code it has never seen. A new version needs a new hidden set.

## Limits

- The same model wrote the labels and the code of the scanner. No person checked the
  labels, so both can share a mistake.
- The first run is no proof that the held-out set was blind. Copies of it reached threads
  that build the scanner, see [First run](#first-run).
- All code is fictional, small and tidy. On real projects the scan
  [misses most uses](crypto-scan.md) that go through a project's own classes, constants
  or other files. These figures do not show that.
- Both sets have one author, so they resemble each other more than real projects do.
- Java code that needs only the JDK was compiled, and Go code that needs only the
  standard library was checked with `go vet`. Other files were checked for syntax
  only, and settings not at all.
- A wrong algorithm name with the right class, such as DSA for RSA, is not noticed.
- Whether secrets stay out of the output, whether the scan opens a connection or
  changes a file, repeated scans, the wording of recommendations and
  speed on large projects are not measured here.
- One file has no read permission. Run the adapter as a normal user, not as root.

## Results

### First run

BlackScope commit `5c75277d05b515f832a63310e6966189683c91b8`, run on 2026-12-22 with
adapter 1 and scorer 1. This was the first scoring on the held-out set, with one run.
The commit, hashes and versions were
[written down](../evaluation/quantum/results/5c75277-before.json) and pushed before it.
The development set was run first on the same commit. Nothing was changed after that.

**Do not read it as proof that the set was blind:**

- The held-out files were pushed to the shared repository before the scanner was
  finished. A plain `git fetch` copied them into the Git store of at least two
  threads that build the scanner, one of them twice. One of these copies was made
  before there was a rule against it.
- Both threads report that they opened and checked out nothing, and that they
  removed the reference. That is their own statement. It was not checked here.
- The set was protected by a rule, not by access control.
- The same model wrote the set and the scanner. No person checked the labels.
- A wrong algorithm name with the right class counts as found.

| | Development | Held out | 95% interval, held out |
| --- | ---: | ---: | --- |
| Found, right line and class | 68/72 | 190/198 | 92.2% to 97.9% |
| Missed | 4/72 | 6/198 | 1.4% to 6.5% |
| Wrong class | 0/72 | 2/198 | 0.3% to 3.6% |
| Wrong line | 0/72 | 0/198 | 0.0% to 1.9% |
| Items that are false alarms | 1/69 | 5/202 | 1.1% to 5.7% |
| Purpose right | 61/61 | 171/171 | 97.8% to 100% |
| Recommendation right | 56/56 | 157/158 | 96.5% to 99.9% |
| Place in the order right | 43/43 | 132/136 | 92.7% to 98.9% |
| Test code marked rightly | 68/68 | 192/192 | 98.0% to 100% |
| Files listed as skipped, or fully read | 12/12 | 31/32 | 84.3% to 99.4% |
| Inventory entries listed | 18/20 | 31/32 | 84.3% to 99.4% |
| Hints listed | 7/8 | 15/17 | too few |
| Look-alikes raised | 0/29 | 0/61 | 0.0% to 5.9% |

Held-out uses found, by language and class:

| | Quantum-vulnerable | Outdated | Both | Post-quantum | Unknown | Missed | Wrong class |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Python | 20/23 | 15/15 | 3/3 | 2/2 | 1/2 | 3 | 1 |
| JavaScript and TypeScript | 22/23 | 6/6 | 4/4 | 6/6 | 2/2 | 1 | 0 |
| Go | 12/13 | 9/9 | 1/3 | 5/5 | 1/1 | 2 | 1 |
| Java | 15/15 | 11/11 | 4/4 | 5/5 | 3/3 | 0 | 0 |
| Certificates and keys | 12/12 | - | 4/4 | 2/2 | - | 0 | 0 |
| TLS and SSH settings | 8/8 | 9/9 | 3/3 | 5/5 | - | 0 | 0 |

In both sets some uses are in files with broken syntax or extreme nesting that the scan
listed as skipped. They are not scored: 3 in development and 9 held out.

**The 8 uses that were not found with the right class:**

- Three are labels that a later ruling contradicts. The list was frozen before the run.
- Three are signing or key agreement calls with a key that the project already made.
  The scan reports the key and its purpose once, not each call. That can be read from
  ruling 9, but they were not on the frozen list, so they stay mistakes without that
  excuse. In one of them the scan reported the call for its old hash only.
- One is a hash chosen by name at run time. The scan reported nothing.
- One is a call inside a wrapper. The scan added the old hash of one caller to it,
  and did not report that caller.

**The 5 false alarms:** four are RSA key transport in old cipher suites, which ruling 7
asks for. The scorer lists only three of them as explained, because the scan reported
the fourth one line above the label. The scorer was not changed after the run. The
fifth is a real mistake: a generated file was read as normal code, and not listed as
skipped, because its marker is in a comment further down.

**Order and recommendation:** three signatures that must hold for many years were given
the place of ordinary ones, because only a name or a comment shows it. One issuing
certificate was given the place of a long-lived one, where the label expects an ordinary
one. The one wrong recommendation is a mistake of the adapter: the advice was right and
also mentions ML-DSA, which the adapter took for the main advice. All four orders and
the recommendation stay mistakes in the figures.

**Lines settled by later rulings, scored apart:** 22 of 24 held-out uses were found, with
no false alarm, 0 of 24 lines raised that are not items, 8 of 9 hints and 7 of 7 files
listed. The two missed are the caller of the wrapper above, and a use of a key that a
function gets as an argument. In development 1 of 1 was found and 0 of 1 hints listed.

Both runs were scored with scorer 1, SHA-256
`8c84173f1c177349c4edbe419b4d188c5cf8599a0da380d6edac014dafb31444`. It is `score.py` in
evaluation commit `f6009db147b97ed0d1411da597a36cb1ecf5c7c0`. A review found a mistake in
it after both runs: where two items together give
both classes of a label, a third item with another class on that line was not counted as a
false alarm. Scorer 2 counts it. Applied to the stored output of both runs, it gives the
same figures as scorer 1, for both sets. A test checks this.

The whole held-out run took 2.6 seconds on a Linux cloud machine with 4 CPUs and Python
3.12.3. The largest scan used 144 MB of memory. No scan failed.

One gap was known in this commit and does not occur in either set: a function that
replaces a variable outside itself could hide the new weak value. These figures do not
show it.

The [figures](../evaluation/quantum/results/5c75277-held-out.json) and the
[converted output](../evaluation/quantum/results/5c75277-held-out-output.json) are in the
repository. The raw reports are not, because the privacy check refuses BlackScope
records. They are kept unchanged outside it.

### Second run, not blind

The release commit `05b60b1503af55e5a6ab7c21bb0b4b0fb17c4a71` was scored once on
2026-12-22 with the same adapter, scorer and labels. **The first run stays the headline
figure.** This one is not blind: whoever coordinated the work knew the figures of the
first run, and its mistakes in general words, before the release commit was chosen.

| Held out | First run, found | Second run, found | Missed, first and second | Wrong class, first and second | False alarms, first and second |
| --- | ---: | ---: | ---: | ---: | ---: |
| Python | 41/45 | 41/45 | 3, 3 | 1, 1 | 1, 1 |
| JavaScript and TypeScript | 40/41 | 40/41 | 1, 1 | 0, 0 | 0, 0 |
| Go | 28/31 | 28/31 | 2, 2 | 1, 1 | 1, 1 |
| Java | 38/38 | 38/38 | 0, 0 | 0, 0 | 1, 1 |
| Certificates and keys | 18/18 | 18/18 | 0, 0 | 0, 0 | 0, 0 |
| TLS and SSH settings | 25/25 | 25/25 | 0, 0 | 0, 0 | 2, 2 |
| All | 190/198 | 190/198 | 6, 6 | 2, 2 | 5, 5 |

Every scored result is the same in both runs, in both sets and also for the lines settled
by later rulings. Outside the score, the reports differ in the text of the advice and in the
field `complete`, which is now false for all ten held-out projects. It was true for nine.
So the first figures also hold for the release commit on these files, and the known
mistakes are still in it.

Changed since the first run, from the commit messages and the difference in the code:
Python follows names that a function sets outside itself, more forms of TypeScript are read,
more packages give hints, a scan counts as complete only if all code was read, and the fix
briefs were corrected. The sets contain no case for the first of these, so equal figures do
**not** show that this change works.

## Two sets

The labels follow the scan contract, a list of rules that was written before the
scanner and later extended by numbered rulings. Version 1.1 applies to the frozen labels.
Its SHA-256 is in every label file. They were written without reading the scanner, its
tests or its reports.

| | Development | Held out |
| --- | ---: | ---: |
| Fictional projects | 5 | 10 |
| Uses of cryptography to report | 75 | 207 |
| Uses that belong in the inventory only | 20 | 32 |
| Dependencies and unused imports, hints only | 8 | 17 |
| Look-alikes: comments, strings, names, marked as not for security | 29 | 61 |
| Files that must not pass as clean | 12 | 32 |
| Lines the contract does not settle, not scored | 14 | 57 |

Held-out uses by language and class:

| | Quantum-vulnerable | Outdated | Both | Post-quantum | Unknown |
| --- | ---: | ---: | ---: | ---: | ---: |
| Python | 24 | 17 | 3 | 2 | 2 |
| JavaScript and TypeScript | 24 | 9 | 4 | 6 | 2 |
| Go | 14 | 9 | 3 | 5 | 1 |
| Java | 16 | 11 | 4 | 5 | 3 |
| Certificates and keys | 12 | 0 | 4 | 2 | 0 |
| TLS and SSH settings | 8 | 9 | 3 | 5 | 0 |

Many cells are small. One mistake in a cell of 5 changes it by 20 points, so read
the counts, not the percentages.

The projects contain aliases, wrappers, names in variables, vendored and generated
code, broken syntax, hybrids, migrated code, instructions aimed at a scanner, deep
nesting, odd encodings and links that leave the folder.

[`evaluation/quantum/held-out.sha256`](../evaluation/quantum/held-out.sha256) has the
SHA-256 values of the held-out set. The scorer refuses other files. The labels do
not change. A mistake is listed here as an erratum, with the score before and after.
None so far.

## Files

Each project is one text file, `NAME.txt`, with its labels in `NAME.json`. This keeps
the fictional code out of linters, dependency alerts and secret scans. The start of
[`projects.py`](../evaluation/quantum/projects.py) describes the format.

No private key is stored. Private keys are made with OpenSSL and OpenSSH each time
the projects are written. Certificates and public keys were made once from throwaway
keys that were deleted.

A label has the file, the line, other lines that are also accepted (the rest of a
call, or the constant with the name), classes, accepted purposes, whether it is a
finding, the recommendation, the step in the order, and whether it is test code.
`finding` is `null` for post-quantum and unknown uses, because the contract does
not say. The scorer checks their class only.

[`questions.json`](../evaluation/quantum/questions.json) lists what contract 1.1
left open. Those lines are marked and never count for or against a scan in the
frozen set.

## Later rulings

Contract 1.4 settled most of these questions after the freeze and before any scoring.
The frozen labels did not change. The settled lines have their own labels in
`evaluation/quantum/rulings`, frozen in
[`rulings.sha256`](../evaluation/quantum/rulings.sha256), and are scored apart:

| | Development | Held out |
| --- | ---: | ---: |
| Uses of cryptography to report | 1 | 24 |
| Uses that belong in the inventory only | 0 | 3 |
| Hints only | 1 | 9 |
| Lines that are not items | 13 | 24 |
| Files that must be listed as skipped | 2 | 7 |
| Lines still open | 0 | 4 |
| Frozen labels that a ruling contradicts or widens | 2 | 8 |

A scan that follows contract 1.4 can therefore be marked wrong on some frozen
labels although a later ruling calls it right. These stay mistakes in the frozen figures.
The scorer lists them by name after the figures.

Contract 1.6 (SHA-256 `2cbd451c1b23419e493a68d9091fde04e4e4aba192c41d549283a1301a5480cd`)
added rulings 15 to 21. All labels were compared with them on 2026-12-22, before any
scoring. They contradict none, so nothing was added to the list. For names it was decided:

- A hybrid is right under the name written in the code or setting, also where a label
  uses another name for it, such as `ML-KEM-768+X25519` for `X25519MLKEM768`.
- This needs no list of names, because neither the adapter nor the scorer compares
  algorithm names. The name in a label is only there for the reader.
- A lowest version of TLS 1.0 has one label, for the version written.

## Run it

```sh
python -m evaluation.quantum.adapter development results.json --commit FULL_ID
python -m evaluation.quantum.score development results.json
```

The adapter refuses to run if the installed package differs from the commit. It
was written from the draft interface `blackscope-crypto/1`, compared again with its
version for contract 1.5, and tested with a small stand-in before the first run. Use
`held-out` in place of `development` for the other set. The start of
[`score.py`](../evaluation/quantum/score.py) describes the neutral result format, so
another scanner needs only its own adapter.

## What is counted

| Result | Meaning |
| --- | --- |
| Found | An accepted line and exactly the right classes |
| Wrong class | An accepted line and other classes. One of two classes is wrong. |
| Wrong line | The right classes, at most 10 lines away or without a line |
| Missed | None of these |
| False alarm | An item that no label explains, by what it really was |
| Purpose, recommendation, order | Checked for found items only |
| Skipped files reported | The file, or a folder that holds it, is listed as skipped |

A file with broken syntax may be listed as skipped or read. If it is listed, its
uses are not counted. If it is not listed, every use in it must be found. A second
item with the same class on the same line is a repeat, not a false alarm.

A use whose algorithm is in a constant may be answered with the algorithm or with
unknown. The second answer is counted apart. Intervals are 95% Wilson intervals,
from 20 cases. There is no combined score.

The scorer is tested on both sets with scanners that are broken on purpose: nothing
found, no result, everything flagged, wrong class, one of two classes, wrong line,
silent skips, everything skipped, comments counted, wrong details, inventory and
hints raised, and items from dependency folders. Each one changes the figure
that it should.
