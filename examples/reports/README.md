# Example reports

Everything here is fictional. No such application, company, reviewer or finding exists.

| Files | What they show |
| --- | --- |
| [configuration-review.md](configuration-review.md), [.json](configuration-review.json) | The review of a small web application that lacks five browser and cookie settings |
| [findings.md](findings.md), [.json](findings.json), [.sarif](findings.sarif) | Findings imported from [these two files](../findings), after people decided on them |
| [code-check.txt](code-check.txt), [.md](code-check.md), [.json](code-check.json) | What `blackscope check` prints and writes for [a small fictional shop](../code_check) |
| [code-check-brief.txt](code-check-brief.txt) | The text to give to a developer or a coding assistant after that check |

The files are written by the real command. `python scripts/examples.py --write` runs
[the demonstration](../../docs/tutorial.md) and the check, and saves the reports here. Only the
clock, the random IDs, the version and the test certificate's end date are fixed, so that
the result is the same every time. The tests compare these files with new output and
fail if they differ.

Real reports are private. Never put one in this folder or anywhere else in Git.
`scripts/audit.py` refuses anything here except these exact files, so after an
intended change it needs the new hashes that the command above prints.
