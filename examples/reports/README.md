# Example reports

Everything here is fictional. No such application, company, reviewer or finding exists.

| Files | What they show |
| --- | --- |
| [configuration-review.md](configuration-review.md), [.json](configuration-review.json) | The review of a small web application that lacks five browser and cookie settings |
| [findings.md](findings.md), [.json](findings.json), [.sarif](findings.sarif) | Findings imported from [these two files](../findings), after people decided on them |

The files are written by the real command. `python scripts/examples.py --write` runs
[the demonstration](../../docs/tutorial.md) and saves its reports here. Only the
clock, the random IDs and the test certificate's end date are fixed, so that the
result is the same every time. The tests compare these files with new output and
fail if they differ.

Real reports are private. Never put one in this folder or anywhere else in Git.
`scripts/audit.py` refuses anything here except these exact files, so after an
intended change it needs the new hashes that the command above prints.
