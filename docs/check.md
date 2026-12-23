# Check your code

`blackscope check` reads the code and settings of one project and answers three questions:
what is unsafe, what to do first, and what was not read. It is offline, changes nothing and
never runs your code.

```sh
blackscope check DIRECTORY --confirm-permission
blackscope show ID
```

`--confirm-permission` is your statement that you own the code or may review it. A
[GitHub address](github.md) in place of the directory works too, after its own
confirmation. `show` prints a saved result again. Its ID is the first word of the summary.

## What it looks for

| Kind | Where |
| --- | --- |
| Input of a visitor that reaches a database command, a shell, code or a template, a file path, a request of the server, a page or a redirect | Python, JavaScript, TypeScript, Go and Java, from file to file |
| Input that is loaded with a loader that can run code | Python, JavaScript, TypeScript and Java |
| Routes where a check of the sign-in, the role or the owner seems to be missing | The same five languages, in common web frameworks |
| Tokens and webhooks that are accepted without a signature check, and limits that count by an address the visitor can choose | Python, JavaScript and TypeScript |
| Fields that a visitor must not set, private data that is returned or logged, uploads without limits | Python, JavaScript and TypeScript, with common database libraries |
| Secrets in the code | Code, settings and other text files |
| Predictable random numbers for secrets, and connections that are not protected | The same five languages. In Java and Go fewer forms are known |
| Debug mode, and unsafe settings for cookies and other sites | Python, JavaScript, TypeScript and settings files. In Go only cookies and other sites |
| Containers, workflows, database rules and headers | Dockerfiles, Compose, Kubernetes, GitHub Actions, SQL, Firebase and settings of web servers and hosts |
| Packages with published advisories | [Lock files](dependencies.md), after you downloaded the advisories |
| Cryptography that is outdated or that a quantum computer could break | The same five languages, inside one file only, and settings, certificates and keys. It has [its own guide](crypto-scan.md) |

Some kinds are only ever [questions for a person](#read-the-result), because the code alone
does not show whether they are meant to be so:

- input that chooses the address of a request the server makes
- fields that a visitor must not set
- a check of the sign-in, the role or the owner that seems to be missing

Private data is mostly a question too. It is a problem only if one and the same function
returns or logs a password hash, a full record of a person or a sign-in token.

It knows the forms it has rules for and misses others. [Known gaps](limitations.md#code-scan)
are listed.

## Read the result

| Part | What it is | What to do |
| --- | --- | --- |
| **Fix, the most serious first** | The code itself shows the problem. The report names the way from the input to the danger, file by file | Begin with number 1. Equal causes are one entry, however many places they have |
| **Only a person can answer these** | Something that may be right on purpose, for example a page that anybody may open | Begin with number 1 and answer the question. If the answer is no, the report says what to change |
| **Cryptography** | What is weak today or could be broken by a large quantum computer | [Its own guide](crypto-scan.md#read-a-result) |
| **Not read, or not judged** | Files and steps that are missing from the result, with the reason | Look at them yourself. They were not found to be fine |

Each result is something BlackScope saw at one place, not a confirmed vulnerability. Read the
place before you change it.

| Severity | Meaning |
| --- | --- |
| `high` | A stranger could read or change data of others, run code or take over an account |
| `medium` | It needs a sign-in, a special position or a second mistake |
| `low` | It makes other attacks harder |

A check of the sign-in, the owner or the role can stand where BlackScope does not see it, so
its absence is a question. First come the places where other routes ask before they touch the
same records and this one does not. Without such a route the severity is one step lower. A check that is written but never runs is a problem and no question.

The report states the reason for each severity. There is no score, and no result does not
mean that nothing is there.

Test code is searched for some kinds only. What is found there is counted and listed apart. What
is left out there is not listed: input that reaches a dangerous place in Go and Java, and
unprotected connections in Python, JavaScript, TypeScript and Go, among others.

The terminal shows the first few causes and questions. Everything is in the private files in
`~/.blackscope/ID/`:

| File | Use |
| --- | --- |
| `check-report.md` | Read this one: every place, the fix, what else must change and how to test it |
| `check-report.json` | The same for programs |
| `brief.txt`, `brief-NAME.txt` | [Text for your developer or coding assistant](crypto-scan.md#use-a-fix-brief): the whole plan, or one step |
| `check-findings.json` | For `findings import` |

The files name places in your code where it may be weak. Treat them as private. They are due
for deletion after 30 days, or at the time you give with `--delete-by TIME`.

## Follow the fixes

`--track new` also puts the results into a [findings record](findings.md), where people
confirm or reject them and record fixes. Give the ID of that record the next time:

```sh
blackscope check DIRECTORY --confirm-permission --track new
blackscope findings list FINDINGS_ID
blackscope check DIRECTORY --confirm-permission --track FINDINGS_ID
```

A result that is gone from the newer check is shown as not present in it, never as fixed.
A question that you rejected there with `findings reject` is not asked again. The report
lists it under "Answered before". If the question changes, it is asked again until you
[reopen and reject](findings.md) that finding once more. If a file gets another result of the
same kind, all of them are asked again, because BlackScope cannot be sure which one you
meant. It does not notice when one of them goes and an equal one comes in the same file.

## Use it in CI

`--json` prints the whole report and `--sarif` prints the results as SARIF 2.1.0, which
code scanning services read. Both go to stdout and nothing else does.

```sh
blackscope check . --confirm-permission --sarif > blackscope.sarif
```

The exit code is 0 for a finished check, whatever it found. In the JSON report,
`summary.found` counts the problems by severity, `summary.to_check` the open questions, and
`complete` says whether all code and settings were read. SARIF results that need a person
have the level `note` and rule names that end in `/check`.

## Speed and limits

Files are read by several processes: as many as there are free processors, at most 8, and
fewer if little memory is free. `--jobs NUMBER` sets it. Ctrl-C ends all of them.

The same code gives the same result, with any number of processes, as long as no part meets a
time limit. On very large projects some do. What they still finish depends on the speed of the
computer, so two runs can then differ in a few results.

| Limit | Value |
| --- | --- |
| Size of one file | 1 MiB for code, 32 MiB for lists of packages |
| One file | 20 seconds of processor time and 1 GiB of memory for each part that reads it |
| Judging all files together | 60 seconds of processor time for each part |
| One project | 200,000 files and 15 minutes of reading |

What meets a limit is listed as not read, or read only in part, and the check goes on.
