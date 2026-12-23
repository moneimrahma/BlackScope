# Check your code

`blackscope check` reads the code and settings of one project. It says what to fix, what is
probably a weakness, what only you can answer, and what was not read. It is offline, changes
nothing and never runs your code.

```sh
cd DIRECTORY
blackscope check . --confirm-permission
blackscope paste
blackscope again --confirm-permission
```

These three are a loop: find, [let your coding assistant fix it, and look
again](#fix-it-with-your-coding-assistant).

`--confirm-permission` is your statement that you own the code or may review it. A
[GitHub address](github.md) in place of the directory works too, after its own
confirmation. `blackscope show ID` prints a saved result again. Its ID is the first word of the
summary.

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

The kind decides in [which part of the result](#read-the-result) it stands:

- **Fix, the most serious first:** what the code shows in one place. Containers, workflows,
  database rules, secrets in the code, unprotected connections, cookies and other sites, debug
  mode, a token whose check is switched off, and packages with advisories.
- **Probably a weakness, please check:** an input that seems to reach a dangerous call.
  BlackScope can miss a check on the way.
- **Only a person can answer these:** everything else, such as a missing check of the sign-in,
  the role or the owner, private data, fields that a visitor must not set, webhooks, uploads and
  random numbers.

Things of the first kind can be questions too, if something in the code speaks against them, or
if another file or a later step can change them. This is not noticed everywhere.

It knows the forms it has rules for and misses others. [Known gaps and
mistakes](limitations.md#code-scan) are listed.

## Read the result

| Part | What it is | What to do |
| --- | --- | --- |
| **Fix, the most serious first** | The code shows the problem in one place | Begin with number 1. Equal causes are one entry, however many places they have |
| **Probably a weakness, please check** | An input seems to reach a dangerous call, such as a database command. The report names the way, file by file | Read the way. If nothing on it stops a harmful input, change the code as the report says |
| **Only a person can answer these** | Something that may be right on purpose, for example a page that anybody may open. It can be a serious weakness | Begin with number 1 and answer the question. If the answer is no, the report says what to change |
| **Cryptography** | What is weak today or could be broken by a large quantum computer | [Its own guide](crypto-scan.md#read-a-result) |
| **Not read, or not judged** | Files and steps that are missing from the result, with the reason | Look at them yourself. They were not found to be fine |

Each result is an observation, not a confirmed vulnerability. Read the place, and the way to it
if the report names one, before you change something.

| Severity | Meaning |
| --- | --- |
| `high` | A stranger could read or change data of others, run code or take over an account |
| `medium` | It needs a sign-in, a special position or a second mistake |
| `low` | It makes other attacks harder |

A check of the sign-in, the owner or the role can stand where BlackScope does not see it, so
its absence is a question. First come the places where other routes ask before they touch the
same records and this one does not. Without such a route the severity is one step lower.

The report states the reason for each severity. There is no score, and no result does not
mean that nothing is there.

Test code is searched for some kinds only. What is found there is counted and listed apart. What
is left out there is not listed: input that reaches a dangerous place in Go and Java, and
unprotected connections in Python, JavaScript, TypeScript and Go, among others.

Of the first two parts, the one with the most serious result comes first. The terminal shows the
first few entries of each part, and low ones only if every high and medium one fits.
Everything is in the private files in `~/.blackscope/ID/`:

| File | Use |
| --- | --- |
| `check-report.md` | Read this one: every place, the fix, what else must change and how to test it |
| `check-report.json` | The same for programs |
| `brief.txt` | [The text to paste](#fix-it-with-your-coding-assistant) into your coding assistant: everything, from the first step to the last |
| `brief-NAME.txt` | One step of it alone, also for a developer |
| `check-findings.json` | For `findings import` |
| `check-state.json` | What the next check needs to compare. It holds names of files and short marks of their lines, no code |

The files name places in your code where it may be weak. Treat them as private. They are due
for deletion after 30 days, or at the time you give with `--delete-by TIME`.

## Fix it with your coding assistant

You need no knowledge of security for this, but your assistant changes your code. Save its
present state first, for example with a Git commit.

1. **Paste.** `blackscope paste` prints one text and nothing else. Open your project in Claude
   Code, Cursor or another assistant and paste the text into it. It tells the assistant to fix
   everything: first the problems, then the probable weaknesses, then the open questions.
2. **Let it work.** The assistant may ask you before it changes passwords, stored data,
   packages or who may see something. It should say which places it left as they are, and why.
3. **Check again.** `blackscope again --confirm-permission` reads the same project once more and
   compares it with the last check. If something is left, paste the new text and repeat.

To copy the text instead of printing it:

| System | Command |
| --- | --- |
| Linux with Wayland | `blackscope paste \| wl-copy` |
| Linux with X11 | `blackscope paste \| xclip -selection clipboard` |
| Windows with WSL | `blackscope paste \| clip.exe` |

BlackScope does not start an assistant, sends nothing and changes nothing. The text holds names
of files and lines of your project, but no secret and no line of your code. Decide whether your
assistant may see it.

### What the comparison says

| Group | Meaning |
| --- | --- |
| **New since last time** | It was not reported last time. A repair can cause a new weakness, so look here first |
| **Still there** | The same result, also if its lines moved, its file has another name or its code was changed |
| **Could not be compared** | The scan cannot tell. A file was not read or only in part, a part of the scan did not finish, the advisories are missing or older, or BlackScope itself changed |
| **Gone** | The scan no longer sees it. **This does not show that it is repaired** |

- **An answer closes nothing.** If your assistant says that a place is protected, the question
  stays until the code shows it. You can [reject it yourself](#follow-the-fixes).
- **Something was left out.** If a file is no longer there and a folder for copies of foreign code,
  such as `vendor`, has more in it, or if code moved among the tests, its results are not called
  gone. For folders that are never read, such as `node_modules` or `.next`, and for files that
  the last check could not read either, there is only a note with their names. Code that moved from
  the program into a shell script is called gone, because the scan does not follow an input there.
- **Several places in one result.** Some questions stand for several places. When the first one is
  repaired, the next one appears. It is listed as still there, with a note.
- **Unclear cases** say so. BlackScope recognizes lines by short marks without quoted text and
  values, so it cannot tell whether only a value in a line was changed.
- **After an update of BlackScope** old results cannot be compared where its rules may differ.
  A new `blackscope check` starts afresh.
- **Nothing changed.** If the results are the same as last time, `again` says that pasting the text
  again will probably not help, and lists what a person has to decide for each place. You can stop
  there if you have a good reason for every place. BlackScope does not check the reasons.

**Nothing left is not the same as safe.** In our own test with three small apps, 23 of 93
planted weaknesses were still open when everything that BlackScope had reported was repaired. It often misses a record that is not tied to its owner, a missing check
of the sign-in or the role, and a price that the browser sends. Check yourself who may read and
change each record, and try your app as two different users.

`paste` prints the text for the project whose folder you are in. Elsewhere it refuses, so that the
weaknesses of one project do not reach the assistant of another. `blackscope paste ID` prints the
text of any check, also of a GitHub address. The summary of the check shows that command. `again` takes the project whose folder you are in, or else the last one you
checked. Name a directory to choose another. A time that you set with `--delete-by` holds for the
new check too. For a [GitHub address](github.md), your assistant's changes must be
on GitHub first, and the download needs its own confirmation each time. If you used
`--track`, the same findings record is used again.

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
`summary.found` counts the problems by severity and `summary.to_check` everything that a person
must check. `summary.probable` counts those of them that are probably a weakness. `complete`
says whether all code and settings were read. SARIF results that a person must check have rule
names that end in `/check`. Their level is `warning` if they are probably a weakness of high or
medium severity, and `note` otherwise.

## Speed and limits

Files are read by several processes: as many as there are free processors, at most 8, and
fewer if little memory is free. `--jobs NUMBER` sets it. Ctrl-C ends all of them.

The same code gives the same result, with any number of processes, as long as no part meets a
time limit. On large projects some do. Where the time ends depends on the speed of the
computer, so two computers, and even two runs on one, can then give different results. The
report names the files where something was cut.

| Limit | Value |
| --- | --- |
| Size of one file | 1 MiB for code, 32 MiB for lists of packages |
| One file | 20 seconds of processor time and 1 GiB of memory for each part that reads it |
| Judging all files together | 60 seconds of processor time for each part |
| One project | 200,000 files and 15 minutes of reading |

BlackScope is built for projects of up to about 2,000 files. Far larger ones are read only in
part and [can need several GiB of memory](limitations.md#code-scan).

What meets a limit is listed as not read, or read only in part, and the check goes on. The
comparison of `again` has no time limit. It can take minutes if many files with tens of thousands
of lines got another name.
