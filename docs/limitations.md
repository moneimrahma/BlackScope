# Limitations

This page lists the important limits in one place. Each links to the detail.

## What it is not

- [`check`](check.md) reads code for the kinds of weakness it has rules for, and misses
  others. It never tries them on a running service: there is no discovery, login or
  exploit. No result shows that a service or its code is secure.
- It cannot confirm who owns a service, whether permission is real, or whether a
  fix works. Those are your statements, and it records them as such.
- Reviews and imported findings were developed and tested with fictional data only. The
  code scan was also tried on public projects. Use in a real organization was not measured.
- 0.6.0 is an early preview. Nothing is signed, and there is no response time for support.

## Reviews and reports

- Offline review repeats what you answered. HTTPS mode reads
  [a few markers from one response](reviews.md#one-https-request). A marker
  that is present may still not work, and a missing one may not matter.
- A control without a value is unknown. It is not a pass.
- One asset per review. Comparisons use the times of the records. A change can come
  from another page, cookie or answer and does not prove a fix.
- Approval records four statements at one moment. It is not a timeline, and nothing
  is published for you.
- Leaving out names does not make a teaching draft anonymous.
- A report changed by hand, or saved by 0.1.0 or a newer version, cannot be approved.

## Code scan

- **It misses weaknesses, and its results can be wrong.** In a
  [test](measurements.md#planted-weaknesses) with 393 planted weaknesses it missed 141. Of the 252
  it reported, only 70 stood under "Fix". It reported only 4 of 16 missing checks of the role
  and 10 of 28 missing checks of the sign-in. In the last round on real projects that no builder
  had seen, 21 of 24 results under "Fix" were right, and without settings of containers 3 of 5.
  On 20 real web apps, with a stricter rule, only 11 of 22 were right.
- Only what the code shows in one place is called a problem. An input that seems to reach a
  dangerous call is [probably a weakness](check.md#read-the-result), and all else is a question.
  Real and serious weaknesses stand in all three parts, so read all of them.
- A check of the sign-in, the role or the owner can stand where the scan does not see it. If a
  check cannot be understood, or nothing shows who owns a record, the scan stays silent. tRPC,
  GraphQL, websockets, Remix and SvelteKit are not covered here.
- Whether a record is tied to its owner is judged only in simple forms for Supabase queries and
  for FastAPI with SQLAlchemy. If the report does not name such a route, it can still be open.
- A Supabase rule that lets people change their own row is not checked for columns that they must
  not change, such as `is_admin`.
- A webhook whose address is put together from two places, such as a router and the file that
  mounts it, can be asked about as a missing sign-in. It needs a check of the signature, not a
  sign-in.
- `Math.random()` for a session ID or an invitation code is reported in some forms only, for
  example if the name of the variable says what the value is for.
- Debug mode that is switched on in the settings of Django or Flask is only a question if a later
  line or another file of the same program sets it too. If something else switches it off, such as
  a file that the live server alone has, it stands under "Fix" and the result is wrong.
- Two settings of containers stand under "Fix" although something outside can change them: a
  container that runs as root, even if Terraform or `docker run --user` sets another user, and
  an open port of a database, even if a second Compose file closes it again. Check what the live
  server really uses.
- An image counts as running as root although its start program gives up those rights, if it does
  so in a way that the scan does not know, for example in Python.
- CORS that is open to every site with cookies stands under "Fix" even if the cookies are
  `SameSite=Strict` and the API signs in by a header. Then other sites gain little from it.
- A check of certificates that is off only when a command is called with a word such as `test`
  stands under "Fix" too.
- `curl -k` in a shell script is not reported, only in a Dockerfile or a GitHub workflow.
- A report keeps at most 10,000 results. In a project with more, each kind gets a share of the
  places, so that many of one kind cannot push out the few of another. The report then says that
  it is incomplete and how many results it did not keep, but not of which kind. Fix what it
  lists and check again.
- Input that is stored first and used by a later request is not followed.
- In Java and Go code, debug mode, private data, fields that a visitor must not set and
  uploads without limits are not looked for.
- Test code is searched for [some kinds only](check.md#read-the-result), and the report does not
  list what is left out there.
- Folders named like a lesson, such as `lesson-03` or `day13`, count as samples when secrets and
  unsafe settings are judged. Terraform and other cloud settings are not read.
- If the copy of the advisories on your computer is damaged, packages can count as having no
  advisory. If in doubt, [download it again](check.md#packages-with-known-advisories).
- An advisory is about a package. Whether your code uses the weak part is [not
  checked](check.md#packages-with-known-advisories).
- It misses most uses of cryptography that go through a project's own classes, constants or
  files. In [real public projects](measurements.md#cryptography) it found 0 of 41 uses in
  Python that a quantum computer could break, 40 of them in one project. A short report proves
  nothing.
- [What is not found](crypto-scan.md#what-is-not-found) and
  [when a value is read wrongly](crypto-scan.md#when-a-value-is-read-wrongly) list the known gaps.
- It reads what the code names. It does not check whether the cryptography is used correctly
  or whether a fix works.
- **BlackScope is built for projects of up to about 2,000 files.** Far larger ones are read only
  in part, and the report lists what was not read.
- Memory grows with the project and has no fixed limit for all processes together. Up to about
  2,000 files it is typically less than 1 GiB, but 2,000 generated files took 1.2 GiB. Large
  projects took 1.3 to 3 GiB. One of about 19,800 files took 4.7 GiB and about four minutes.
  7,998 of its files were too complex to finish, and one part of the check did not finish, so
  all its results were missing. The report says so.
- **On a large project the result depends on how fast the computer is.** Each part of the check
  has a [time limit](check.md#speed-and-limits), and on a slower computer it cuts at another
  place. A weakness behind that place is not reported. Two computers, and even two runs on one,
  can then give different results. The report names the files that were cut as `too-complex`.
- One file may take about 20 seconds of processor time and 1 GiB of memory. BlackScope then
  gives up on it, lists it as `too-complex` too and goes on. A file of 1 MiB that was written to
  be slow took up to 20 seconds.
- Python cannot stop in the middle of one of its own steps, such as reading the syntax of a
  Python file. One step can go beyond these limits before BlackScope notices.
- A scan ends after 15 minutes and counts the rest as skipped. The file it is reading then
  is still finished, within the limits above.

### Go projects

- **A quiet result on a large project does not mean that it was read to the end.** On one
  public project with 3,498 code files, 921 were only read in part before the
  [time ended](check.md#speed-and-limits). They are listed as `too-complex`.
- Routes of huma, gRPC and Connect, modules joined by `go.work`, and page templates are not
  read.
- Of many routes that seem to lack the same check, the first three stand for the rest.
- Text written into a page, names in an archive and the path of a request as a file name
  are asked too. On projects that were new to the scan, too many of these were harmless.
- What stands in a function that nothing uses, in a folder that no program of the project
  imports, or behind a check that names administrators is a question as well. So are numbers of
  `math/rand` that begin at a random place, which they do since Go 1.22.
- Files marked `//go:build ignore`, and folders named like tests that the app does not
  import, are left out. What is found in a folder with examples is a question.

## Imported findings

- BlackScope does not test them. It records what the source and your reviewers say.
- Names are not authenticated. One person can use two names, and an evidence
  reference is text that is never opened. "Closed" means that another name was given.
- A confirmation cannot be taken back.
- Redaction is a safety net. It removes [listed formats](findings.md#removed) only, with
  [exceptions](findings.md#exceptions-in-these-formats). Some other text is flagged as
  `possible-secret`, but an item without the flag can still hold a secret.
- These [stay without a flag](findings.md#neither-removed-nor-flagged) unless they look
  random: login pairs and plain arguments without a word such as password, database rows
  without column names, unlisted abbreviations, labels in other languages, and short or
  word-like secrets without a key word. Personal names, postal addresses and confidential
  facts always stay.
- Redaction can remove harmless text. Read the result before you share it.
- Exports include the record ID, reviewer names and reasons.
- What you type after `--reason` or `--by` can stay in your shell history.
- Duplicates are suggested by fixed rules that know no synonyms.
- One file: 5 MiB, 5,000 findings, 32 levels. One record: 64 imports, 20,000 results,
  5,000 changes, 128 MiB. At most 10,000 suspected pairs are listed.
- Web scans without stored locations can fill that list, because each request differs:
  300 results gave 3,600 pairs. Every new scan can add its results as new items.
- A file near 5 MiB that is built to be slow can keep an import busy for over a minute.
  One example is text that repeats `token(` without spaces.
  While a large import saves or a large record is exported, the record is locked for about
  3 to 4 seconds and `revoke` is refused: [repeat it](findings.md#prepare-your-own-files).
- A SARIF column without a line is kept in the record but left out of the SARIF export.

## Local advice

- No model is included. For `explain`, tests use a scripted stand-in for the
  [service](architecture.md#optional-advice), not a model.
- BlackScope cannot check that the service is offline or forgets what it was sent.
- [Suggestions for findings](findings.md#decide-what-to-look-at-next) use fixed rules
  and trust the severity a source reported. "Nothing flagged" does not make a claim true.
- Common model servers do not work without an adapter.

## GitHub repositories

- Only github.com over HTTPS, one state of the files, within [limits](check.md#check-a-github-repository).
  Submodules, Git LFS content, links and files over 1 MiB
  are counted, not checked. Lists of packages are read up to 32 MiB.
- BlackScope relies on the installed git and cannot check what git's login helpers do.
- Tests replace git's network part with a local stand-in. One real download, of
  BlackScope itself, was compared with a clone and was the same.
- After `kill -9` or a power failure, the temporary copy stays until you remove it.
  [`status` names it](check.md#check-a-github-repository), but not if
  it is in a `TMPDIR` that is no longer set.

## Private data

- Files are plain text, protected by file permissions only. Terminal output,
  screenshots, backups and copies are yours to protect.
- Nothing is deleted automatically and there is no reminder. Deletion is not secure
  erasure, keeps the ID, and does not reach backups or your input files.
- Withdrawal cannot recall a request that was sent or a copy that was made. It
  applies to this home folder only.

## Interruptions

- Recovery is tested with stopped processes. Power loss and failing disks are untested.
- A stop signal takes effect before the next request, step or save at the latest. Work
  already under way may still finish, and the message then says so.
- A receipt completed by recovery cannot show changes made before the recovery.
- Files that BlackScope does not recognize block recovery and deletion.
- `receipt.json`, `education.md`, `crypto-findings.json` and the fix briefs hold no
  record ID. If they come from another record, `--unverified` cannot notice.

## Systems

- `rehearse` and `collect` work only on Linux with x86-64. Everything else also works on Linux
  with ARM and on macOS with Apple silicon. Intel Macs are refused, and WSL is untested.
  [What was tested](install.md#what-was-tested) lists the systems and Python versions.
- On macOS, the limit of 4 GiB of memory for git is weaker while it copies a repository. The
  system refuses such limits, so BlackScope looks several times a second and ends git when it
  is above. For a moment git can take more. The limits for time, output and file size are the
  same as on Linux.
- On macOS, the scan uses at most two processes unless you set `--jobs`, because it does not
  know how much memory is free.
- On macOS, `explain` cannot connect to a local model. It refuses and sends nothing.
- Shared accounts and shared homes are not supported.

## What the tests do not show

- HTTPS collection is tested with local sockets and made-up DNS answers. Public DNS,
  routing and real servers are not.
- The [findings evaluation](../evaluation/README.md#imported-findings) had no misses, but the same AI
  model wrote the cases and the code, no person labeled them, and the set is now
  public. It measures handling of imported findings, not finding them. Its 45 of 45
  removed secrets need the [harder reviews](measurements.md#how-far-redaction-goes)
  beside them, where some stayed.
- The [evaluation of the code scan](../evaluation/README.md#cryptography) uses fictional code by the
  same AI model that wrote the scanner. Its 190 of 198 needs the
  [results on real projects](measurements.md#cryptography) beside it.
- The [benchmark](../evaluation/README.md#regression-benchmark) is a regression check on fictional cases.
- Nobody has timed a person on the ten-minute demo, or watched a newcomer use it.
- CI scans the current commit for secrets, not the history. The advisory check
  covers pinned Python tools, not Python, OpenSSL or the operating system.
