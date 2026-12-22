# Find cryptography that needs a change

`blackscope crypto scan` reads one directory of source code and settings. It lists
cryptography that is outdated today or that a large quantum computer would break, and
recommends changes in order. It is offline, changes nothing and never runs the code.

It looks for **cryptography only**. For other weaknesses, use [`check`](check.md).

**It misses many uses in real projects**, as it did when it was tried on
[some of them](../README.md#what-was-measured). It follows names and values from file to
file, but [not through everything](#from-file-to-file), and it only knows libraries that it
has a rule for. If your project has, for example, its own class for encryption, look at that
class and at the places that use it yourself. A short or empty result does not mean that
there is little to change.

It has rules for these files:

| What | Files |
| --- | --- |
| Python | `.py`, `.pyw`, `.pyi`, and scripts without an ending that start with a Python line |
| JavaScript | `.js`, `.mjs`, `.cjs`, `.jsx` |
| TypeScript | `.ts`, `.mts`, `.cts`, `.tsx` |
| Go | `.go` |
| Java | `.java` |
| Settings | nginx, Apache, OpenSSL and OpenSSH |
| Other | Certificates, keys and lists of packages |

## Run it

```sh
blackscope crypto scan DIRECTORY --confirm-permission
blackscope crypto show ID
```

`--confirm-permission` is your statement that you own the code or may review it. Without
it the scan is refused. The scan prints a short summary that starts with the record ID,
which is `ID` in all commands here. `show` prints it again.

`blackscope check DIRECTORY --confirm-permission` makes the same scan as one part of a
[wider check](check.md). Its files are called `check-report` and `check-findings`, and what this page says about results,
recommendations and fix briefs holds for the part about cryptography there.

These private files are in `~/.blackscope/ID/`:

| File | Use |
| --- | --- |
| `crypto-report.md` | Read this one |
| `crypto-report.json` | The same for programs. All three commands print it with `--json` |
| `brief.txt` | The whole plan as plain text for a coding assistant or a developer |
| `brief-NAME.txt` | One recommendation as plain text |
| `crypto-findings.json` | For the [findings workflow](#track-a-fix) |

The files name paths and lines, so treat them as private. The record is due for deletion
after 30 days, or at the time you give with `--delete-by TIME`. Nothing is deleted by
itself. `retention` and `delete` work
[as for every other record](assessment-workflow.md#private-retention).

## Read a result

Each result is something BlackScope saw at one place. It is not a confirmed weakness.

| Class | Meaning | What to do |
| --- | --- | --- |
| `outdated` | Weak today, such as MD5, 3DES, TLS 1.0 or RSA with 1024 bits | Change it first |
| `quantum-vulnerable` | A large quantum computer would break it, such as RSA, ECDSA or X25519 | Follow the order below |
| `unknown` | Cryptography is used, but the algorithm is not visible | Find out first |
| `post-quantum` | The code names a post-quantum algorithm | Information only. Test that it works |

AES, SHA-2, SHA-3, ChaCha20, HMAC and password hashing are in the `inventory` of the
report. They are not findings and need no replacement because of quantum computers.

`purpose` says what the code uses the algorithm for: `key-exchange-or-encryption`,
`signature`, `certificate` or `unknown`. `note` adds what the class cannot say, for
example that a classical group may be a fallback for older clients beside a hybrid.
Results in test code have `test_code` set to true.

One `note` needs a person: "This is a possible value. The file does not show which object is
used, so it may belong to another object of the same class." For example, a Python file makes
two objects of its class `Key`, one with 1024 bits and one with 4096. The function
`make(key: Key)` creates the real key from the object it gets, but only another file calls
it. BlackScope cannot tell which object arrives there, so it reports the weak one. This can
be a false alarm. Look up which one is used there before you change anything.

The number of `findings` counts the first two classes only. `hints` are never findings.
They point to places worth a look where no algorithm or no use is visible: a listed
package, an import, a loaded key, a name that nothing uses, or a setting left to the
default of the library.

### The order

| `order` | What | Why |
| --- | --- | --- |
| 1 | Outdated algorithms, versions and key sizes | They are weak now |
| 2 | Key exchange and encryption | Somebody can copy data now and open it later |
| 3 | Signatures and certificates that must hold for many years | They take longest to replace |
| 4 | Other signatures and certificates | They are at risk only once a large quantum computer exists |
| 5 | No rank | Something must be found out first, or a draft algorithm should move to the final one |

The readable report and the fix brief number the steps from 1 and say which of them have
equal rank. That number is not the `order`.
Entries with the same `order` are ties, listed in `tied_with`. Their sequence in the
report means nothing. One place can be in two recommendations: RSA with 1024 bits is too
short today and also needs a post-quantum replacement.

### A recommendation

| Field | Content |
| --- | --- |
| `title`, `found`, `why` | What it is about, how much was found, and the reason in one sentence |
| `replacement` | What to use instead for this purpose |
| `libraries` | How that looks in each language that was found |
| `first_step` | Where to start |
| `also_change` | Partners, stored data, sizes, certificates and tokens that must move too |
| `check` | How to see that the change works |
| `avoid` | Common mistakes |
| `sources` | IDs in the list `sources` of the report, with address and the date checked |
| `items` | IDs of the places in the list `items` |

The recommendations are [fixed text chosen by fixed rules](../blackscope/crypto_recommend.py).
No model is involved. They do not know your partners, your data or your deadlines.

## Use a fix brief

Paste a `brief` file into a coding assistant or give it to a developer. Begin with one
recommendation, not the whole plan. A brief holds places, what to change, what must not
change, what else must move and how to test it. It holds no line of your code. It tells
the assistant to ask you before it changes a protocol, stored data, keys or a dependency.

- For a place where the algorithm is chosen at run time, the brief names the possible ones.
- Run your own tests after every step, and only then scan again. A result that is gone does
  not prove that the program still works. A change that breaks it can remove the result too.
- Read what the assistant proposes before you accept it. BlackScope does not check it.
- File names come from the scanned code, and somebody could write an instruction into a
  name. A brief marks names as data and leaves out unusual or very long ones. You find
  those by their ID in `crypto-report.json`. This lowers the risk. It cannot remove it.
- A brief contains paths of your project. Decide whether your assistant may see them.

## Track a fix

The [findings workflow](findings.md) records who confirmed a result, who fixed it and who
checked it. Create a findings record with your own
[permission file](findings.md#prepare-your-own-files), then import the results. Only you may
have access to the permission file: run `chmod 600 permission.json` first, or `init` refuses
it.

```sh
blackscope findings init --authorization permission.json
blackscope findings import FINDINGS_ID ~/.blackscope/ID/crypto-findings.json
blackscope findings list FINDINGS_ID
```

`init` prints the `FINDINGS_ID`. Every result starts as `external-report`, and the scan
never sets another state. Then, for each item:

1. A person decides with `findings confirm` or `findings reject`.
2. After the change, that person or another one records it with `findings claim-fixed`.
3. Scan again and import the new file into the same findings record. A result that is gone
   is shown as not present in that file, never as fixed.
4. Somebody who neither confirmed nor fixed it uses `findings close` with new evidence,
   such as the output of the test in `check`.

The severity in this file is a rough order for the list, not a rating of your risk. If
there are too many results for one file, `findings_left_out` says how many are missing.

Two things can confuse here:

- `findings list` shows no file names, so two results can look the same.
  `blackscope findings show FINDINGS_ID ITEM` names the file and the line, and so does
  `findings list` with `--json`.
- Equal uses in one file are counted from the top. If a file has two and you fix the first,
  the next import marks the **second** item as not present, and the first one now stands for
  the use that is left. The number of open uses is right. Go by the line in the newest scan.

### From file to file

In Python, JavaScript, TypeScript and Java, a constant, a function or a class of one file
is followed into the files of the same project that import it. If `settings.py` has
`BITS = 1024` and `keys.py` makes an RSA key with it, the result stands at the place in
`keys.py`. It names the size, and it is the same whichever file is read first.

- Imports are only looked up in the list of files that were read. Nothing is imported, run
  or read outside the folder. Other names for folders are known from `package.json`,
  `tsconfig.json` and `jsconfig.json`.
- Go is followed inside one file only. A size or an algorithm that comes from another file,
  also from one of the same package, is reported without the size or as `unknown`.
- If several places call a function with different sizes, the smallest one counts. If one of
  them passes a size that nobody can see, a key of 2048 bits or more is reported without a
  size.
- A key that one file makes and another one uses is reported in both files.
- Not followed: names that a framework connects, such as injected objects in Spring, names
  that are put together when the program runs, more than four functions between a call and
  what it uses, and installed packages.
- A file can belong to more code than is followed for one file, or the time for a large
  project can be used up: 20 seconds for a file and 120 seconds of processor time for a
  language, times the number of processes of `check --jobs`. The report then says at its end
  how many files that is. They were read, but an algorithm or a size from another file can be
  missing there. Files with tests wait until the others are done. In a project with
  thousands of files this is usual, so there the results are followed only in part.

## What is not found

- Code in other languages than Python, JavaScript, TypeScript, Go and Java. This version has
  no rules for them, and also none for `.vue` and `.svelte` files. Such files are counted as
  `unsupported-language`, or as `not-code-or-settings`.
- Old TLS versions that are given to the Java clients OkHttp, Apache HttpClient or Netty.
  The report shows no sign of them, not even a hint.
- SHA-256 used alone for stored passwords. It is in the `inventory` only, because quantum
  computers are no reason to replace it. For passwords it is still the wrong tool: use a
  password hashing function such as scrypt or Argon2id.
- Servers other than nginx, Apache, OpenSSL and OpenSSH, and settings kept by a cloud
  service. Files with certificates, keys and lists of packages are read as well. The
  content of key stores such as `.p12` and `.jks` is not.
- Folders of dependencies, generated and minified files, links, and files that are too
  large, damaged or unreadable, or that [take too much to read](limitations.md#code-scan).
  The report counts them under `skipped`, with the reason. A
  skipped file was **not examined**.

  The field `complete` is true only if all code and settings of the project were read to
  their end. One file that was skipped or read only in part makes it false, for example
  because of broken syntax, its size, an unsupported language or a limit. What is left out
  on purpose does not count: dependencies, version control, caches, BlackScope's own
  records, generated and minified files, binary content, links, special files, and files
  that are neither code nor settings. True does not mean that everything was found.
- What reaches cryptography through other files in a way that is
  [not followed](#from-file-to-file).
- What a library, load balancer, cloud service or device does by itself. The default of a
  library depends on the installed version, which the code does not show.
- Algorithms chosen by a setting outside the code. They appear as `unknown` or not at all.
- Cryptography that somebody wrote without a known library.
- Whether the installed library can do what the code names. Code that asks a token library
  for ML-DSA gets the class `post-quantum`, even if the library refuses and no token is made.
- Whether an algorithm is used correctly: nonces, random numbers, key storage and
  certificate checks are not examined.

No result means that nothing known was seen in the files that were examined. It is not a
statement about the whole system.

### When a value is read wrongly

BlackScope does not run your code. It reads each file and works out which value, such as a
key size, arrives at which place. These cases are known to go wrong.

A weak value **can be missed**, or a stronger one named in its place, when:

- a function gets the same object twice, under two names. It changes the object through one
  name and reads it through the other.
- a weak value is stored in a table under a name that is only known when the program runs,
  as in `options[name] = 1024`.
- a loop replaces an object with a copy of itself, and the copy is then changed through a
  second name.
- a variable of the whole file is weak at first, is used through a function, and is set to a
  strong value later in the file. Often only a hint is left.

A weak value **can be reported although it is not used** when:

- a TLS cipher list in the code names a suite and takes it out with `-`, as in `-kRSA`, or
  with several words, as in `!kRSA+SHA`. The report can still list that suite.
- a loop goes through a list of objects. The values of all of them count, also of those that
  the loop skips.
- a value passes through a chain of several functions and objects before it is used. An
  earlier setting can be reported, even if your code replaced it at the start of the chain.
- two values go through the same helper function, such as one that trims a name. What the
  helper returns can stand for both of them.
- a value is shared by the whole file or by several, and a function sets it. Both values
  count, because nobody knows when the function runs: the earlier one, even if the function
  always runs before the value is used, and the new one, even if it never runs.
- one entry of a list is replaced. What was there before still counts. Values that are
  added to a list later count for each of the added places, and what is taken out stays.
- a Java method sets a weak size on a path that returns before it makes the key.
- a JavaScript class adds its own defaults to the options it gets, as in
  `this.o = { bits: 2048, ...o }`. The values of several objects of that class can be mixed.

The note about a possible value is there in some of these cases, not in all. If your code
does one of these things with key sizes or algorithms, check those places by hand.

## What the recommendations rest on

Checked on 2026-12-22 at the publisher of each document. Each recommendation cites its own
sources with the address.

| Subject | State on that date |
| --- | --- |
| ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205) | Final, August 2024 |
| LMS and XMSS (SP 800-208) | Final, October 2020. They need a count of used keys, so only for special cases such as firmware |
| X25519MLKEM768 and two other hybrids for TLS 1.3 (RFC 10024) | Final, August 2026 |
| ML-KEM hybrids for SSH (RFC 10042) | Final, informational, August 2026 |
| ML-DSA in certificates (RFC 9881) and in JSON tokens (RFC 9964) | Final, October 2025 and May 2026 |
| ML-DSA for authentication in TLS 1.3 | Draft, approved but not yet an RFC |
| ML-KEM in the general encryption format HPKE | Draft |
| ML-KEM in encrypted JSON tokens | Draft |
| Public TLS certificates (CA/Browser Forum 2.3.2) | Only RSA and ECDSA keys allowed |

NIST [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), final since October 2026, plans to
deprecate RSA, ECDSA, EdDSA, Diffie-Hellman and ECDH after 2030 and to disallow them after
2035 in NIST standards. The report also describes earlier dates for some systems of the
United States government. Whether any date applies to you is a question for your customers
and advisers.

**Why a hybrid first.** A hybrid joins a classical and a post-quantum key exchange and is
meant to hold as long as one of them holds. The post-quantum half is younger and less
tested. NIST allows both ways and expects hybrids to be a temporary step.
