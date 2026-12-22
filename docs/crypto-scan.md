# Find cryptography that needs a change

`blackscope crypto scan` reads one directory of source code and settings. It lists
cryptography that is outdated today or that a large quantum computer would break, and
recommends changes in order. It is offline, changes nothing and never runs the code.

It looks for **cryptography only**. It does not look for other weaknesses, such as
missing access checks or injection.

## Run it

```sh
blackscope crypto scan DIRECTORY --confirm-permission
blackscope crypto show ID
```

`--confirm-permission` is your statement that you own the code or may review it. Without
it the scan is refused. The scan prints a short summary that starts with the record ID
and leaves these private files in `~/.blackscope/ID/`:

| File | Use |
| --- | --- |
| `crypto-report.md` | Read this one |
| `crypto-report.json` | The same for programs. `--json` prints it |
| `brief.txt` | The whole plan as plain text for a coding assistant or a developer |
| `brief-NAME.txt` | One recommendation as plain text |
| `crypto-findings.json` | For the [findings workflow](#track-a-fix) |

The record is kept and deleted [like every other](assessment-workflow.md#private-retention).
`--delete-by TIME` sets when it is due for deletion. The files name paths and lines, so
treat them as private.

## Read a result

Each result is something BlackScope saw at one place. It is not a confirmed weakness.

| Class | Meaning | What to do |
| --- | --- | --- |
| `outdated` | Weak today, such as MD5, 3DES, TLS 1.0 or RSA with 1024 bits | Change it first |
| `quantum-vulnerable` | A large quantum computer would break it, such as RSA, ECDSA or X25519 | Follow the order below |
| `unknown` | Cryptography is used, but the algorithm is not visible | Find out first |
| `post-quantum` | Already uses a post-quantum algorithm | Information only |

AES, SHA-2, SHA-3, ChaCha20, HMAC and password hashing are in the `inventory` of the
report. They are not findings and need no replacement because of quantum computers.

`purpose` says what the code uses the algorithm for: `key-exchange-or-encryption`,
`signature`, `certificate` or `unknown`. `hints` are dependencies and imports without a
visible use. They are never findings. Results in test code have `test_code` set to true.

### The order

| `order` | What | Why |
| --- | --- | --- |
| 1 | Outdated algorithms, versions and key sizes | They are weak now |
| 2 | Key exchange and encryption | Somebody can copy data now and open it later |
| 3 | Signatures and certificates that must hold for many years | They take longest to replace |
| 4 | Other signatures and certificates | They are at risk only once a large quantum computer exists |
| 5 | No rank | Something must be found out first, or a draft algorithm should move to the final one |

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

- Read what the assistant proposes before you accept it. BlackScope does not check it.
- File names come from the scanned code, and somebody could write an instruction into a
  name. A brief marks names as data and leaves out unusual or very long ones. You find
  those by their ID in `crypto-report.json`. This lowers the risk. It cannot remove it.
- A brief contains paths of your project. Decide whether your assistant may see them.

## Track a fix

The [findings workflow](findings.md) records who confirmed a result, who fixed it and who
checked it. Create a findings record with your own
[permission file](findings.md#prepare-your-own-files), then import the results:

```sh
blackscope findings init --authorization permission.json
blackscope findings import FINDINGS_ID ~/.blackscope/ID/crypto-findings.json
blackscope findings list FINDINGS_ID
```

Every result starts as `external-report`. A person confirms or rejects it. The scan never
sets another state. After a change, scan again and import the new file. A result that is
gone is shown as not present in that file, never as fixed. Somebody else than the person
who confirmed or fixed it then closes it with new evidence, such as the output of the
test in `check`.

## What is not found

- Languages other than Python, JavaScript, TypeScript, Go and Java, and settings other
  than those of nginx, Apache, OpenSSL and OpenSSH.
- Folders of dependencies, generated and minified files, links, and files that are too
  large, damaged or unreadable. The report counts them under `skipped`. A skipped file was
  **not examined**.
- What a library, load balancer, cloud service or device does by itself. The default of a
  library depends on the installed version, which the code does not show.
- Algorithms chosen by a setting outside the code. They appear as `unknown`.
- Cryptography that somebody wrote without a known library.
- Whether an algorithm is used correctly: nonces, random numbers, key storage and
  certificate checks are not examined.

No result means that nothing known was seen in the files that were examined. It is not a
statement about the whole system.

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
| HPKE in encrypted JSON tokens | Draft, approved but not yet an RFC |
| Public TLS certificates (CA/Browser Forum 2.3.2) | Only RSA and ECDSA keys allowed |

NIST [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), final since October 2026, plans to
deprecate RSA, ECDSA, EdDSA, Diffie-Hellman and ECDH after 2030 and to disallow them after
2035 in NIST standards. The report also describes earlier dates for some systems of the
United States government. Whether any date applies to you is a question for your customers
and advisers.

**Why a hybrid first.** A hybrid joins a classical and a post-quantum key exchange and is
meant to hold as long as one of them holds. The post-quantum half is younger and less
tested. NIST allows both ways and expects hybrids to be a temporary step.
