# Review findings that somebody else prepared

Use this when you already have security findings, from a manual review or a
scanner, and want one private place to check what supports them, remove
duplicates, track fixes and record who verified them. Everything is offline.
Import never discovers, tests, opens or contacts anything.

Sanitize the file yourself first. Import removes [listed secret
formats](#what-redaction-covers) as a safety net and flags some text that may still
hold a secret. It cannot tell you that a file is clean.

## Walk through the fictional example

From the checkout, with `blackscope` installed:

```sh
private=$(mktemp -d)
for name in permission.json review.json scan.sarif; do
  install -m 600 "examples/findings/$name" "$private/$name"
done
record=$(blackscope findings init --authorization "$private/permission.json")
blackscope findings import "$record" "$private/review.json"
blackscope findings import "$record" "$private/scan.sarif"
blackscope findings status "$record"
blackscope findings list "$record"
```

You now have four items, all `external-report`. The review listed one finding
twice, so it became one item with two occurrences. Two items name the same
category and component in different sources, so BlackScope asks you to decide.
Copy the two IDs from this list. `kept` is the one titled "Members can open
another member's booking":

```sh
blackscope findings duplicates "$record"
kept=F-REPLACE_ME
other=F-REPLACE_ME
blackscope findings duplicate "$record" "$other" --of "$kept" \
  --by "Ann Lee" --reason "Same missing owner check"
blackscope findings confirm "$record" "$kept" \
  --by "Ann Lee" --reason "Reproduced from the notes" --evidence evidence/ex-1-notes.txt
blackscope findings claim-fixed "$record" "$kept" \
  --by "Bo Kim" --reason "Owner check added"
blackscope findings close "$record" "$kept" \
  --by "Cy Fox" --reason "Retested with two members" --evidence retest/ex-1.txt
blackscope findings show "$record" "$kept"
blackscope findings export "$record"
```

`close` fails if you use Ann Lee or Bo Kim, or if you reuse evidence that is
already on the item. If the two suspected items were separate problems, use
`distinct` instead of `duplicate`.

Add `--json` to any command for machine-readable output. A refusal exits with
2, says on stderr why and what to do next, and changes nothing. There is one
exception: if the disk reports an error just after a change was saved, the message
says "The change was saved". Do not repeat that command.

## What each state means

| State | Meaning | Next |
| --- | --- | --- |
| `external-report` | The source says so. Nobody here has checked it | `confirm`, `reject`, `needs-evidence`, `duplicate` |
| `needs-evidence` | A reviewer could not decide yet | `confirm`, `reject`, `duplicate` |
| `confirmed` | A named reviewer confirmed it with evidence | `claim-fixed`, `duplicate` |
| `remediation-claimed` | A named person says it is fixed | `close` by somebody else, `reopen` |
| `closed` | Somebody typed another name and an evidence reference that was not on the item yet | `reopen` |
| `false-positive` | A named reviewer rejected it | `reopen` |
| `duplicate` | It repeats another item | `split` |

A confirmation cannot be taken back in this version, so check the item ID first.

A source can say that a finding is verified, fixed, suppressed or absent. That
is shown as a source claim and never changes the state. An item missing from a
later file is reported as not present in that file, never as fixed.

Names are what you typed. They are compared without regard to case or extra
spaces, but nobody is authenticated. An agreement on who reviews what is yours
to keep.

## Prepare your own files

The permission file must contain exactly the fields in
[the example](../examples/findings/permission.json), with the activity
`hold-imported-findings`. A snapshot or HTTPS permission does not cover this,
and this one permits no collection.

Input can be SARIF 2.1.0 or BlackScope findings JSON. The second is described by
[a JSON Schema](findings-import.schema.json) and
[an example](../examples/findings/review.json). If one finding is invalid nothing
is imported, and the message gives its position, such as `Finding 2` for the
second one.

| Limit | Value |
| --- | --- |
| One file | 5 MiB, 5,000 findings, 32 levels of nesting |
| One SARIF file | 32 runs. In each tool component, 5,000 rules |
| One finding | 50 evidence entries or locations, 50 fingerprints of each kind |
| Text | 20,000 characters for a description, remediation, message or help text, 2,000 for any other value |
| One import when stored | 48 MiB. Rule help is stored with every result, so a small file with long help and many results can pass this. It is refused as "too large to store" |
| One record | 64 imports, 20,000 occurrences, 5,000 changes, 128 MiB |
| Suspected pairs | 10,000 listed. `status` and `duplicates` say when there are more |

A file near 5 MiB that is built to be slow can keep an import busy for over a minute.
You can still `revoke` and `delete` while it is read. Two things have to wait:

- While a large import saves, or a large record is exported, the record is locked for
  about 3 to 4 seconds. If `revoke` is refused because the record is in use, repeat it.
- `recover` is refused while an import runs, also for another record.

From SARIF, BlackScope reads the tool name and version, rules, and each result's
rule, level, kind, message text, locations, fingerprints, suppressions and
baseline state. Other properties are counted as ignored. Remote URIs, embedded
file contents and external property files are never stored or opened. The rule ID
is used as the category.

Rules are read from the tool and its extensions. A result's rule ID decides, even
if its index points to another rule. If that rule is not listed, or several
different rules share its ID and no index picks one, BlackScope does not guess.
The result keeps its own rule ID as title and gets SARIF's default level,
`warning`, which is medium, unless it states a level or kind. Import counts these
results as `unresolved rules` under "Ignored input". A result that names no rule at
all is titled "(no rule given)" and is never merged with another.

Two results without a stored file location are the same only if everything else
in them is equal, including fields BlackScope does not store, such as a line in
a file named only by its position. A field BlackScope does not know counts too.

If a result names a file, a request or something else by its position in a list,
what the list holds there is compared, because the next scan can list something
else there. A position that leads to nothing equals no other, so such a result is
a new suspected item in every new file, unless it also gives the name.

If different rules share the rule ID and the result does not say which one it
means, all of them are compared, in any order.

Not compared, because they may change with every scan:

- `guid`, `correlationGuid`, `occurrenceCount`, `provenance`, `hostedViewerUri`,
  `workItemUris` and `rank` of a result, and every `properties` bag
- the `id` of a location, unless the message or another location refers to it
- the position of a rule, tool component or taxon in a list if it is also named

Level, kind, baseline state and suppressions are stored, and a difference in them
does not make a second item. Partial fingerprints are compared here, but no
command or export shows them.

An item ID is made from text that is shown, never from these other fields, so an
export cannot confirm a guess about them.

If anything else differs, the results stay two items. With the same rule,
component and message they are listed as suspected duplicates, with the reason
`same-message-without-location`. Two items that one file lists separately, with
nothing in that file to link them, are not suspected later.

## Decide what to look at next

```sh
blackscope findings suggest "$record" order
blackscope findings suggest "$record" duplicates
blackscope findings suggest "$record" claims
```

These use fixed rules, need no model and change nothing. Each prints the reason
and, where there is something to do, the command to run. Names and reasons are
left empty in it, and the command is refused until you fill them in.

- `order` lists items that wait for a review decision: highest reported
  severity first, then items reported again after closure, claimed fixes, new
  reports and items waiting for evidence, then those with usable evidence, then
  those with more sources. Confirmed items wait for a fix, so they are left out.
- `duplicates` calls a suspected pair a duplicate when both cite the same
  evidence, share a partial fingerprint, share most of the words of both texts, or one left
  the latest file when the other appeared. Otherwise it says undecided. It never
  says that two items are separate.
- `claims` lists items that claim to be verified, fixed or a false positive, or
  that report high or critical severity, and flags those without usable
  evidence. Nothing flagged does not mean the claim is true.

## What redaction covers

Redaction is a safety net, not a cleaner. Sanitize the file first. BlackScope removes
the formats below, marks some other text as doubtful, and cannot see the rest. No
import or export is known to be free of secrets.

Every string from the file, and every name, reason and reference you type, is
checked before it is written. Characters that control a terminal or draw nothing
are removed.

### Removed

A removed value becomes a marker such as `[redacted:assignment]`. Without a key word,
BlackScope removes private key blocks, JWTs, API keys with a known prefix, `Bearer` and
`Basic` values with a digit, credentials in URLs, email addresses, phone numbers and
payment card numbers.

Other values are found by the name beside them. A key word is `password`, `passphrase`,
`passcode`, `passwd`, `pwd`, `secret`, `token`, `credential`, `creds`, `psk`, or `key`
after `api`, `access`, `private`, `account`, `shared`, `master`, `storage`, `signing`,
`encryption`, `auth`, `service`, `session`, `client` or `subscription`. It can be part
of a longer name, such as `DB_PASSWORD_PROD`. `pass` counts in quotes, before `=`, or
near a user name. `Authorization` and `Cookie` count as headers.

These are the exact formats. Each line or group is a test, with `VALUE` replaced by
several kinds of secret.

Name and value together:

```text
password=VALUE

password: VALUE

Password (never expires): VALUE

Password for the staging admin account: VALUE

password -> VALUE

Password - VALUE

Password:: VALUE

API_KEY ?= VALUE

{"password": "VALUE"}

{\"password\":\"VALUE\"}

{&quot;password&quot;:&quot;VALUE&quot;}

{"user": "bob", "pass": "VALUE"}

https://a.example/login?token=VALUE&page=2

https://a.example/x;jsessionid=VALUE

Server=db;User Id=bob;Password=VALUE;Encrypt=true
```

Name and value in separate fields:

```text
- name: DB_PASSWORD
  value: VALUE

{"key": "token", "type": "string", "value": "VALUE"}

ParameterKey=DbPassword,ParameterValue=VALUE

Setting: api_key
Value: VALUE

variable "db_password" {
  default = "VALUE"
}

aws ssm put-parameter --name /prod/db/password --value VALUE
```

Tables and separated values, by column header or by the cell before:

```text
| User | Password |
| --- | --- |
| bob | VALUE |

| Setting | Value |
| --- | --- |
| API key | VALUE |

username,password,role
bob,VALUE,admin

USERNAME   PASSWORD
bob        VALUE
```

XML, property lists and HTML, by element, attribute or the element before:

```text
<password>VALUE</password>

<user name="bob" password="VALUE"/>

<property name="db.password" value="VALUE"/>

<string name="api_key">VALUE</string>

<key>APIToken</key><string>VALUE</string>

<tr><td>Password</td><td>VALUE</td></tr>

<tr><th>User</th><th>Password</th></tr><tr><td>bob</td><td>VALUE</td></tr>
```

Several values, or values on the next lines:

```text
password:
  VALUE

password: | # production
  VALUE

api_keys:
  - first1x
  - VALUE

## API key
VALUE

token = <<EOF
VALUE
EOF

password = """
VALUE
"""

password = "first1x" -> "VALUE"

tokens: ["first1x", "VALUE"]
```

Statements and code:

```text
ALTER USER bob WITH PASSWORD 'VALUE';

CREATE USER bob IDENTIFIED BY 'VALUE';

INSERT INTO users (name, password) VALUES ('bob', 'VALUE');

config.setPassword("VALUE");

os.getenv("DB_PASSWORD", "VALUE")

if (password == "VALUE")

ENV API_TOKEN VALUE

machine api.example login bob password VALUE

The password was set to VALUE

Invalid token 'VALUE' for user bob
```

Headers, to the end of the header:

```text
Authorization: Digest username="bob", response="VALUE"

Cookie: theme=dark; session=VALUE

curl -H "Authorization: Bearer VALUE" https://a.example
```

Command options:

```text
tool --db-password VALUE

curl -u "ci:VALUE" https://a.example

mysql -u root -pVALUE

sshpass -p VALUE ssh bob@host

docker login -u bob -p VALUE

redis-cli -a VALUE
```

When it is unclear where a value ends, the rest of the line is removed.

### Exceptions in these formats

Some values stay, because they read as ordinary text. **They are not flagged**, unless
the list says so:

- A file path such as `config/app.yml` or a phrase of common words such as `the access
  is open`, in most of the formats. A host name such as `db.example.com`, in some.
- A short number, a date, a network address, a version, or a common word or name, also
  with digits, such as `access`, `access-control`, `accessToken`, `server12` or
  `login2025`, in these formats:

```text
Password (never expires): VALUE

https://a.example/x;jsessionid=VALUE

<string name="api_key">VALUE</string>

<key>APIToken</key><string>VALUE</string>

<tr><td>Password</td><td>VALUE</td></tr>

## API key
VALUE

ENV API_TOKEN VALUE

machine api.example login bob password VALUE

The password was set to VALUE

Invalid token 'VALUE' for user bob

tool --db-password VALUE
```

- In tables, CSV and most of the formats just listed, also a web address, an address
  with a port, and a common word with digits and a sign, such as `access2024!`. A date
  with a time stays there too, and in some formats with separate fields or lists.
- A value that looks like a function call, such as `name(2024)`, in some formats,
  including `password=VALUE`.
- Placeholders and fixed words such as `null`, `disabled`, `****`, `$PASSWORD` or
  `<your password>`, in most of the formats.
- A key word, or a name that contains one, such as `secret` or `accessToken`, in most of
  the formats just listed, and in `WITH PASSWORD '...'` and `setPassword("...")`.
- A passphrase with spaces. All of it can stay on the line below a heading and after
  `ENV`, `machine` and "was set to". It can also all stay after `;jsessionid=` and
  `--db-password` when its first word is common. Everything after the first word can stay
  in URLs, command options and `IDENTIFIED BY '...'`.
- A value with `|`, in whole or in part, in tables, SQL, calls, command options, `ENV`,
  `machine`, "was set to" and "Invalid token".
- A value with `$`, `(`, `{` or `<`, sometimes, after `ENV`, `machine` and "was set to".
- The rest of a value after a quote, `&`, `;`, `,`, `#`, `<` or a bracket inside it, where
  that sign can end a value. This rest is often flagged, not always.

Of 59,000 random values of 12 or 16 letters and digits, 2 stayed in one run and 3 in
another. The tests allow 1 in 1,000. Values with signs such as `.`, `=`, `#` or `$` stay
whole more often: up to about 13% after `ENV`, `machine` and "was set to", up to 11%
after `;jsessionid=`, and up to about 2% in other formats. Part of such a value stayed in
up to 12% of cases in a URL such as `?token=VALUE`, where `&` and `#` end the value.

### Only flagged

An item gets the check `possible-secret` when its stored text still has a long value
that looks random, or an unexplained value just after a key word or a word such as PIN,
seed or session id. The check changes no state. The number of these items and their IDs
appear after an import, in `status` and `show`, and at the top of every export. These
are left in place and flagged:

```text
We could sign in with Kp4vTelegraph8Rz on the first try.

Recovery code: Kp4vTelegraph8Rz

5f4dcc3b5aa765d61d8327deb882cf99:Kp4vTelegraph8Rz

https://a.example/reset/Kp4vTelegraph8Rz

INSERT INTO api_keys VALUES ('bob', 'Kp4vTelegraph8Rz');

jwt.sign(payload, 'Kp4vTelegraph8Rz')
```

The flag misses values too. With no key word beside them, 38% of random values of 16
letters and digits were not flagged, 17% of 20 and 3% of 32. With signs such as `!` or
`#` among 16 characters it was 72%.

Read such an item. If it does hold a secret, start a new record without it: clean the
source file, or leave it out of what you type. Then `revoke` and `delete` the old one.
Its history keeps the text, so importing again into it is not enough.

### Neither removed nor flagged

Secrets in this list stay without a flag, unless the value looks random. Of random values of 16 letters
and digits, about 60% were flagged in the login pairs, plain arguments, abbreviations and
other languages below.

- A short or word-like secret without a key word beside it:

```text
We could sign in with marblefence on the first try.

vault_db_admin: marblefence

echo marblefence | gcloud secrets create api-token
```

- A user name and password written as a pair, or passed as two plain arguments in code,
  without a word such as password beside them.
- Rows of a database dump that do not name their columns.
- A value after an abbreviation of password that is not among the key words above.
- A passphrase of plain words that reads like a sentence about security.
- Encoded or split secrets, and values after labels in languages other than English.
- Personal names, postal addresses and confidential facts.
- Phone numbers in local formats without a label.
- Fingerprints from SARIF, commit IDs, UUIDs and labeled digests. They look random by
  nature, so they are not checked.

### Ordinary text

Sentences such as "Token: the session token is not rotated after login", routes, file
names with line numbers, CWE and RFC numbers and algorithm names normally stay. Some
ordinary text is still removed, most often one unfamiliar word directly after a key word.

From SARIF, only file paths that stay on the reporting machine are kept. Any
other address, such as a web, network share or `javascript:` address, is left out
and counted. Addresses written inside a message stay there as plain text.

Two values that look equal only because both were redacted are never merged.

## Records, exports and deletion

Each change is one numbered file in `~/.blackscope/RECORD/`. It is saved whole or
not at all, also when a command covers many items. After an interruption, run
`status` and repeat the command if the change is missing.

Each change carries the hash of the one before it, and `findings-head.json` holds
the number of changes and the last hash, or the one before if the last command
was interrupted. An edited, missing or reordered file blocks further use, also
when the newest changes or the head file were removed. One case is not noticed:
the last change is lost after an interruption, before another change was made.

This only compares the files with each other. If someone replaces every file consistently, for example
with an older complete copy of the record, BlackScope cannot detect it. Keep an
export elsewhere if you need to notice that.

`export` writes `findings.json`, `findings.md` and `findings.sarif` in the same
folder, replacing earlier copies. They stay private: the permission does not
cover publication. No export includes the SHA-256 of an imported file, because it
could confirm a guess about a value that was redacted. The private record keeps it
to recognize a file imported twice.

The exports hold the record ID, the names of your reviewers and their reasons. What
you type after `--by` or `--reason` can also stay in your shell history.

`blackscope revoke` stops all use, including export. If it is refused because another
command is saving, the record is not withdrawn yet: repeat it. `blackscope retention` and
`blackscope delete` then work [as for other records](assessment-workflow.md#private-retention)
and remove the exports in the folder too. Your original input files and any copies
you made are yours to remove.
