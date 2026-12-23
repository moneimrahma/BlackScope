# Review a security configuration

You have written permission to look at one web address, and want a private report on settings such as
HTTPS, browser headers and cookies. There are two ways to record them, each with its own permission:

- [Offline](#offline-with-your-own-answers): you write down what you know. No network.
- [One HTTPS request](#one-https-request): BlackScope reads one public page of the owner, once.

On Linux with x86-64 you can see the result first: run `blackscope rehearse`. It reviews [a fictional
application](architecture.md#the-rehearsal) twice, before and after a fix, without a network.
`blackscope status` shows where each record stands and the next step.

## Before you start

1. Agree scope, retention and sharing **privately** with the owner. Fill in the
   [authorization template](../templates/authorization.md). BlackScope cannot check who gave permission.
2. Write the permission file like [the example](../examples/synthetic_demo/authorization.json):
   - times as `YYYY-MM-DDTHH:MM:SSZ`. The start is included, the expiry is not;
   - up to 32 exact lowercase host names, and up to 32 exclusions, which always win. No wildcards,
     addresses, ports or subdomains by implication;
   - `"activities": ["snapshot-review"]` and `"status": "approved"`;
   - `disclosure` is `private`, or `separate-approval` if a lesson may be shared later;
   - organization, owner and reference, up to 200 characters each.

Input files must belong to you, have mode 0600, be no larger than 64 KiB and not be links. Keep them
outside Git. Never put secrets, raw headers or customer data in them. If a condition of the owner does
not fit the file, enforce it yourself or stop.

## Offline, with your own answers

A snapshot names one asset and one or more settings:

```json
{"asset":"workshop.example","controls":{"https":true,"csp":false}}
```

`true` means the control meets your baseline, `false` means you saw a gap. **Leave out**
what you do not know. Give at least one. Only these names are accepted:

| Family | Controls |
| --- | --- |
| Transport | `https` available, `tls_modern` meets your baseline, `certificate_valid`, `renewal_ready` renewal and expiry alerts prepared |
| Browser | `hsts`, `hsts_year` at least one year, `csp`, `csp_script_restricted`, `frame_protection`, `frame_restricted`, `referrer_policy`, `referrer_limited` full address not sent to other sites, `opener_isolated`, `embedder_isolated`, `nosniff` |
| Session | `secure`, `http_only`, `same_site`, `none_secure` Secure on SameSite=None cookies, `host_cookie_scope` correct `__Host-` cookies, `session_revocation` sign-out ends the session |
| Disclosure | `security_policy`, `disclosure_policy`, `security_contact`, `contact_current` security.txt not expired |
| Privacy and technology | `privacy_notice`, `retention_documented`, `version_minimized` exact versions not shown |

Judge each one separately. A policy that exists may not restrict scripts, and a valid
certificate does not mean that renewal is ready. `secure: true` with
`none_secure: false` contradicts itself and is refused.

An optional list `declarations` adds context to a gap: `all_cookies_secure`,
`hsts_enforced`, `restricted_scripts`, `private_referrers`, `logout_revokes_sessions`,
`published_retention`, `django`. A declaration never creates an observation or proves
that a control works. Any other field is refused.

Try it from the checkout with fictional files:

```sh
example=examples/synthetic_demo
private=$(mktemp -d)
install -m 600 "$example/authorization.json" "$private/scope.json"
install -m 600 "$example/mixed.json" "$private/mixed.json"
id=$(blackscope init --authorization "$private/scope.json")
blackscope assess "$id" --snapshot "$private/mixed.json"
blackscope review "$id"
sha=$(blackscope report "$id")
```

This records four observations: `renewal_ready`, `hsts`, `same_site` and `security_contact`. Each ID takes
one snapshot, one report and at most one approved draft. `redirect.json` and `injection.json` in the same
folder are refused. `blackscope init --demo` starts a record that needs no files at all.

## One HTTPS request

This works only on Linux with x86-64. Use it only with explicit written permission of the owner for **one** normal
GET without a sign-in to one exact public address. Never use the offline sample permission for it. Never try it on real targets
during development.

Use the same permission file with these changes:

- `reference`: a new private reference for each address. Never reuse one.
- `assets`: exactly one lowercase DNS name.
- `activities`: exactly `["public-https-metadata"]`.
- `resource`: exactly `https://<asset>/` **or** `https://<asset>/.well-known/security.txt`. No port, query,
  other path or credentials.

```sh
id=$(blackscope init --live-authorization "$private_authorization")
blackscope validate "$id"
```

`validate` checks the local record only. Only `blackscope collect "$id" --confirm-https` sends the request.
**The attempt is spent before the name is looked up, also if it fails.** Do not try again with a new
reference unless the owner has given new permission. Stop at once if permission is withdrawn. `review` and
`report` then work as above.

| Address | What is stored | What it does not show |
| --- | --- | --- |
| Both | Verified TLS and HTTP 200, TLS 1.2 or 1.3, end date of the certificate | Other protocols, renewal, revocation |
| `/` | Whether HSTS, CSP, Referrer-Policy and a framing rule are there, a few details of them, `nosniff`, and Secure, HttpOnly and SameSite across all cookies | Whether a policy works, what a cookie is for, other pages |
| `/.well-known/security.txt` | Whether there is a `Contact:` with `mailto:` or an HTTPS address, a `Policy:` with an HTTPS address, and an `Expires` that is not over. Other forms, such as a phone number, count as missing | Whether the contact works or the file follows its standard |

Headers, cookie names and values, page text, network addresses and contact addresses are never saved. No
link is opened. Several CSP headers, or a CSP with nonces, leave the detail unknown. If the page sets no cookie, the
cookie settings stay unknown. A certificate that
ends within seven days is marked urgent. That does not mean that its renewal failed.

Limits, all of which refuse the request or its answer:

- One DNS look-up. If any address in the answer is not public, all of it is refused. The connection goes to
  one checked IPv4 address, on port 443, with TLS 1.2 or newer and the certificate list of the system.
- No proxy, sign-in, cookies, redirects, second try or fallback to HTTP.
- Ten seconds for the network. A name look-up by the system can run longer. HTTP/1.0 or 1.1 with status 200, up to
  100 headers and 16 KiB. `security.txt` must be plain text of at most 32 KiB.
- Also refused: a host without IPv4, a page that declares more than 1 MiB, and a `security.txt` that is compressed,
  chunked, not UTF-8 or has no stated length.
- A failure gives **no result**. It is not a finding. This is not a firewall: protect the resolver, the
  certificate list and the network yourself.

### Checklist for a real request

**Default: stop.** The command cannot check authority, share a register of permissions or replace a human
review.

- [ ] The authority of the signer is verified independently. Owner, one collector, another human reviewer and a
  watched emergency channel are named. Restrictions of hosts and third parties are settled.
- [ ] One exact address, the UTC window, exclusions, DNS and one attempt are agreed in writing. If stricter terms
  cannot be met, stop.
- [ ] Encrypted storage, recipients, transfer, backups, the deadline and who deletes are agreed. Permission,
  evidence and reports stay out of Git, issues, model inputs and synced folders.
- [ ] A separate account without root access and one home folder for each organization. Do not switch `$HOME` or
  computers to use a permission again: another installation does not know that it was used.
- [ ] Collector, address and the one attempt are written in a private register **before** the request. Nobody shares a
  login.
- [ ] A named person compared the record with the signed original and decided to go.

Write down the time, the outcome and deviations privately. On doubt, expiry, withdrawal, trouble for the
service or unexpected private data: stop, prevent another try, tell the owner and run `revoke` for each ID.
Give the report only to the verified recipient, after another person has checked scope, evidence, severity and
other explanations, with the [private supplement](../templates/private-report.md).

## Read the result

A setting that is `false` gives an observation. One without a value is unknown, not a pass. Gaps in `https`,
`certificate_valid` and `secure` are potential issues of low severity. The rest are hardening
recommendations or information. Confidence is low for your own answers and medium for one HTTPS response. It
says how direct the observation was, not how likely an attack is. You decide what applies.

### An explanation from outside

`blackscope explain ID --provider exchange --rule hsts` prints one small question for a gap. Somebody or
something else can answer it with a choice between fixed explanations, which you pass in with
`--response FILE`. `--provider local --confirm-local` asks a model service on your own computer instead.
**Leave this off unless you have reviewed that service and may tell it about the gap.** BlackScope does not
install, check or confine it. No text of the answer is shown, and nothing in the record changes. The exact
formats are in [Architecture](architecture.md#optional-advice).

## Compare two records

Continue the offline example:

```sh
sleep 1
install -m 600 "$example/positive.json" "$private/positive.json"
later=$(blackscope init --authorization "$private/scope.json")
blackscope assess "$later" --snapshot "$private/positive.json"
blackscope compare "$id" "$later"
later_sha=$(blackscope report "$later")
```

HSTS is now present. Settings left out of the second file are unknown, **not fixed**. Both permissions must
still stand and name the same organization, owner, assets, exclusions, activity, sharing terms and target. The second
record must be later. A second HTTPS request needs a new written permission, a new reference and the whole checklist
again. **Never extend an expired permission or change evidence to make a comparison work.** A change does not prove a
fix.

## Share one lesson

Permission to review is not permission to publish. Do this only when the permission says
`separate-approval`, and only after each step really happened:

1. Read `report.md`. Tell the owner privately and record the acknowledgment.
2. Have a person confirm the fix.
3. Get separate consent for this one topic.
4. Run `approve` with the fingerprint that `report` printed:

   ```console
   blackscope approve "$id" --rule hsts --report-sha256 "$sha" \
     --founder-notified --acknowledged --remediation-confirmed --publication-approved
   ```

To mention the improvement as well, get consent for both reports and add
`--after "$later" --after-sha256 "$later_sha"`. The setting must have changed from `false` to `true`.

This saves a general draft, `education.md`, and publishes nothing. Before you share it, check consent again,
also for the exact final text and pictures, and that nothing in them points to the owner. Stop if consent is
withdrawn. In demo and rehearsal records the
approval is marked `simulated`. In others it states what you said, not proof.

## Withdraw and delete

`blackscope revoke "$id"` stops all further use of a record, for good. It deletes nothing. It cannot recall a
request in progress, and a command that was already saving may leave its file behind. Never restore a record
folder to reuse a permission.

### Private retention

This holds for every kind of record. Deletion is by hand. The expiry of the permission is the deadline: one
day for demo and rehearsal records. After it, only inspection and deletion still work. If you agreed on an
earlier date or a legal hold, track that yourself.

1. Stop other commands, then inspect. The output lists file names, the deadline and a fingerprint:

   ```sh
   blackscope retention "$id"
   ```

2. If you may discard **every** listed file, type both values yourself:

   ```console
   blackscope delete ID --confirm-delete ID --inventory-sha256 SHA256
   ```

   If anything changed since the inspection, this is refused. Inspect again.
3. The empty folder and a `.retired` marker stay, so that the ID and an HTTPS permission cannot be used again.
   Leave them there.

Each record is deleted alone. Records from 0.1.0 and records that no longer pass their checks need
[`--unverified`](cli.md#deleting-a-record-that-cannot-be-checked). If a deletion is interrupted, use
[`recover`](cli.md#after-an-interruption). Never edit files to make a check pass.

Deleting is **not secure erasure**. Backups, snapshots, shell history, terminal logs, exports and your input
files need their own disposal.
