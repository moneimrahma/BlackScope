# Private assessment workflow

This guide covers offline review with your own answers. For the one permitted request
see [HTTPS metadata](https.md). For findings from elsewhere see
[Findings](findings.md). Reports, comparison, sharing and deletion below apply to
offline and HTTPS records.

`blackscope status` shows where each record stands and the next step.

## Before you start

1. Agree scope, retention and sharing **privately** with the owner. Fill in the
   [authorization template](../templates/authorization.md).
2. Write the permission file like
   [the example](../examples/synthetic_demo/authorization.json):
   - times as `YYYY-MM-DDTHH:MM:SSZ`. The start is included, the expiry is not;
   - up to 32 exact lowercase host names, and up to 32 exclusions, which always win.
     No wildcards, addresses, ports or subdomains by implication;
   - `"activities": ["snapshot-review"]` and `"status": "approved"`;
   - `disclosure` is `private`, or `separate-approval` if a lesson may be shared later;
   - organization, owner and reference, up to 200 characters each.
3. Write one snapshot for one asset, as described [below](#snapshot-contract).

Both files must belong to you, have mode 0600, be no larger than 64 KiB and not be
links. Keep them outside Git. Never put secrets, raw headers or customer data in a
snapshot. If a condition of the owner does not fit the file, enforce it yourself or stop.

## Built-in example

This needs no input files. The record is marked as synthetic:

```sh
id=$(blackscope init --demo)
blackscope assess "$id"
fingerprint=$(blackscope report "$id")
cat "$HOME/.blackscope/$id/report.md"
```

It has three informational observations with low confidence. Read the report
before the next step. **Only for this example**, simulate that the founder was
told, answered, fixed the problem and agreed to share one lesson:

```sh
blackscope approve "$id" --rule hsts --report-sha256 "$fingerprint" \
  --founder-notified --acknowledged --remediation-confirmed --publication-approved
cat "$HOME/.blackscope/$id/education.md"
```

This writes a local draft and publishes nothing. In a real review, never confirm a
step that did not happen. Permission to review is not permission to publish.

## Try it with the fictional example

From the checkout:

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

This records four observations: `renewal_ready`, `hsts`, `same_site` and
`security_contact`. Each ID takes one snapshot, one report and at most one approved
draft. `redirect.json` and `injection.json` in the same folder are refused.

## Snapshot contract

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

## Read the result

Only `false` produces an observation. Gaps in `https`, `certificate_valid` and `secure`
are potential issues of low severity. The rest are hardening recommendations or
information. Confidence is low for your own answers and medium for one HTTPS response.
It says how direct the observation was, not how likely an attack is.

You decide what applies. Record human checks in the
[private supplement](../templates/private-report.md).

## Compare two snapshots

Continue the example:

```sh
sleep 1
install -m 600 "$example/positive.json" "$private/positive.json"
later=$(blackscope init --authorization "$private/scope.json")
blackscope assess "$later" --snapshot "$private/positive.json"
blackscope compare "$id" "$later"
later_sha=$(blackscope report "$later")
```

HSTS is now present. Controls left out of the second file are unknown, **not fixed**.
Both permissions must still stand and name the same organization, owner, assets,
exclusions, activity, sharing terms and target. The second record must be later. A change does not
prove a fix.

## Share one lesson

Only when the permission says `separate-approval`, and only after each step really happened:

1. Read `report.md`. Tell the founder privately and record the acknowledgment.
2. Have a person confirm the fix.
3. Get separate consent for this one topic.
4. Run `approve` with the fingerprint that `report` printed:

   ```console
   blackscope approve "$id" --rule hsts --report-sha256 "$sha" \
     --founder-notified --acknowledged --remediation-confirmed --publication-approved
   ```

To mention the improvement as well, get consent for both reports and add
`--after "$later" --after-sha256 "$later_sha"`. The control must have changed from
`false` to `true`.

This saves `approval.json` and a general draft, `education.md`. Nothing is published.
Check consent again before you share it, and stop if it is withdrawn. In demo and
rehearsal records the approval is marked `simulated`. In other records it states what
you said, not proof.

## Withdraw

`blackscope revoke "$id"` stops all further use of a record, for good. It deletes
nothing. A withdrawal cannot recall a request in progress, and a command that was already
saving may leave its file behind. Never restore a record folder to reuse a permission.

## Private retention

Deletion is by hand. The permission's expiry is the deadline: one day for demo and
rehearsal records. After expiry or withdrawal, only inspection and deletion still
work. If you agreed on an earlier date or a legal hold, track that yourself.
`init --demo --delete-by TIME` sets an earlier deadline for a demo.

1. Stop other commands, then inspect. The output lists file names, the deadline and
   an inventory fingerprint:

   ```sh
   blackscope retention "$id"
   ```

2. If you may discard **every** listed file, type both values yourself:

   ```console
   blackscope delete ID --confirm-delete ID --inventory-sha256 SHA256
   ```

   If anything changed since the inspection, this is refused. Inspect again.
3. The empty folder and a `.retired` marker stay, so the ID and an HTTPS permission
   cannot be reused. Leave them there.

Each record is deleted alone. Records from 0.1.0 and records that no longer pass their checks need
[`--unverified`](cli.md#deleting-a-record-that-cannot-be-checked). If a deletion is
interrupted, use [`recover`](cli.md#after-an-interruption). Never edit files to make a
check pass.

Unlinking is **not secure erasure**. Backups, snapshots, shell history, terminal
logs, exports and your input files need their own disposal.
