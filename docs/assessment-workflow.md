# Private assessment workflow

These input instructions are for offline mode. See [single-resource HTTPS](https.md)
for its separate consent and response limits. Reporting and disclosure are shared.

1. Agree scope, evidence retention and disclosure conditions **privately**.
   Complete the [authorization template](../templates/authorization.md). Store
   inputs outside Git, under a trusted account on a local filesystem. Never put
   secrets, raw headers or customer records into a snapshot.
2. Prepare an authorization file following the synthetic example. Use UTC
   `YYYY-MM-DDTHH:MM:SSZ`, inclusive start, exclusive expiry. Use 1–32 exact
   lowercase ASCII DNS names, up to 32 exact exclusions (which always win),
   `["snapshot-review"]`, `approved` and either `private` or `separate-approval`.
   At least one asset must remain after exclusions. Organization, owner and
   reference must each contain nonblank printable text, at most 200 characters
   including spaces. No wildcards, URLs, IPs, ports or inherited subdomains. Conditions not
   expressible here must be enforced by the operator; stop if unsure.
3. Prepare one snapshot. Both files must be regular, single-link UTF-8 JSON
   files up to 64 KiB. Do not use symlinks. The authorization file must be
   owned by you and mode 0600. Use the same protection for private snapshots.

## Repeatable example with operator inputs

The files in `examples/synthetic_demo/` are fictional. From the checkout:

```sh
example=examples/synthetic_demo
private=$(mktemp -d)
install -m 600 "$example/authorization.json" "$private/scope.json"
id=$(blackscope init --authorization "$private/scope.json")
blackscope validate "$id"
blackscope assess "$id" --snapshot "$example/mixed.json"
blackscope review "$id"
blackscope report "$id"
```

`mixed.json` yields four observations: `renewal_ready`, `hsts`, `same_site`,
`security_contact`. In a fresh assessment `positive.json` yields zero from
three supplied controls. `redirect.json` and `injection.json` are rejected.
Even the operator path with these examples is **only an exercise**.

### Snapshot contract

```json
{"asset":"workshop.example","controls":{"https":true,"csp":false}}
```

Use `true` for an observed control meeting your baseline, `false` for an
observed gap, and **omit** unknown or inapplicable values. Supply at least one.
Only these names are accepted:

| Family | Operator-assessed controls |
| --- | --- |
| Transport | `https` available, `tls_modern` meets your TLS baseline, `certificate_valid` valid, `renewal_ready` expiry monitoring and renewal prepared |
| Browser | `hsts` effective transport policy, `csp` effective content policy, `frame_protection` embedding restricted, `referrer_policy` appropriate sharing policy |
| Session | `secure`, `http_only`, `same_site` appropriate for the session cookie in scope |
| Disclosure | `security_policy`, `disclosure_policy`, `security_contact` available publicly |

The names describe judgments already made by the operator. BlackScope does not
parse header values, calculate expiry or decide whether a baseline is correct.
These topics overlap with [OWASP ASVS](https://github.com/OWASP/ASVS) transport,
session and browser guidance; this is not an ASVS assessment or certification.

## Review and disclosure

Review `evidence.json`, `receipt.json`, `report.md` and `report.json` in the
private folder. `report` prints the SHA-256 of `report.json`. Retain that
fingerprint privately. Reports are point-in-time records, not updated on approval.
Notify the founder privately, record acknowledgment, independently check closure
and obtain separate consent for one topic. Preserve those records outside
BlackScope. Use the README approval command only with that rule and fingerprint.
`approval.json` records the operator's attestations; `education.md` contains
generic teaching points, no account details. Recheck consent and context before
manually sharing; stop on withdrawal. Nothing is uploaded.

Exit 2 means denied. Demo authorization lasts one day. Each ID supports one
assessment, one report pair and at most one approved draft. Files are staged
privately and linked without overwriting; on a handled second-write failure
the first file is removed. Retry an offline step only if its outputs are absent.
A hard crash can still leave incomplete data. Never manually repair evidence
or retry a live attempt. Start over only under valid new authority. Run
`blackscope revoke "$id"` to record withdrawal; this blocks further operations
but does not delete existing files. Delete private files and backups according
to the agreed retention policy.
