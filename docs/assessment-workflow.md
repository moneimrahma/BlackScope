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
   files up to 64 KiB. Do not use symlinks. Both files must be owned by you
   and mode 0600, even when supplying fictional inputs. The built-in demo
   takes no snapshot file.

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

## Repeatable example with operator inputs

The files in `examples/synthetic_demo/` are fictional. From the checkout:

```sh
example=examples/synthetic_demo
private=$(mktemp -d)
install -m 600 "$example/authorization.json" "$private/scope.json"
install -m 600 "$example/mixed.json" "$private/mixed.json"
id=$(blackscope init --authorization "$private/scope.json")
blackscope validate "$id"
blackscope assess "$id" --snapshot "$private/mixed.json"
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
| Browser | `hsts` effective transport policy, `csp` effective content policy, `csp_script_restricted` script sources and inline exceptions appropriately restricted, `frame_protection` embedding restricted, `referrer_policy` appropriate sharing policy |
| Session | `secure`, `http_only`, `same_site` appropriate for the session cookie in scope |
| Disclosure | `security_policy`, `disclosure_policy`, `security_contact` available publicly |
| Privacy | `privacy_notice` public notice describes data use; not a compliance judgment |
| Technology | `version_minimized` unnecessary public software version details omitted |
| Additional browser detail | `hsts_year`, `frame_restricted`, `opener_isolated`, `embedder_isolated`, `nosniff` |
| Additional session detail | `none_secure` Secure on SameSite=None cookies, `host_cookie_scope` correct host-prefix attributes, `session_revocation` sign-out invalidates sessions |
| Additional privacy and disclosure detail | `referrer_limited` full cross-origin URL restricted, `retention_documented`, `contact_current` unexpired security.txt |

Optional offline `declarations` is a list of unique supplied claims:
`all_cookies_secure`, `hsts_enforced`, `restricted_scripts`, `private_referrers`,
`logout_revokes_sessions`, `published_retention`, or `django` for explicitly
declared framework context. A claim can contextualize a negative control;
it cannot create a finding, prove a control works or authorize another action.
No scanner prose, versions or links are accepted.
`secure: true` with `none_secure: false` is contradictory and cannot be
assessed or compared. Omit uncertain controls instead.

These are separate operator judgments. Do not infer script restrictions from
CSP presence, renewal plans from validity, or cookie purpose from attributes.
HTTPS mode reports markers only; it flags a certificate expiring within 30 days
of capture for planning, not as a vulnerability. It does not collect new data.
These topics overlap with [OWASP ASVS](https://github.com/OWASP/ASVS) transport,
session and browser guidance; this is not an ASVS assessment or certification.

## Reading findings

The JSON `observations` map includes every supplied control. Only explicit gaps
produce findings. Informational observations cover public documentation,
contact, privacy and version disclosure. The remaining controls are hardening
recommendations except HTTPS availability, certificate validity and Secure
cookie gaps: those invite review as **potential** issues (low severity).
Confidence refers to the indicator (low for declarations, medium for a single
direct response), never likelihood of compromise. Reports sort low severity
before informational, prioritizing related context within a severity.
An independent deterministic gate checks proposal coverage, duplicates,
scope, evidence pointers, confidence, severity, report summary, verification and approved wording against
the same trusted rule catalog. It does not independently collect evidence.
The operator must decide
applicability. Independently verified findings and verified remediation require
separate human evidence; use the [supplement](../templates/private-report.md).

## Compare two snapshots

For the fictional example above, retain the first ID. From the checkout:

```sh
sleep 1
later=$(blackscope init --authorization "$private/scope.json")
install -m 600 "$example/positive.json" "$private/positive.json"
blackscope assess "$later" --snapshot "$private/positive.json"
blackscope compare "$id" "$later"
later_sha=$(blackscope report "$later")
```

The HSTS indicator is now present. Omitted controls are unknown, **not fixed**.
Both grants must still be active, with identical organization, owner, asset
list, exclusions, activities, disclosure terms, source and reviewed target
(including HTTPS path). Recording times must strictly increase, in UTC seconds.
Use only comparable observations and separately authorized follow-ups. The
private JSON comparison references both evidence hashes and stable finding IDs.
It tracks persistent gaps, new gaps, unchanged positive indicators and newly
present indicators; this does not prove remediation.

For an explicitly approved before/after draft, add `--after "$later"
--after-sha256 "$later_sha"` to approval of the **earlier** report. Review
both reports privately first and obtain consent covering both. The selected
rule must change from false to true. No follow-up data appears otherwise.

## Review and disclosure

Review `evidence.json`, `receipt.json`, `report.md` and `report.json` in the
private folder. `report` prints the SHA-256 of `report.json`. Retain that
fingerprint privately. Reports are point-in-time records, not updated on approval.
Notify the founder privately, record acknowledgment, independently check closure
and obtain separate consent for one topic. Preserve those records outside
BlackScope. Use the [approval command](#built-in-example) only with that rule and fingerprint.
`approval.json` records the operator's attestations; `education.md` contains
generic teaching points, no account details. Recheck consent and context before
manually sharing; stop on withdrawal. Nothing is uploaded.

New approval receipts include `source` and `simulated`. For `synthetic` (demo)
and `lab`, all attestations, including `publication_approved`, are simulated;
the closure status is `simulated-closure`. For `operator` and `https`, the
receipt records operator assertions, not independent proof. The mode, not
the hostname or sample content, determines this label. Earlier receipts are
unchanged; a missing simulation label does not establish real consent.

Exit 2 means denied; see [all exit codes](cli.md#output-and-exit-codes). Demo authorization lasts at most one day. Each ID supports one
assessment, one report pair and at most one approved draft. Files are staged
privately and linked without overwriting; on a handled second-write failure
the first file is removed. If a command was interrupted, run `blackscope status`
and follow [recovery](cli.md#after-an-interruption). Never manually repair evidence
or retry a live attempt. Start over only under valid new authority. Run
`blackscope revoke "$id"` to record withdrawal; this blocks further assessment
and disclosure but does not delete existing files. Never remove or restore an
assessment directory to reset a spent or revoked grant.

Use one writer at a time. BlackScope rechecks the original authorization and
withdrawal marker before each paired write and before returning review results
or report fingerprints. These checks are not atomic with writes, output or
checks of a second grant. Withdrawal cannot undo in-flight I/O. A completed
pair may remain even if the final check withholds the fingerprint.
For HTTPS and lab evidence the certificate must expire strictly after the
recording second; failure leaves the attempt consumed without an evidence pair.

## Private retention

Only sealed assessment records managed inside `~/.blackscope/<id>` qualify:
built-in demos, isolated rehearsals, operator snapshots and HTTPS records
(including a failed attempt without evidence). Original inputs are not
managed. Legacy records without a seal and opening time cannot be bound to
their original authorization window. They need the
[extra confirmation](cli.md#deleting-a-record-that-cannot-be-checked).

Each ID's sealed grant expiry is its default deletion deadline (one day for
demo and rehearsal). Agree retention before starting; if the agreement
requires earlier deletion, track that separately and act at the earlier time.
Stop if retention obligations conflict. The CLI cannot verify legal holds.
At `init --demo` you can shorten both with `--delete-by YYYY-MM-DDTHH:MM:SSZ`
(future UTC, no extension). Revocation makes deletion due immediately.
At or after expiry or revocation only housekeeping remains available, not
review, reporting or approval. There is no timer, automatic cleanup or reminder.
The operator must track deadlines and act; early deletion is allowed.

1. Stop other work on the store. In a private terminal run
   `blackscope retention "$id"`. Check the ID against your private records.
   The JSON lists the source, deadline, due and revoked flags, managed filenames and
   an inventory fingerprint, not file contents. Keep this output private.
2. If authorized to discard **all** listed records, including any local
   approval and draft, replace both placeholders manually:

   ```sh
   blackscope delete "$id" --confirm-delete REENTER_ID --inventory-sha256 REVIEWED_DIGEST
   ```

   The confirmation is an operator action, not proof of identity. Do not
   automate it. A changed inventory requires fresh inspection. Process each
   rehearsal ID separately; a reference to another assessment is never
   followed. Other drafts or approvals may still reference the deleted ID.
3. On success only the private ID directory and an empty `.retired` marker
   remain, including filesystem metadata such as timestamps. Keep both to
   prevent local ID reuse, including the deterministic HTTPS and lab grant
   IDs. The original offline workflow allows separate IDs for the same input;
   local retirement covers only the selected ID, not other assessments or
   an external authorization register. Never reuse withdrawn permission.
   Deletion is not transactional: after the marker is
   created, interruption may leave some or all records, blocked from use.
   After an interruption, `blackscope recover "$id"` shows the remaining files
   and removes them once you confirm. On denial, unknown entries, changed
   permissions or inconsistent records, do not assume cleanup, edit the evidence
   or remove the marker.
   Restrict access and arrange private operator review and disposition.

Unlinking is **not secure erasure**. Separately manage backups, snapshots,
open handles, shell history, terminal logs, exports, external consent records
and underlying storage under your retention agreement. Use encrypted storage
and document disposition privately. A copied or rolled-back store is not
protected by the local marker. See the [trust limits](threat-model.md).
