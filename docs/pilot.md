# Private pilot · one resource per decision

**Default: stop.** Do not perform real assessments in development. This
runbook is for a separately approved, restricted configuration review,
not penetration testing. Use the [lab](rehearsal.md) first. The CLI
cannot validate legal authority, operate a shared grant ledger or enforce
retention, revocation channels, independent human review or publication.

## Human gates before collection

- [ ] Verify the signer’s authority over the resource independently.
  Complete the [private authorization record](../templates/authorization.md).
  Identify the owner, one collector, another human reviewer and a monitored
  emergency channel. Resolve third-party and hosting restrictions first.
- [ ] Specify one exact public HTTPS hostname, port 443 and `/` **or**
  `/.well-known/security.txt`; permit DNS and one unauthenticated read-only
  attempt. Document exclusions, UTC window, budget and the
  [collector limits](https.md#limits-and-failures). No discovery, redirects,
  credentials, retries or extra paths. Stop if stricter terms cannot be met.
- [ ] Agree encrypted storage, trusted private terminal, permitted recipients,
  secure transfer, backup policy, retention deadline and deletion owner.
  Keep grants, identifiers, evidence, reports and consent out of Git, issue
  trackers, model inputs and sync folders.
- [ ] Use a dedicated, non-root OS account and private home per participant
  organization. Keep one authoritative store per engagement. Do not switch
  `$HOME` to reuse a grant. Use a unique private reference per attempt.
  Record the assigned collector, resource and reserved budget in a restricted
  register **before** collection. Do not share logins or initialize on
  another machine. Local duplicate prevention does not span installations.

## Operator steps

Prepare the minimized 0600 JSON outside Git per the
[HTTPS contract](https.md#separate-authorization). Use `private` unless
separate consent may be sought. In a fresh private shell for this engagement,
set `private_authorization` to its absolute path. Stop at any error.

```sh
umask 077
id=$(blackscope init --live-authorization "${private_authorization:?}") &&
blackscope validate "$id"
```

Check the local authorization against the signed original, trusted clock,
resource, exclusions, request register, independent egress restrictions and
withdrawal channel. Record the human go/no-go decision. Only on **go**:

```sh
blackscope collect "$id" --confirm-https
```

This consumes the attempt even if DNS or TLS fails. Log the UTC time,
outcome and deviations privately. On expiry, ambiguity, withdrawal, policy
failure, service impact or unexpected private data: stop, prevent retries,
notify the owner and follow the incident agreement. To block subsequent
operations use `blackscope revoke "$id"` in the authoritative store for
each affected ID. It cannot retract in-flight traffic or copies.

After successful collection only:

```sh
blackscope review "$id" &&
fingerprint=$(blackscope report "$id") &&
cat "$HOME/.blackscope/$id/report.md"
```

Record the ID and fingerprint privately. Give the named reviewer only the
agreed read-only materials over the approved channel. Reconcile authority,
scope, evidence references and hashes, unknowns, duplicates, applicability,
severity, alternative explanations and actionable fixes. A deterministic
review is not independent human verification. Use the
[private supplement](../templates/private-report.md) for the decision.
Notify only the verified recipient; record acknowledgment and action owner.

## Reassessment and disclosure

After changes, obtain a fresh written grant and repeat **all gates** with
a new reference and separate `later` and `later_sha` variables for the new
ID and report fingerprint. Keep the first pair. While both are valid:

```sh
blackscope compare "$id" "$later"
```

Require matching scope, owner, exclusions, source, activities and disclosure
terms. Unknown or changed coverage is not a fix. Confirm remediation
separately. Never extend expired grants or rewrite evidence for comparison.

**Publication remains denied by default.** Only after separate written
permission for the selected topic and comparison, actual notification,
acknowledgment, confirmed closure, review of both reports and explicit
approval to publish, set `rule` to the cleared false-to-true control:

```sh
blackscope approve "$id" --rule "${rule:?}" --report-sha256 "$fingerprint" \
  --after "$later" --after-sha256 "$later_sha" \
  --founder-notified --acknowledged --remediation-confirmed --publication-approved
```

This creates only a local `education.md`. Recheck redactions, context,
attribution and separate consent for the **exact final** script and visuals
before any distribution. Stop on withdrawal. Close the register, delete
records and backups on schedule and document disposition privately.
