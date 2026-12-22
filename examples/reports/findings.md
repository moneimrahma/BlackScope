# BlackScope · Private review of imported findings

Organization: Workshop Example

Record 00000000000000000000000000000001, generated 2026-01-05T09:16:00Z. Delete by 2035-01-01T00:00:00Z.

## Start here

**First action:** Get evidence for "Sign-in form accepts unlimited attempts" (F-d22e496b944badec). Its source rates it critical but supplied no usable evidence.

**Still open:** 2 items. **Unknown:** BlackScope has not tested any of these.

## Summary

| Kind | Items |
| --- | --- |
| External reports awaiting review | 1 |
| Needs evidence | 1 |
| Confirmed by a named reviewer | 0 |
| Fixes claimed, waiting for a second person | 0 |
| Closed after review under a second name | 1 |
| Rejected as false positive | 0 |
| Marked as duplicates | 1 |

Names were typed, not verified. One person can use two names.

Claims made by the sources themselves (never treated as verified): fixed 1, suppressed 1, verified 1.

## Missing information

- the source gave no evidence: 1
- the source claims a result without evidence: 1
- rated high or critical without evidence: 1

## Suspected duplicates awaiting a decision

None.

## External reports awaiting review

### F-c463e43aeb5c03be: Debug mode is on

- State: external-report
- Severity reported by source: low
- Category: debug-enabled
- Component: settings/sample.py
- Location: settings/sample.py:7
- Reported by: Example Analyzer, 1 time
- Source claims, not verified: suppressed
- Missing information: no gaps in the listed references (BlackScope did not open them)

Description from the source:

> Debug mode is enabled in the sample settings.

Evidence listed by the source:

- settings/sample.py:7 (location)

History:

- 2026-01-05T09:06:00Z import: external-report


## Needs evidence

### F-d22e496b944badec: Sign-in form accepts unlimited attempts

- State: needs-evidence
- Severity reported by source: critical
- Category: Rate Limiting
- Component: src/signin.py
- Reported by: Example Manual Review, 1 time
- Source claims, not verified: fixed
- Missing information: the source gave no evidence, the source claims a result without evidence, rated high or critical without evidence

Description from the source:

> No limit was described. Contact \[redacted:email\] for the notes.

Suggested fix from the source:

> Add a per-account limit and an alert.

History:

- 2026-01-05T09:05:00Z import: external-report
- 2026-01-05T09:12:00Z needs-evidence by Ann Lee: needs-evidence
  Reason: Rated critical without any evidence


## Closed after review under a second name

### F-521565ee1114b0a3: Members can open another member's booking

- State: closed
- Severity reported by source: high, medium
- Category: Access Control
- Component: src/bookings.py
- Reported by: Example Manual Review, 2 times
- Source claims, not verified: verified
- Missing information: no gaps in the listed references (BlackScope did not open them)
- Conflicts between reports: severity, source-claims

Description from the source:

> The booking page does not check who owns the booking.
> Seen in the fictional Paper Workshop application.

Suggested fix from the source:

> Compare the booking owner with the signed-in member.

Evidence listed by the source:

- evidence/ex-1-notes.txt (document, SHA-256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08)

History:

- 2026-01-05T09:05:00Z import: external-report
- 2026-01-05T09:11:00Z confirm by Ann Lee: confirmed
  Reason: Reproduced from the notes
  Evidence: evidence/ex-1-notes.txt
- 2026-01-05T09:13:00Z claim-fixed by Bo Kim: remediation-claimed
  Reason: Owner check added
- 2026-01-05T09:15:00Z close by Cy Fox: closed
  Reason: Retested with two members
  Evidence: retest/ex-1.txt


## Marked as duplicates

### F-8491638d78d46a3c: Missing owner check

- State: duplicate of F-521565ee1114b0a3
- Severity reported by source: high
- Category: access-control
- Component: src/bookings.py
- Location: src/bookings.py:42:5
- Reported by: Example Analyzer, 1 time
- Source claims, not verified: none
- Missing information: no gaps in the listed references (BlackScope did not open them)

Description from the source:

> Record returned without an owner check.

Suggested fix from the source:

> Check the owner before returning a record.

Evidence listed by the source:

- src/bookings.py:42:5 (location)

History:

- 2026-01-05T09:06:00Z import: external-report
- 2026-01-05T09:10:00Z duplicate by Ann Lee: duplicate
  Reason: Same missing owner check


## Limits

- Imported findings are reports from their source. BlackScope did not discover, test or reproduce them.
- BlackScope records evidence references as typed. It does not open them or check that they exist.
- Reviewer names are local attestations, not authenticated identities.
- Closure records a decision under a second name. It does not prove that a fix works or that two people were involved.
- An item missing from a later file is not present in that file. It is not fixed.
- The history detects accidental or partial changes. It is not tamper proof.
- Redaction removes only the secret formats that docs/findings.md lists. It does not recognize personal names, postal addresses, confidential facts or encoded secrets. Other secrets can remain, also in items that are not marked.
