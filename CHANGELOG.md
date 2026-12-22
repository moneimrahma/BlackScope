# Changelog

## Unreleased · review candidate

- File-based snapshots now require owner-only mode 0600. Authorization
  checks cover paired writes, review and explanation. New receipts distinguish
  simulated consent from operator attestations.
- Inspect and manually delete a sealed inventory even after withdrawal or
  expiry. Keep the retired ID. Deletion is neither atomic nor secure erasure.
- Optional local advice sends one eligible observation and fixed choices to
  a separately trusted Unix socket only with explicit confirmation. No model
  is supplied. No change to public HTTPS collection or publication authority.
- Import sanitized SARIF or BlackScope findings into a private record, review
  evidence and duplicates, track remediation claims and independent closure, and
  export JSON, Markdown and SARIF. See [the workflow](docs/findings.md).
- `blackscope findings suggest` orders open items, compares suspected duplicates
  and flags unsupported claims with fixed rules. A model you run can add
  unverified choices beside them. It cannot change a record, and the one small
  model tested did not beat the fixed rules at ordering or finding duplicates.
- Added confined fictional member-session tests, offline export checks and
  allowlisted package builds. No external assessment or LLM validation.
