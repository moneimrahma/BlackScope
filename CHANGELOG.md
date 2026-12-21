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
- Added confined fictional member-session tests, offline export checks and
  allowlisted package builds. No external assessment or LLM validation.
