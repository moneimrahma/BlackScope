# Architecture

The installed `blackscope` entry point calls `cli.main`. `workflow` coordinates
the following modules locally:

- `policy`: reject duplicate JSON keys, numbers, extra fields, non-boolean
  controls, expired or unapproved records and destinations outside exact scope.
- `storage`: check trusted home and per-ID directories (0700); stage and fsync
  private files (0600), then link exclusively. No user-selectable output path.
- `collection`: after a separate live grant and explicit confirmation, record
  an attempt, check the entire DNS answer set, pin one IPv4 peer, verify TLS
  and extract bounded metadata from one response. No raw data reaches reporting.
- `assessment`: project a snapshot into allowed facts and apply a fixed
  mapping. Each explicit `false` yields one observation per rule. A local
  assessment ID plus rule identifies it for approval. `finding_id` hashes
  the source, exact asset or resource and rule for comparison, not authorization.
  Nothing can transition to independently verified.
- `advisory`: validate a manual provider selection separately from reporting.
  `interpretation` projects one eligible observation and validates an advisory
  selection. Only explicit local consent enables `local_chat` (Unix socket).
  No response can modify a finding, draft, approval or collector setting.
- `findings_triage`: order items, compare pairs and check claims with fixed
  rules. `findings_advice` builds one bounded request and turns a valid answer
  into choices. `findings_suggest` prints both. None of them writes.
- `reporting`: render Markdown from the same record as private JSON. Generate
  the separate educational outline from a validated rule, not report text.
- `retention`: validate sealed records at their historical times for private
  inventory and confirmed deletion only. Retire the ID before unlinking.

New authorization envelopes add the assessment ID, input source, opening time
and a SHA-256 consistency seal. Legacy v0.1 envelopes remain offline only.
Live IDs derive from the unique grant reference, preventing local repeat
initialization while the directory exists. The timestamped live attempt
references the authorization; its digest and the exact resource are in evidence.
The normalized evidence records its SHA-256, asset, source, UTC assessment
time and supplied controls. A receipt holds the SHA-256 of the evidence file.
Review rechecks the current authorization, evidence time, identity, scope,
canonical encoding and both hashes. Approval regenerates the report, compares
the stored pair and checks the submitted JSON fingerprint and four attestations.
Approval records the time and report digest. A separate dated revocation marker
blocks further use but not housekeeping. These records are not a signed consent ledger.

CI and `scripts/` are development tools, not installed application code.
Only the explicit `collect` path invokes public network code. Only the
[isolated rehearsal](rehearsal.md) launches subprocesses: system OpenSSL
and a one-shot Python worker. No shell, plugin or model process is started.
