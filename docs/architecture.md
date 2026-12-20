# Architecture

The installed `blackscope` entry point calls `cli.main`. `workflow` coordinates
the following modules in one local process:

- `policy`: reject duplicate JSON keys, numbers, extra fields, non-boolean
  controls, expired or unapproved records and destinations outside exact scope.
- `storage`: check trusted home and per-ID directories (0700); create immutable-by-
  convention files exclusively (0600). No user-selectable output path.
- `assessment`: project a snapshot into allowed facts and apply a fixed
  mapping. An explicit `false` yields one informational observation. A UUID
  plus the rule name identifies it. Nothing can transition to verified.
- `reporting`: render Markdown from the same record as private JSON. Generate
  the separate educational outline from a validated rule, not report text.

The stored authorization envelope adds the assessment ID and input source.
The normalized evidence records its SHA-256, asset, source, UTC assessment
time and supplied controls. A receipt holds the SHA-256 of the evidence file.
Review rechecks the current authorization, evidence time, identity, scope,
canonical encoding and both hashes. Approval regenerates the report, compares
the stored pair and checks the submitted JSON fingerprint and four attestations.

CI and `scripts/audit.py` are development tools, not installed application code.
The runtime has no network, subprocess, extension or model adapter.
