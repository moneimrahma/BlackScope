# Limitations

- Offline by default. [HTTPS mode](https.md) is opt-in and limited to a
  single approved public resource, TLS session and limited metadata checks.
  No discovery, scanning, redirect following, exploitation, full header
  evaluation, browser emulation or remote inference.
- [Local selection](prompt-injection-defenses.md#optional-local-selection)
  tests use a synthetic protocol fixture, not a verified LLM. The client
  cannot enforce service isolation, prevent forwarding or verify deletion.
- [Suggestions](findings.md#decide-what-to-look-at-next) sort by what sources
  reported. The one small local model tested did not beat the fixed rules at
  ordering or recognizing duplicates, and missed most unsupported claims.
- Withdrawal and expiry block use but not [private housekeeping](assessment-workflow.md#private-retention).
  Checks are not atomic with I/O. Use one writer. Deletion can be interrupted,
  retains the ID and does not erase backups or original inputs.
- One asset per snapshot. No raw responses, scoring, automatic validation of
  claims, historical database or automatic retests. [Imported findings](findings.md)
  are reviewed by people and are never tested by BlackScope.
  Comparisons use record times, not verified real-world observation times.
  A new marker may reflect a different cookie, response or operator judgment.
  Privacy notices, version minimization, retention and logout behavior are
  operator declarations only. Simple script and referrer policy markers do not
  establish effective browser behavior. No assessment guarantees security.
- Reports without a `schema` field, as written by the previous build, still verify
  against their evidence. Earlier formats, altered reports and reports from newer
  builds are refused and left unchanged. Keep the originals private; never delete
  records or repeat collection to bypass consent.
- [Recovery](cli.md#after-an-interruption) covers killed processes, not power
  loss or disk faults. A receipt it completes cannot show earlier changes.
- No automatic legal authorization, founder identity validation, revocation
  feed, independent confirmation of remediation or distribution channel.
  Attestations are recorded together at approval, not as a timeline.
- Private output is local plaintext. Review output includes an asset and ID;
  terminal capture, backups and screenshots are the operator's responsibility.
  Omission of free text cannot guarantee anonymity: even a generic topic can
  identify a company through context.
- Tested workflow targets Ubuntu 24.04 with Python 3.12 and OpenSSL 3.
  Synthetic TLS tests exercise the real client handshake over a local socket
  pair, not external DNS, public routing or real startup deployments. The
  [lab](rehearsal.md) additionally requires x86-64 Linux seccomp and memfd.
  Other platforms, shared
  systems and adversarial local users are outside the supported boundary.
- CI uses Ruff security rules, simple workflow checks, basic tracked-file
  secret patterns and direct PyPI metadata. [Gitleaks and zizmor](audits.md)
  are optional local checks, not CI gates. These are not comprehensive audits.
