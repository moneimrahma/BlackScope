# v0.1 limitations

- Offline review only. No discovery, network requests, redirects, TLS or
  certificate verification, cookie parsing, scanning, exploits or AI calls.
- One asset per snapshot. No raw responses, scoring, automatic validation of
  claims, false-positive adjudication, SARIF, historical database or retests.
- No automatic legal authorization, founder identity validation, revocation
  feed, independent confirmation of remediation or distribution channel.
  Attestations are recorded together at approval, not as a timeline.
- Private output is local plaintext. Review output includes an asset and ID;
  terminal capture, backups and screenshots are the operator's responsibility.
  Omission of free text cannot guarantee anonymity: even a generic topic can
  identify a company through context.
- Tested workflow targets Linux with Python 3.12. Other platforms, shared
  systems and adversarial local users are outside the supported boundary.
- CI uses Ruff security rules, simple workflow checks, basic tracked-file
  secret patterns and direct PyPI metadata. These are not comprehensive audits.
