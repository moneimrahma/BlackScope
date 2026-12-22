# Changelog

## Unreleased · 0.3.0.dev0

No version has been released. The [capability matrix](docs/capabilities.md) compares
this with 0.2.0.dev0 (`5dd6e10`).

**Added**

- [Findings from elsewhere](docs/findings.md): import SARIF or JSON, remove
  listed secret formats, flag text that may still hold a secret, find
  duplicates, record decisions, fixes and closure by another reviewer, and export.
  Findings records made by earlier development builds that hold no import are refused.
  Delete them and start again.
- [`status`, `recover` and `doctor`](docs/cli.md), `status` and `doctor` with `--json`.
- `retention` and `delete`, also after permission ended. `--unverified` covers
  your own records that this version cannot check.
- `findings suggest`: what to review next, likely repeats and unsupported claims, by fixed
  rules. An experimental, off by default option adds a local model's unverified choices. It
  has not been shown to help.
- `explain --provider local`: an optional choice by a local service you run. Sends one
  observation, only with `--confirm-local`, and says whether it was sent. No model is
  included.
- Reports start with what matters, the first action and what was not checked. Each
  finding says when it may not apply and how to check a change.
- [Installer](docs/install.md) with upgrade, rollback, offline use and removal;
  identical builds from one commit; dependency inventory; upgrade and advisory checks.
- [Findings evaluation](docs/evaluation.md) with labels frozen before scoring.
- Issue templates. CI on Python 3.12 to 3.15 and on OpenSSL 3.5.

**Changed**

- Snapshot files must belong to you and have mode 0600.
- `report.json` has `"schema": "blackscope-report/2"`. Reports from 0.2.0 still work and
  are not rewritten. 0.2.0 cannot approve or delete a record with a new report.
- Refusals still exit with 2 and start with `Denied:`. More lines may follow. Faults and
  lost output exit with 3, Ctrl-C with 130.
- Permission is checked again before each save and before output.
- Approvals of demo and rehearsal records are labeled as simulated.

**Fixed**

- The rehearsal application ends its TLS session properly, which OpenSSL 3.5 needs.
- A stop signal is remembered when Python loses its exception. The command then stops
  before its next request, step or save, and never reports plain success.
