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
  your own records that this version cannot check, and `--unidentified` those in which
  no file holds the record ID.
- `findings suggest`: what to review next, likely repeats and unsupported claims, by fixed
  rules.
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

**Fixed since the first 0.3 development builds**

- Redaction reads the structure around a value instead of single patterns, and the guide
  lists the exact tested formats and their exceptions.
- Findings that one file lists apart are no longer suspected later. Results without a
  location are merged only when their messages and details agree. SARIF rules are read from
  extensions too.
- A shortened findings history is refused. If the disk fails just after a change was saved,
  the message says so. Exports no longer hold the hash of an imported file.
- An unfinished withdrawal blocks reviews and findings commands. `recover`, `delete`,
  `findings import` and `findings export` never remove or replace a file that names another
  record, also after a folder was renamed. A recovery that cannot finish names the way to
  delete.
- A stop signal no longer hangs the rehearsal while it waits for its application.
- A stop signal is remembered when Python loses its exception. The command then stops
  before its next request, step or save, and never reports plain success.
- `init` keeps a record once its permission is saved, even if `init` is then stopped, so a
  used attempt is never given back.
- Builds are identical across Python 3.12 to 3.15. The installer refuses a damaged install
  marker, the root user and a second run at the same time, and leaves files it did not
  create alone.
- The evaluation scorer notices 21 of 22 versions broken on purpose. The first scorer
  noticed 6. The published figures did not change.
