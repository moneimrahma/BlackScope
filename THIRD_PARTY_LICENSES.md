# Third-party inventory

The application uses Python 3.12+ standard library APIs only. No third-party
packages, binaries, actions or reference-project code ship with the application.
Python itself is separately installed ([CPython](https://github.com/python/cpython),
PSF License Agreement and included licenses; retain applicable notices if redistributing).

| Project and version | License | Purpose | Redistribution obligations |
| --- | --- | --- | --- |
| [flit_core 4.2.0](https://github.com/pypa/flit) | BSD-3-Clause | PEP 517 wheel build only | Retain copyright, conditions and disclaimer in source or accompanying binary materials; no endorsement. |
| [tomli 1.2.3](https://github.com/hukkin/tomli) | MIT | Bundled inside the build backend wheel, not BlackScope | Retain copyright and permission notice in substantial copies. |
| [Ruff 0.17.8](https://github.com/astral-sh/ruff) | MIT | Separately installed development formatter and linter | Retain copyright and license in substantial copies; review bundled components before redistributing binaries. |
| [Gitleaks 8.30.1](https://github.com/gitleaks/gitleaks) | MIT | Optional development CLI only, pinned archive and binary | Retain copyright and license in substantial copies. |
| [zizmor 1.33.1](https://github.com/zizmorcore/zizmor) | MIT | Optional offline workflow audit, pinned archive and binary | Retain copyright and license in substantial copies. |
| [OpenSSL 3](https://github.com/openssl/openssl) | Apache-2.0 | OS-managed TLS via Python `ssl`; fixture tests and isolated rehearsals use `/usr/bin/openssl req` | Not distributed here. Retain license and relevant notices and mark changes when redistributing. |
| [Git 2.34 or newer](https://git-scm.com) | GPL-2.0-only | Separately installed. Started as its own program to download a GitHub repository, only for that | Not distributed or linked here. |

[dependencies.cdx.json](dependencies.cdx.json) lists the pinned tools with
versions, hashes and licenses in CycloneDX 1.6 form. It records no runtime
packages because there are none.

Use a security-maintained system Python, OpenSSL and CA bundle. BlackScope does not lock patch releases of the
operating system.

## Before changing a pin

Review source, package origin, maintenance, advisories and license files. CI pins the two direct tools and their
wheel hashes in `requirements-build.txt` and `requirements-ci.txt`. Both wheels declare no required Python
dependencies. `scripts/advisories.py` matches these tools and the bundled tomli against a dated OSV database. It
does not cover Gitleaks, system packages or unknown vulnerabilities. A matching GitHub digest shows equal
bytes, **not** an independent publisher or a reproducible build. [Contributing](CONTRIBUTING.md#secret-and-workflow-scanners)
says how to run the scanners.

## Reviewed on 2026-12-20

All four projects were maintained, and these were the latest stable releases. Do not redistribute a tool or its
components without reviewing their notices and obligations.

- **[Gitleaks 8.30.1](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1)**,
  [MIT](https://github.com/gitleaks/gitleaks/blob/v8.30.1/LICENSE), Zachary Rice. The program, not the separate
  Action. Archive SHA-256 `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`, equal to GitHub's
  digest and the checksum list of the release.
- **[zizmor 1.33.1](https://github.com/zizmorcore/zizmor/releases/tag/v1.33.1)**,
  [MIT](https://github.com/zizmorcore/zizmor/blob/v1.33.1/LICENSE), William Woodruff. Archive SHA-256
  `3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43`, equal to GitHub's digest. The advisory
  GHSA-f42p-wjw5-97qh on logged credentials affected 1.27.0 and was fixed in 1.28.0. Still give it no tokens and no
  debug logging.
- **Not used: [Semgrep CE 1.190.0](https://github.com/semgrep/semgrep/releases/tag/v1.190.0)**,
  [LGPL-2.1](https://github.com/semgrep/semgrep/blob/v1.190.0/LICENSE). It has 29 dependency declarations and can
  send metrics. It would first need reviewed local rules, metrics and version checks switched off, isolation and a
  check of every dependency. Its registry rules and proprietary parts are not approved. Before passing it
  on, review notices, corresponding source and relinking rights.
- **Not used: [Trivy 0.77.0](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0)**,
  [Apache-2.0](https://github.com/aquasecurity/trivy/blob/v0.77.0/LICENSE). Skipping updates does not replace a
  verified, current offline database. Review its origin independently after an
  [earlier compromise](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23). We make no claim
  whether this release is affected. When passing it on, keep the license and notices and mark changes.

The [comparison](docs/measurements.md#compared-with-other-scanners) ran other scanners outside this repository. None of
them, their rules or their test sets is included here.
