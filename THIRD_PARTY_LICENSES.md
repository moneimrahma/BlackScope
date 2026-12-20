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

CI pins the two direct tools and their Linux x86-64 wheel hashes in
`requirements-ci.txt`. Both wheels declare no required Python dependencies.
Review upstream source, package provenance, maintenance, security advisories
and license files before changing pins. The PyPI check covers direct package
versions, not embedded components, system packages or unknown vulnerabilities.
