# Contributing

Keep changes small and use fictional `.example` hosts and generated inputs.
Never commit authorization, raw evidence, reports, secrets or real accounts.
Follow [Security](SECURITY.md) for private disclosures.

On Linux x86-64 with Python 3.12, venv and system OpenSSL 3, from the checkout:

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes --only-binary=:all: -r requirements-ci.txt
python -I scripts/audit.py
python -m pip install --no-build-isolation --no-index .
python -m pip check
ruff format --check .
ruff check .
python -m unittest discover -s tests -v
python -m tests.benchmark
python -I scripts/audit.py --pypi
```

The tests use private, ephemeral certificates and connected Unix sockets, not
the public network. Never test collection against real organizations. The
last check queries PyPI for the two public tool pins only. See the optional
[offline Gitleaks and zizmor checks](docs/audits.md). Run the README
demo from outside the checkout to exercise the installed CLI. Include a
positive and a denied case for every new boundary. Explain assumptions,
evidence impact, license changes and unsupported cases in your pull request.
Do not expand HTTPS collection, provider or publishing capabilities without
independent security review.

## Before staging or uploading

Run `python3.12 -I scripts/audit.py` from the root **before staging**, then
again after staging and before committing. It works offline with system Git
and Python, checks the normal index blobs (even if edited again on disk),
tracked working files and non-ignored untracked files, and rejects links.
Review the actual diff, filenames, commit history and upload selection privately.
CI runs **after** upload. Do not force-add ignored files. Keep `.blackscope`,
loose copies and redirected CLI output (including `comparison.json`) outside
the checkout. The heuristic recognizes intact top-level JSON exports, including
comparisons under other names; it can miss excerpts, nested, transformed or
compressed data, identifiers and fingerprints. It does not scan history,
ignored untracked files or alternate indexes. It is not a secret-proof gate.

## Check distributable artifacts without publishing

In a trusted, single-writer checkout with the pinned tools above, independently
review the full HEAD commit ID and its source, audit script, build backend,
manifest, CI and pins. Set `reviewed` to that full ID, not a branch name.

```sh
out="$(mktemp -d)"
python -I scripts/audit.py --build "$reviewed" "$out/packages"
python -m pip install --no-index --force-reinstall "$out"/packages/*.whl
python -m pip check
```

Only use the pair from a successful command. This offline path reads Git blobs
from that exact HEAD, not working files, the index or Git archive filters.
It rejects nonregular entries, runs the privacy checks on committed blobs,
then uses the committed PEP 517 backend. Both local installs and reviewed
builds reject unexpected package entries (the bytecode cache directory is
never copied) and link inputs. Flit sees only an explicit source list in
private temporary storage. Both archives must have the expected regular
members, source bytes, licenses and generated metadata; wheel RECORD hashes
and sizes must match. Update `build_support/backend.py` deliberately for new
modules. No editable installs. Local installs use working source bytes and
are **not** distribution builds; invoking Flit directly bypasses the guard.
Trust Git, the checkout's executing code, pinned tools, Python and local
filesystem. These checks cannot establish review, protect against concurrent
writers, malicious build tools or later tampering, or authorize publication.
