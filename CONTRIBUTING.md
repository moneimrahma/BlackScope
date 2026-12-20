# Contributing

Keep changes small and use fictional `.example` hosts and generated inputs.
Never commit authorization, raw evidence, reports, secrets or real accounts.
Follow [Security](SECURITY.md) for private disclosures.

On Linux x86-64 with Python 3.12, venv and system OpenSSL 3, from the checkout:

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes --only-binary=:all: -r requirements-ci.txt
python -m pip install --no-build-isolation --no-index .
python -m pip check
ruff format --check .
ruff check .
python -m unittest discover -s tests -v
python -m tests.benchmark
git ls-files -z | python -I scripts/audit.py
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
