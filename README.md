# BlackScope

**You build it. I test it. You fix it.**

BlackScope helps founders and authorized reviewers turn security configuration
observations into a private, evidence-linked action list. It requires no source
code, credentials, GPU, API key or network connection at runtime.

**v0.1 · Offline review only.** BlackScope evaluates a typed snapshot supplied
by the operator, not a URL or raw HTTP response. It does not scan, verify
vulnerabilities, call a model or publish anything. AI-assisted explanation is a
future direction; this version uses deterministic language throughout.

## Try it

Use Linux, Python 3.12+ with `venv` and pip, and a private user account. From a
reviewed checkout:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
blackscope --help
```

Installation fetches a pinned build backend. For hash-checked setup on
Linux x86-64 see [Contributing](CONTRIBUTING.md).

### Run a synthetic assessment

```sh
id=$(blackscope init --demo)
blackscope validate "$id"
blackscope assess "$id"
blackscope review "$id"
fingerprint=$(blackscope report "$id")
folder="$HOME/.blackscope/$id"
cat "$folder/report.md"
```

The example has three **informational observations**, all low confidence.
For instance, `evidence.json#/controls/hsts` records `false`. The operator
should confirm HTTPS coverage before increasing Strict Transport Security
duration. This does **not** prove a vulnerability. The other two observations
concern SameSite policy and a security contact.

### Simulate separate consent

Read the report first. **Only for the built-in demo**, simulate notification,
acknowledgment, closure and permission to share the HSTS observation:

```sh
blackscope approve "$id" --rule hsts --report-sha256 "$fingerprint" \
  --founder-notified --acknowledged --remediation-confirmed --publication-approved
cat "$folder/education.md"
```

This produces a **local draft**, not a public post. For a non-demo review,
never attest to a step that did not happen. Authorization to review is not
permission to publish. Follow the [private workflow](docs/assessment-workflow.md).

## How it works

| Stage | Boundary |
| --- | --- |
| Authorize | Check exact assets, exclusions, activity, time window and status. |
| Assess | Accept only boolean observations about transport, browser, session and disclosure controls. |
| Review | Bind per-assessment evidence to authorization and check hashes before reporting. |
| Explain | Generate private JSON and Markdown from a single set of observations. |
| Disclose | Require separate human attestations for one observation and render only fixed educational copy. |

Everything stays under `~/.blackscope/<id>/` except terminal output and
operator-supplied inputs. Keep your terminal private. Permissions are not
encryption, hashes are not signatures, and missing controls remain unknown.
Read [architecture](docs/architecture.md), [threat model](docs/threat-model.md),
[prompt injection defenses](docs/prompt-injection-defenses.md) and
[limitations](docs/limitations.md) before use.

## Participate

- **Founders:** use the public *Hacking Your Startup* interest form under
  Issues → New issue. Share public information only. This is not authorization.
- **Reviewers:** read [Responsible use](RESPONSIBLE_USE.md) and
  [Security and disclosure](SECURITY.md). Keep findings private.
- **Contributors:** run `python -m unittest discover -s tests -v` and follow
  [Contributing](CONTRIBUTING.md).

[Apache License 2.0](LICENSE) · [Notice](NOTICE) · [Third-party inventory](THIRD_PARTY_LICENSES.md)
