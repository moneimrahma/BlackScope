# BlackScope

**You build it. I test it. You fix it.**

BlackScope helps founders and authorized reviewers turn security configuration
observations into a private, evidence-linked action list. No source code,
credentials, GPU or API key required.

| Mode | What it does |
| --- | --- |
| **Offline · default** | Evaluate typed operator observations or run a synthetic assessment. No network. |
| **Rehearsal · local only** | Run a fictional application twice over isolated HTTPS, compare private reports and optionally simulate consent. No listener, DNS or public network. |
| **HTTPS · opt-in** | With separate authorization, make one verified HTTPS GET to exactly `/` or `/.well-known/security.txt`. Observe TLS, certificate expiry, browser and cookie attributes or public contact and policy markers. |
| **Experimental · advice** | Inert `review --mock`, manual `explain --provider exchange`, or [explicitly consented local selection](docs/prompt-injection-defenses.md#optional-local-selection) over a private Unix socket. No generated prose. |
| **Unsupported** | Discovery, redirects, crawling, authenticated requests, active vulnerability tests, remote inference and automatic publication. |

This is a [development candidate](CHANGELOG.md), tested with **isolated
synthetic data**, not real organizations. [Workshop member tests](docs/rehearsal.md#member-conformance)
check only the fictional app's behavior. Neither those tests nor the
[benchmark](docs/benchmark.md) demonstrate vulnerability discovery.
No LLM is bundled or verified.

## Try it

Use Ubuntu 24.04 x86-64, Python 3.12 with `venv` and pip, system OpenSSL 3,
and a private non-root account. From a
reviewed checkout:

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes --only-binary=:all: -r requirements-ci.txt
python -m pip install --no-build-isolation --no-index .
python -m pip check
blackscope --help
```

Installation fetches the pinned build backend and linter. Keep private files
outside the checkout. For offline preflight and verified wheel and source
builds from a reviewed commit, see [Contributing](CONTRIBUTING.md).

### Run the isolated application

The following **synthetic only** exercise explicitly simulates permission for
one local teaching draft. Omit `--approve-synthetic-outline` and the last
`cat` to withhold it. Run in a private terminal:

```sh
(
  set -eu
  umask 077
  cd "$HOME"
  comparison=$(blackscope rehearse --approve-synthetic-outline)
  before=$(printf '%s' "$comparison" | python -c 'import json,sys; print(json.load(sys.stdin)["before"])')
  after=$(printf '%s' "$comparison" | python -c 'import json,sys; print(json.load(sys.stdin)["after"])')
  cat ".blackscope/$before/report.md" ".blackscope/$after/report.md"
  blackscope compare "$before" "$after"
  cat ".blackscope/$before/education.md"
)
```

Startup and shutdown are automatic. Expect five initial observations, zero
in the hardened profile and four comparisons marked unknown. See
[what was exercised](docs/rehearsal.md) and the
[private pilot checklist](docs/pilot.md). No external assessment is authorized
by these instructions.

### Run a synthetic assessment

```sh
id=$(blackscope init --demo)
blackscope validate "$id"
blackscope assess "$id"
blackscope review "$id"
blackscope review "$id" --mock
fingerprint=$(blackscope report "$id")
folder="$HOME/.blackscope/$id"
cat "$folder/report.md"
```

The example has three **informational-severity observations**, all low confidence.
For instance, `evidence.json#/controls/hsts` records `false`. The operator
should confirm HTTPS coverage before increasing Strict Transport Security
duration. This does **not** prove a vulnerability. The other two observations
concern SameSite policy and a security contact.
Use `blackscope explain "$id" --provider exchange --rule hsts` to inspect
the minimal request locally. Nothing is sent. See the [exchange contract](docs/prompt-injection-defenses.md).
For a second demo, [compare two synthetic snapshots](docs/assessment-workflow.md#compare-two-snapshots).

Run `blackscope retention "$id"` privately to see the managed filenames and
deletion deadline. **Nothing is automatically deleted.** Follow the
[manual deletion procedure](docs/assessment-workflow.md#private-retention)
for each sealed demo, rehearsal, offline or HTTPS ID. This is not secure erasure.

### Simulate separate consent

Read the report first. **Only for the built-in demo**, simulate notification,
acknowledgment, closure and permission to share the HSTS observation:

```sh
blackscope approve "$id" --rule hsts --report-sha256 "$fingerprint" \
  --founder-notified --acknowledged --remediation-confirmed --publication-approved
cat "$folder/education.md"
```

This produces a **local draft**, not a public post. New demo and rehearsal
receipts label consent and closure as simulated. For an operator or HTTPS review,
never attest to a step that did not happen. Authorization to review is not
permission to publish. Follow the [private workflow](docs/assessment-workflow.md).

### Separately authorized HTTPS metadata

The [collection guide](docs/https.md) explains the explicit authorization
contract, one-attempt limit and network safeguards. Neither `--demo` nor
`--authorization` can enable HTTPS. A failed attempt never falls back to HTTP,
ignores certificate errors or follows a link. Use `blackscope revoke "$id"`
to block further review and collection on a local assessment.

## How it works

| Stage | Boundary |
| --- | --- |
| Authorize | Check exact assets, exclusions, activity, time window and status. |
| Assess | Validate an offline snapshot or collect narrowly scoped metadata. Discard response text and cookie values. |
| Review | Bind per-assessment evidence to authorization and check hashes before reporting. |
| Explain | Optionally select fixed advisory text without changing evidence or reports. |
| Report | Generate private JSON and Markdown from a single set of observations. |
| Disclose | Require separate human attestations for one observation and render only fixed educational copy. |

Records stay under `~/.blackscope/<id>/`. HTTPS mode exposes the requested
host to DNS and the ordinary request and source IP to the server. Keep your
inputs and terminal private. Permissions are not
encryption, hashes are not signatures, and missing controls remain unknown.
Read [architecture](docs/architecture.md), [threat model](docs/threat-model.md),
[prompt injection defenses](docs/prompt-injection-defenses.md) and
[limitations](docs/limitations.md) before use.

## Participate

- **Founders:** use the public *Hacking Your Startup* interest form under
  Issues → New issue. Share public information only. This is not authorization.
- **Reviewers:** read [Responsible use](RESPONSIBLE_USE.md) and
  [Security and disclosure](SECURITY.md). Keep findings private.
- **Contributors:** with system OpenSSL 3, run `python -m unittest discover -s tests -v` and follow
  [Contributing](CONTRIBUTING.md).

[Apache License 2.0](LICENSE) · [Notice](NOTICE) · [Third-party inventory](THIRD_PARTY_LICENSES.md)
