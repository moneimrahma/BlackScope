# Contributing

Keep changes small. Use fictional `.example` hosts and generated inputs only.
Never commit authorizations, evidence, reports, secrets or real accounts, and
never test collection against real organizations. Report security flaws through
[Security](SECURITY.md), not in an issue.

## Set up

On Linux x86-64 with Python 3.12 or newer, from the checkout:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes --only-binary=:all: -r requirements-ci.txt
```

Tests run from the source, so you do not need to install BlackScope for them.
To try the command itself, see the developer route in [Install](docs/install.md#develop).

## Check a change

```sh
python -I scripts/audit.py
ruff format --check .
ruff check .
python scripts/run_tests.py
python -m tests.benchmark
```

The tests use temporary certificates and connected local sockets, not the network.
Run these as well when they apply:

| When you change | Run |
| --- | --- |
| Records, storage, reports or the version | `python -I scripts/upgrade_check.py` after committing. Needs full Git history, no network, about 2 to 4 minutes. |
| Package files | Add new modules to `MODULES` in `build_support/backend.py`. The build refuses files it does not know. |
| A pinned tool | Update the requirements file or `scripts/offline_checks.py`, then `PINS` in `scripts/audit.py`, `scripts/inventory.py` and [the license list](THIRD_PARTY_LICENSES.md). Run `python -I scripts/inventory.py`, `python -I scripts/audit.py --pypi` and `python -I scripts/advisories.py`. The last two use the network. |
| The workflow | The [secret and workflow scanners](#secret-and-workflow-scanners) |

Add a passing and a refused case for every new boundary. In the pull request,
explain assumptions, effects on evidence, license changes and what is not
supported. HTTPS collection, providers and publishing need an independent
security review before they grow.

## Before you upload

CI runs **after** your files are public. Run `python3 -I scripts/audit.py` before
staging and again before committing, and read the diff yourself. It checks staged
content, tracked files and new files that Git does not ignore, and rejects links.

It recognizes common secret formats and whole BlackScope JSON records. It can
miss excerpts, nested or compressed data and identifiers, and it does not read
history or ignored files. Keep `.blackscope`, copies and saved command output
outside the checkout, and never force-add an ignored file.

## Secret and workflow scanners

CI runs Gitleaks and zizmor on every change. To run them yourself, use a throwaway Ubuntu 24.04 machine
and only a commit that you have read:

```sh
set -eu
umask 077
tools="$(mktemp -d)"
trap 'rm -rf -- "$tools"' EXIT
curl -qfsSL --proto '=https' --proto-redir '=https' --max-time 90 \
  https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
  -o "$tools/gitleaks_8.30.1_linux_x64.tar.gz"
curl -qfsSL --proto '=https' --proto-redir '=https' --max-time 90 \
  https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-x86_64-unknown-linux-gnu.tar.gz \
  -o "$tools/zizmor-x86_64-unknown-linux-gnu.tar.gz"
python3.12 -I scripts/offline_checks.py "$tools"
```

The helper checks the hashes of the archives and programs, copies only the committed files and runs each tool
without a network. That is not a sandbox for files. It refuses links, submodules and settings that would switch
Gitleaks rules off, and prints no findings, only whether there are any. A failure can be a finding **or** a
problem of the machine, so look into it privately. It does not see history, uncommitted or ignored files, and does not
look up remote actions. zizmor reads only `.github/workflows/checks.yml`, so extend `scripts/offline_checks.py` if you
add a workflow. A pass does not mean that everything was found.

If it says that network namespaces are not allowed, an administrator must permit them. Ubuntu 24.04 blocks them
by default. Never fall back to scanning with a network.

## Build files to hand to someone

Review the commit first, then use its full ID:

```sh
out="$(mktemp -d)"
python -I scripts/audit.py --build "$reviewed" "$out/packages"
cat "$out/packages/SHA256SUMS"
```

This reads the committed files, not your working copy, and refuses unexpected
files, links and archive contents. Use only the output of a command that
succeeded. The same commit always gives the same bytes;
[Install](docs/install.md#check-that-a-build-is-the-one-you-expect) explains how
to compare and what a match means. The checks trust Git, Python, the pinned tools
and the machine, and do not replace review or permission to publish.

## What CI does

Each job runs without secrets, repository permissions or third-party actions.

| Job | What a pass means |
| --- | --- |
| Source review and lint | No recognized secret or private record in the files, workflow limits kept, inventory current, code formatted |
| Secret and workflow scan | Gitleaks and zizmor have the listed hashes and versions, find a planted problem each, and find nothing in this commit. History is not scanned. |
| Tests | Suite and benchmark pass on each supported Python version, and on Ubuntu 26.04 with OpenSSL 3.5 |
| Reproducible build, README and installer | Builds with the oldest and newest supported Python match, the README commands work as written, and a broken build is refused |
| Install guide | The commands in [Install](docs/install.md) work as written, except those with placeholders |
| Upgrade and downgrade | Records from earlier builds survive |
| Known advisories | No advisory for the pinned Python tools on that day. BlackScope has no runtime packages, so this says nothing about BlackScope's own code, Python, OpenSSL or the operating system. |
