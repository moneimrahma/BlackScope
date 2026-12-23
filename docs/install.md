# Install, upgrade and remove

You need Git, an account that is not shared, and one of these:

- Linux on x86-64 or ARM, with Python 3.12 or newer. On x86-64 you also need OpenSSL.
- A Mac with Apple silicon, with Python 3.13 or newer. The Python that Apple brings along is too old. Get one from
  [python.org](https://www.python.org/downloads/macos/) or with `brew install python`, and Git with
  `xcode-select --install`. Run the installer with the new Python, for example `python3.13 scripts/install.py`.

On Ubuntu this installs what may be missing:

```sh
sudo apt-get update
sudo apt-get install -y git openssl python3-venv
```

## Install

```sh
git clone https://github.com/moneimrahma/BlackScope.git
cd BlackScope
python3 scripts/install.py
```

The script builds the commit you have checked out, checks the result and puts it
in its own virtual environment under `~/.local/share/blackscope`, with the
command at `~/.local/bin/blackscope`. Do not use `sudo` for it. It downloads one
file, the build tool `flit_core`, and refuses it unless the hash matches
`requirements-build.txt`. The installed command has no other packages with it.

Make the command available in this terminal and try the fictional example. `rehearse`, `collect` and the demonstration
work only on Linux with x86-64. Elsewhere, run `blackscope check examples/code_check --confirm-permission` instead:

```sh
export PATH="$HOME/.local/bin:$PATH"
blackscope rehearse
```

BlackScope is published only on [GitHub](https://github.com/moneimrahma/BlackScope/releases). Nothing on PyPI
comes from this project. To install one exact build, check out its commit or tag and give the hash from its release
notes, or one you were told by someone you trust. Any other result is refused before
anything is installed:

```console
git checkout COMMIT_OR_TAG
python3 scripts/install.py --wheel-sha256 HASH
```

## Upgrade

```sh
git pull
python3 scripts/install.py
```

The new version is built beside the old one and replaces it only after it works.
If anything fails, the old version stays in use.

Your private records in `~/.blackscope` are not part of the installation, and
installing never opens them. An automatic test upgrades records written by 0.1.0 and
0.2.0. The upgrade from 0.3.0 was checked by hand:

| Records written by | After upgrading |
| --- | --- |
| 0.3.0 (`87e121e`) | Nothing changes. They can be reviewed, exported, withdrawn and deleted. |
| 0.2.0 (`5dd6e10`, `284694d`) | Same review results. They can be revoked and removed. |
| 0.1.0 (`0ddf852`) | Same observations, newer wording. They can be revoked. Removal needs `--unverified` in both steps, see [Deleting a record that cannot be checked](cli.md#deleting-a-record-that-cannot-be-checked). A report saved by 0.1.0 cannot be approved. |

If you installed with `pip` before, remove that copy first with
`python -m pip uninstall blackscope` in its environment. Your records stay.

## Going back to an older version

The script refuses a commit that does not follow the installed one. If you
accept the risk, add `--allow-downgrade`. If it says that history is missing, run
`git fetch --unshallow` instead.

Commits before 0.3.0 have no install script. To run one of those, remove the
current program as shown below, check out the old commit and use the commands
under [Develop](#develop) up to the second `pip install`.

Version 0.2.0 can review today's configuration records and respects withdrawn and
removed ones. It cannot approve or delete a record that holds a new report, and it
refuses imported findings. Version 0.1.0 refuses all of them. Neither changes them,
and they work again after you return.

## Remove

```sh
python3 scripts/install.py --uninstall
```

This removes the program and leaves any other file it finds in that folder. Your records stay in `~/.blackscope`. Deal with
them first if you no longer need them, because `blackscope delete` needs the
program. See [private retention](reviews.md#private-retention).

## Without a network

In a checkout on a connected machine, fetch the one file that is needed:

```sh
python3 -m venv .venv
.venv/bin/python -m pip download --require-hashes --only-binary=:all: -r requirements-build.txt -d wheels
```

Copy the checkout with its `wheels` folder over, without `.venv`. Then run there:

```sh
python3 scripts/install.py --offline wheels
```

To compare packages with [known advisories](check.md#packages-with-known-advisories), download the file that
`blackscope advisories show` names, bring it over and add `--file all.zip` to `blackscope advisories update`.

## Develop

This route uses the files as they are on disk and adds the linter. Do not use it
to make a copy for someone else.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes --only-binary=:all: -r requirements-ci.txt
python -m pip install --no-build-isolation --no-index .
python scripts/run_tests.py
```

After an edit, repeat the last `pip install` with `--force-reinstall`. Remove it
by deleting `.venv`. See [Contributing](../CONTRIBUTING.md).

## Check that a build is the one you expect

The same commit gives the same bytes, whatever the folder, date, time zone,
file permissions or supported Python version. In the developer environment above:

```sh
python -I scripts/audit.py --build "$(git rev-parse HEAD)" ../mine
cat ../mine/SHA256SUMS
```

To compare with another person's build, use the `SHA256SUMS` file they made:

```console
cd ../mine
sha256sum --check ../theirs/SHA256SUMS
```

A match shows that both files came
from the same source and build tool. It does not show that the source is safe,
that either machine was clean, or who made the build. Nothing is signed.

## What was tested

| System | Result |
| --- | --- |
| Ubuntu 24.04, Python 3.12 to 3.15 | Full test suite, run on every change |
| Ubuntu 26.04, Python 3.14, OpenSSL 3.5 | Full test suite, run on every change |
| Ubuntu 24.04, Ubuntu 26.04 and Debian 13 containers | The commands in this guide as written, except the two blocks that need a hash or a file from someone else |
| Fedora 43 container | Offline install and the fictional example |
| Ubuntu 24.04 on ARM, Python 3.12 | The tests that apply, run on every change |
| macOS 15 on Apple silicon, Python 3.13 | The tests that apply, run on every change. The Python came with GitHub's test machine. Python from python.org or Homebrew was not tried |
| Intel Macs | Not supported. The installer refuses them. |
| Windows, WSL | Not supported. WSL was not tried. |

If a command answers `Unsafe private directory`, check your home directory with
`ls -ld ~`. A shared-group mark (`s` in the permissions, the default on Alpine)
causes this. `chmod g-s ~` before the first use fixes it.
