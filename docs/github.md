# Check a GitHub repository

`blackscope check` takes a repository address in place of a directory. This is the
only part of the check that uses the network, so you confirm the address:

```sh
blackscope check https://github.com/OWNER/REPO --confirm-permission \
  --confirm-download https://github.com/OWNER/REPO
```

Only repositories that you own or may review. Add `--branch NAME` or `--commit HASH`
(all 40 characters) for another state than the main branch. The report names the
repository and the exact commit.

You need git 2.34 or newer. A local directory never needs it and stays offline.

## Private repositories

BlackScope starts the git program you have, and git uses the login it already has. If
`git ls-remote https://github.com/OWNER/REPO` works without a question, so does this.
Otherwise set the login up first, for example with `gh auth setup-git`.

BlackScope never asks for, prints or stores a login. It passes `GH_TOKEN` and
`GITHUB_TOKEN` on to git without looking at them, if you have set them. Logins that are
written into the address, or into a `url.insteadOf` setting, are not used.

## What is downloaded

One state of the files, without history, into a private temporary folder. It is removed
when the check ends, also after an error or a stop. Nothing is written to GitHub.

| Limit | Value |
| --- | --- |
| Download | 512 MiB and 10 minutes |
| Files | 100,000, together 1 GiB unpacked, read within 5 minutes |
| Free disk space that must remain | 256 MiB |

A repository above these limits is refused. Clone it yourself and check the directory.

These are left out, and the report counts and lists them:

| Reason | What it is |
| --- | --- |
| `too-large` | A file over 1 MiB. It is not downloaded if GitHub leaves it out as asked. Lists of packages are fetched up to 32 MiB |
| `symbolic-link` | A link, wherever it points |
| `submodule` | Another repository inside this one. Check it by its own address |
| `large-file-pointer` | A file kept in Git LFS. Only its pointer is in the repository |
| `unusable-name` | A path that would leave the folder, is named `.git`, is too long or is used twice |

## Why the repository cannot act on your computer

git downloads and lists objects. It never checks them out. BlackScope then writes each
file itself, as an ordinary private file. Attributes, filters, hooks, submodules and
settings in the repository are therefore only text. For the download, BlackScope turns
off hooks, redirects and every protocol except HTTPS, also if your own settings say
otherwise.

What remains: git itself reads data from outside. Keep it up to date. If BlackScope is
killed with `kill -9` or for lack of memory, git ends with it, but the temporary folder
with the copy stays behind, as after a power failure. `blackscope status` names such
folders and the command that removes them. It leaves out folders that a running check
uses. It looks in `/tmp`, `/var/tmp` and the folder that `TMPDIR` names at that moment.
