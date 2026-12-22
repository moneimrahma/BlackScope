# Look for other weaknesses with Opengrep

BlackScope finds weak and quantum-vulnerable cryptography itself. It has no rules for
other weaknesses, such as injection or unsafe settings. If you install
[Opengrep](https://github.com/opengrep/opengrep), an open source scanner, and choose
rules for it, `blackscope check` runs it and brings its results into one record, where
you track them. Without it, `check` works as usual and says that these weaknesses were
not checked.

The results are Opengrep's. Each one starts as an external report that nobody has
confirmed. Your code decides nothing: lines and files that it marks as to be ignored
are scanned too, and such results carry the note `suppressed`.

## Install Opengrep and choose rules

BlackScope downloads and includes neither. Opengrep 2.2.0 is the version that was tested.
This line downloads it and makes it runnable only if its hash is the expected one:

```sh
curl -fL -o ~/.local/bin/opengrep https://github.com/opengrep/opengrep/releases/download/v2.2.0/opengrep_linux_x86 && echo "c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74 $HOME/.local/bin/opengrep" | sha256sum -c && chmod 755 ~/.local/bin/opengrep
```

For rules, you can use the parts of
[GitLab's collection](https://gitlab.com/gitlab-org/security-products/sast-rules) with
open licenses. These two lines leave the other parts out:

```sh
git clone --depth 1 --branch v2.10.3 --sparse https://gitlab.com/gitlab-org/security-products/sast-rules.git ~/sast-rules
git -C ~/sast-rules sparse-checkout set --no-cone /LICENSE /python/ /javascript/ /java/ /go/ /csharp/ /rules/lgpl/
```

Then:

```sh
blackscope check DIRECTORY --confirm-permission --general-rules ~/sast-rules
```

`--scanner PATH` names the program if it is not on PATH. It also allows another version
than 2.2.0, and the report then says that this version was not tested. `--no-general`
leaves this part out.

## Licenses

Checked on 2026-12-22 in the license files and the header of each rule file. This is a
reading of the texts, not legal advice.

| What | License | Meaning here |
| --- | --- | --- |
| Opengrep 2.2.0 | LGPL-2.1 | Free to use. Started as its own program, not included or linked |
| GitLab `python`, `javascript`, `java`, `csharp` | MIT | Free to use |
| GitLab `go` | Apache-2.0 | Free to use |
| GitLab `rules/lgpl` | LGPL-3.0 | Free to use |
| GitLab `c` | GPL-2.0 | Free to use. Left out only because BlackScope is not aimed at C |
| GitLab `rules/lgpl-cc`, and `opengrep-rules` | LGPL-2.1 with Commons Clause | Forbids selling a product or service that is built on them. Not suggested |
| GitLab `rules/gitlab` | GitLab Enterprise, some MIT | Needs a GitLab subscription in production. Not suggested |
| Semgrep's own rules | Semgrep Rules License 1.0 | Only for your own internal business. No passing on, no service for others. Not suggested |

You may name any folder with rules. Whether you may use them is between you and their
authors.

## What the messages mean

| Message | Meaning |
| --- | --- |
| reported N results | Opengrep's results. Read and confirm or reject each one |
| reported nothing | The rules matched nothing. It does not mean that nothing is there |
| were not checked | Opengrep or rules are missing, the version is untested, no rule covers your files, or the run failed. Nothing of a failed run is kept |
| The run was not complete | Results are real, but some files or rules had problems. The numbers follow |

At most 5,000 results are kept, the most severe first, and the rest is counted. A run may
take 15 minutes and write 64 MiB. Files over 1 MiB and
[dependency folders](limitations.md) are left out. The report holds a hash of your rules
folder, so you can tell whether two runs used the same rules.

## What running another program means

- Opengrep reads all of your code with your rights. BlackScope gives it a fixed list of
  arguments without a shell, an empty private home folder, no login or proxy settings
  and no way to find other programs by name. It is not a sandbox.
- **BlackScope cannot prove that the program stays offline.** No option that uses the
  network is given. Version 2.2.0 has no option for telemetry or a version check. In two
  traced runs on a Linux machine it opened no network connection. For certainty, run
  `check` on a computer without a network.
- BlackScope checks what version the program says it is, not whether that is true. The
  install line above checks its hash once.
- A program or link inside the folder to be checked is refused.
- Ctrl-C, a termination request, a closed terminal and the 15-minute limit end the program
  and what it started in the same process group. A program that it starts in a session or
  group of its own keeps running, and BlackScope does not tell you. In two traced runs with
  the options BlackScope uses, Opengrep 2.2.0 started no other program.
- The same holds if BlackScope itself is killed, for example by `kill -9`. The temporary
  folder then stays, and `blackscope status` names it.
- What it writes stays in a private temporary folder and is removed. BlackScope keeps
  the rule's own text, the path, line and column. It leaves out Opengrep's messages and
  code excerpts, because they can contain your source code or a key.

## What one trial found

One small fictional shop in Python, JavaScript and TypeScript, written before the run,
with 23 planted weaknesses and 14 harmless look-alikes. Opengrep 2.2.0 used the 335 rules
from above. Nothing was changed afterwards.

| | Count |
| --- | ---: |
| Planted weaknesses reported | 12 of 23 |
| Look-alikes reported by mistake | 1 of 14 |

**Missed:**

- Python: path traversal, a request to an address the user chooses, cross-site scripting,
  an open redirect, template injection, a password in the code, an admin page without an
  access check and an order that any member can read.
- JavaScript: a shell command built from input, a cookie without protection and a token
  that is read without checking its signature.

**Reported:** SQL injection (both), a shell command in Python, unsafe `pickle` and YAML,
a switched-off certificate check, debug mode, `eval`, cross-site scripting in JavaScript
and React, a key in the code and path traversal in JavaScript.

This is one trial with made-up code by the same AI model that wrote this part. It is not
a rate for real code. It does show that rules see no missing access checks here, and
that half of the simple weaknesses stayed unseen.
