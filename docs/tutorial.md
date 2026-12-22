# Tutorial: your first ten minutes

You will install BlackScope, run one demonstration and read three reports.
Everything is fictional. Nothing you do here contacts another company or needs an
account, a key or a server.

## 1. Install

You need Linux on x86-64, Python 3.12 or newer, Git and OpenSSL. On a fresh
Ubuntu or Debian, install what may be missing:

```sh
sudo apt-get update
sudo apt-get install -y git openssl python3-venv
```

Then:

```sh
git clone https://github.com/moneimrahma/BlackScope.git
cd BlackScope
python3 scripts/install.py
export PATH="$HOME/.local/bin:$PATH"
```

**Do not skip the last line.** It lets this terminal find the `blackscope` command.
If you see `blackscope: command not found`, now or in a new terminal, run that line
again. More options are in [Install](install.md).

## 2. Run the demonstration

```sh
python3 scripts/demo.py
```

It has six numbered steps and prints each command before it runs, with its output
and how long it took. In step 6 one command answers `Denied`. That is part of the
demonstration.

If it stops early, the last lines say why. Most often `blackscope doctor` names
something to install or a folder permission to correct.

## 3. Read the configuration review

The demo ends with a list of paths. Open the first one, for example with `less`.
The [checked-in copy](../examples/reports/configuration-review.md) has the same
content with a fixed date and ID.

| Part of the report | What it tells you |
| --- | --- |
| Executive summary | What matters, the first action and what was not checked |
| Observations to decide on | Each missing setting: what was recorded, why it may matter, the next step, when it may not apply and how to check a change |
| Not recorded, so unknown | Settings this review says nothing about |
| Recorded as present | An indicator was there. That does not prove it works |

The fictional application left out five browser and cookie settings. All five are
improvements to consider. None is a proven vulnerability, and the report says so.

The second path is the review after the settings were corrected. No gaps are left.
Four settings could be read only the second time, so BlackScope calls the
comparison for them unknown, not fixed.

## 4. Read the findings report

Open `findings.md` from the end of the list, or the
[checked-in copy](../examples/reports/findings.md). It begins with the first action
to take and what is still open. The two input files listed five results. They became
four items:

| Item | What happened | State |
| --- | --- | --- |
| Members can open another member's booking | Listed twice by the manual review. Ann confirmed it and named evidence, Bo said it was fixed, Cy recorded a retest | `closed` |
| Missing owner check | The scanner's report of the same problem. Ann merged it | `duplicate` |
| Sign-in form accepts unlimited attempts | The source calls it critical and fixed, but gives no evidence | `needs-evidence` |
| Debug mode is on | Nobody has looked at it yet | `external-report` |

BlackScope found none of these. It kept track of who decided what, and why. It refused
to close the fix under Bo's name, because Bo had reported it. It cannot know
whether Ann, Bo and Cy are different people, or whether the retest took place: names
and evidence references are recorded as typed. It also replaced an email
address in one description before saving it. It does not recognize every kind of
private data, so [clean your files first](findings.md#what-redaction-covers).

`findings.json` holds the same content for scripts. `findings.sarif` is for tools
that read SARIF, a common format for security results. The configuration review has
no SARIF form.

## 5. Try it yourself

List your records. `status` changes nothing:

```console
blackscope status
```

The demo printed lines that start with `$ record=` and `$ signin=`. Paste them
without the `$`, then look at the item that still needs evidence and decide it:

```console
blackscope findings show "$record" "$signin"
blackscope findings confirm "$record" "$signin" --by "Your Name" \
  --reason "Tried it in the fictional app" --evidence notes/signin.txt
blackscope findings export "$record"
```

The evidence reference is a note to yourself about where the proof is kept.
BlackScope does not open it. `export` replaces the three findings files.

## 6. Clean up

The demo left three records. Nothing is deleted automatically. For each ID that
`blackscope status` shows, look at what is stored, then delete it with the
`inventory_sha256` from that output:

```console
blackscope retention ID
blackscope delete ID --confirm-delete ID --inventory-sha256 SHA256
```

The ID itself stays reserved. [Install](install.md#remove) explains how to remove the program.

## Where to go next

- Review a configuration of your own, with the owner's permission:
  [Assessment workflow](assessment-workflow.md).
- Import your own findings: [Findings](findings.md).
- Read [what BlackScope cannot do](limitations.md) before you rely on it.
