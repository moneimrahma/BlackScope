# Threat model

**Protected:** permission and its scope, private inputs, evidence, reports,
imported findings, and each person's consent.

**Trusted:** you, the origin of the permission, the operating system, Python,
OpenSSL, the clock, the installed package, your home folder and your terminal.
For HTTPS also the system resolver, routing and certificate list. The installer
also trusts the checkout it runs from.

Use a separate account without root access, on a local Linux filesystem that is
not shared, synced or under version control.

| Threat | What BlackScope does | What remains |
| --- | --- | --- |
| Use without permission, or after it ended | Checks the exact scope, kind and time window at each command, before each save and before output | It cannot check who gave permission. A check and the next write are two steps, so a withdrawal in between can come too late |
| A repeated or redirected request | Spends the attempt first. One request, no retry, no redirect | Another account, home folder or a restored backup does not know the attempt was used |
| A hostile [GitHub repository](github.md) | git downloads objects and never checks them out. BlackScope writes ordinary files itself, without links, and limits size, count and time. Hooks, filters, redirects and other protocols are off | Flaws in git itself. The login git has is used for the address you confirm |
| The [scanner you installed](general-check.md#what-running-another-program-means) misbehaves, or is misled by the code | Never found inside the code. Fixed arguments, no shell, an empty home, no login or proxy, limits on time and size. Its output is checked, reduced to rule text and places, and imported as external reports | It runs with your rights and without a sandbox. BlackScope cannot prove that it stays offline or that it is the version it claims to be |
| Misleading DNS answers | Refuses the whole answer if any address is not public, then connects to one checked IPv4 address | A public address does not prove ownership. Interception or a hostile public server is still possible. Use your own egress controls |
| A hostile response or snapshot | Size and time limits, fixed patterns, typed yes or no facts. Text, cookie values and links are dropped | A server can send misleading headers |
| A hostile findings file | Size, depth and count limits, all or nothing. References are never opened. Listed secret formats are removed, some doubtful text is flagged, and exports escape text | [Some private data is neither removed nor flagged](findings.md#neither-removed-nor-flagged). A slow file can keep an import busy for over a minute. `revoke` works while it is read |
| A source or person who overstates a fix | Source claims never change state. Closing needs another name and new evidence | Names are typed, not authenticated. One person can use two names |
| A misleading local model | Accepts only fixed choices, prints no model text and changes no record. Only `explain` uses one, and it sends one rule name | The answer can be wrong. BlackScope cannot see what the service keeps or forwards. The socket owner check does not identify the program |
| Edited, missing or swapped files | Hashes and links between files are checked before use | Someone who can write to the account can rewrite a whole record. Hashes are not signatures |
| Other local users | Owner and mode checks, no links, refuses a shared home and Git folders | No encryption. An administrator or a program in your account can read everything |
| An interrupted command | [Confirmed recovery](cli.md#after-an-interruption) for stopped processes | Power loss and disk faults are not covered |
| Private data in Git or a package | `scripts/audit.py` refuses recognized records and secrets. Builds accept only listed files | Excerpts and changed copies can pass. CI runs after upload |
| A changed dependency or build | Pinned hashes and identical builds from one commit | Nothing is signed. A match does not show that the source is safe |

Only the [rehearsal application](rehearsal.md#boundaries) runs in a sandbox. The
command line itself does not. Run one command at a time: records are locked during
a save, not for a whole workflow.

When something is unknown, BlackScope refuses it. It does not accept part of an
input. See [Limitations](limitations.md) for what this means in practice.
