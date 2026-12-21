# One-command application rehearsal

Use the [installation and demo commands](../README.md#run-the-isolated-application).
`blackscope rehearse` starts and stops both workers, prints the private
comparison as JSON and lists report paths on stderr. Without a separate
`--approve-synthetic-outline` there is no approval or draft. No daemon, open
port, browser or manual cleanup of services is required.

## What happens

1. Create a fresh, one-day, exercise-only grant and private assessment
   for `https://demo.example/`. The fixed reference format, activity,
   resource, exclusions and exact generated record are checked. Reserve
   one attempt before startup. No file, host, URL or profile argument.
2. Start Paper Workshop with its initial configuration. It creates a
   guest session and renders a page with private sharing by default, a
   sign-in notice and reporting policy. A real TLS handshake and one GET
   produce the response. The worker retires the session and exits.
3. Use the production header parser and browser/cookie marker logic.
   Store control booleans, TLS version, certificate expiry and evidence
   references, not response text, keys or cookie values. Run the normal
   deterministic finding checks and save private Markdown and JSON.
4. Wait a second for chronological comparison. Generate another grant,
   assessment, certificate and worker with hardened settings. Repeat
   collection and review. Compare both evidence-linked reports. Only if
   explicitly requested, simulate the four human attestations and save
   an HSTS teaching outline bound to both report hashes. Nothing is sent.

| Initial observation | Hardened response |
| --- | --- |
| No HSTS header | `max-age=31536000` |
| No CSP header | `default-src 'none'; frame-ancestors 'none'` |
| No framing marker | Same CSP supplies `frame-ancestors` |
| No Referrer-Policy header | `no-referrer` |
| No explicit SameSite on the guest cookie | `SameSite=Lax` |

Both responses set Secure, HttpOnly, root path and a host-prefixed guest
cookie, and send `nosniff`. Five indicators change from false to true;
these are **not five vulnerabilities**. HSTS lifetime, CSP script detail,
framing audience and referrer detail were initially unknown, so the four
newly measurable details are not counted as fixes. There are 12 controls
observed initially and 16 later, not 28. Absence of follow-up findings
does not prove security. Never copy the fixture policy into production
without checking requirements and staging changes.

## Boundaries

The fictional app has in-memory one-use invitations, account-specific
orders, privacy preferences and logout. These are covered by unit tests;
the single public page does not expose sign-in or order endpoints. The
assessment neither signs in nor tests session revocation, backend behavior
or the content of the policy. An original fixture avoids the intentionally
vulnerable runtimes, installation trees and redistribution review of
Juice Shop and WebGoat. Neither is installed or bundled.

This is a separate lab transport, **not a mode of the public collector**.
It uses a preconnected unnamed Unix socket pair, no listener, DNS, TCP,
host port, proxy or public CA. A fresh client context verifies the fixed
hostname against the single disposable certificate. There is no system
trust change. External resolution, peer pinning and public trust are not
exercised by this command. A separate parity test runs the unchanged
public collector against both actual application profiles using synthetic
DNS, a connected-socket adapter for connect/peer identity and the disposable
trust context. Neither response is mocked. No lab permission works with
`collect`, or vice versa.

On Ubuntu 24.04 x86-64, trusted startup uses `/usr/bin/openssl req`
with a five-second timeout and anonymous Linux memory files via
`/proc/self/fd`. The supervisor launches the installed worker with isolated
Python, no site initialization, an empty supplied environment, null stdio,
and only the socket and certificate/key descriptors passed through.
It trusts the system installation, interpreter, bootstrap code and kernel;
the operator CLI and certificate generator are **not** sandboxed.

The worker loads its identity and closes those file descriptors, applies
resource limits and `no_new_privs`, then installs a Linux seccomp allowlist
**before the handshake or application logic**. Only existing FD read/write
and close, FIONBIO, memory management, entropy, clocks, process ID, futex,
signal return and exit are permitted. New sockets, connects, filesystem
opens, spawning and exec are denied. Both file and socket denials are
checked inside the worker. Limits: 128 MiB address space, 3 CPU seconds,
8-second alarm, 16 FD limit, no core or file growth, one exact request
within 1 KiB, 10-second client socket timeout and bounded response parser.
The parent closes the channel and kills/reaps an unfinished worker on
handled failure. Missing prerequisites, isolation failures or unsupported
responses fail closed; never disable the filter or substitute a host port.
A failed run may leave private partial records. Use a fresh rehearsal, not
an edited record. Treat outputs under `~/.blackscope` like other private
records; follow [private retention](assessment-workflow.md#private-retention)
for each ID. Never remove an ID directory to repeat a grant.

If a failed rehearsal printed no IDs, stop other commands. In a private
terminal, compare the direct, non-symlink directory names under your trusted
`~/.blackscope` with your private pre-run list. For each new candidate with
exactly 32 lowercase hexadecimal characters, run `blackscope retention ID`
individually. Confirm `source` is `lab` and reconcile its deadline and file
list with your private run notes. Time or directory order alone is not proof.
If you cannot identify the run unambiguously, or inspection fails, preserve
the records for private disposition. Never feed a listing into `delete`.
