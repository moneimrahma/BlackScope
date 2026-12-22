# Threat model

**Protect:** authorization, scope, operator identity, raw inputs, observations
and consent. Assume a malicious snapshot, misleading model suggestion,
malicious HTTPS response, mixed DNS results, untrusted contributor or accidental
attempt to share a report.

**Trust:** the operator, authorization provenance, OS, interpreter, clock,
installed package, local home and its ancestors, and private terminal. Use a
dedicated non-root account on a trusted local Linux filesystem. The code
checks ownership and modes, rejects symlinks and hard-linked inputs, refuses
world/group-writable homes, checks `.git` markers above the data directory
and refuses existing outputs. Do not put the home under version control, in a
synced folder or on a shared mount. A marker check cannot identify every VCS setup.

**Limits:** only the [lab application worker](rehearsal.md) is sandboxed.
No general CLI sandbox, encryption, immutable ledger or signature
verification. Private inventory and deletion take an exclusive advisory
directory lock against cooperating saves, not a lock across whole workflows.
Use one operator and one command at a time. A compromised account, malicious Python module, concurrent
filesystem substitution or administrator can bypass local safeguards. Receipts
detect inconsistency, not an attacker rewriting the entire store. Local records
cannot prove identity, ongoing consent or the accuracy of observations.

**Network:** offline consent never permits a network call. HTTPS mode assumes
trusted routing, system resolver and CA bundle. A single public IPv4 peer is
pinned after screening all returned addresses. No redirects, retries or proxy
settings. Authorization is checked before resolution, connection, handshake,
request and evidence creation. A concurrent revocation cannot undo in-flight
I/O. Public IP classification does not prove ownership or exclude private
routing, interception or a malicious public server. Use independent egress
controls. See the [collection boundary](https.md).

**Local advice:** separately confirming [local selection](prompt-injection-defenses.md#optional-local-selection)
allows a minimal request to a same-user Unix socket. Peer ownership does not
authenticate service code. Independently ensure the service is offline and
does not retain requests. No backend is launched or sandboxed by the client.

For imported findings the same socket can receive facts about up to eight
entries, and sanitized text after a second confirmation tied to the exact
request. Assume the service and any text in a finding are hostile: the answer
can only be a wrong choice among fixed ones, printed as unverified.

**Failure handling:** reject unknown data rather than silently accepting partial
results. Pair rollback handles ordinary second-write errors and
[confirmed recovery](cli.md#after-an-interruption) handles killed processes, not
power loss or concurrent writers. A live attempt is consumed even if
its evidence cannot be stored. Disk use and filesystem latency are not bounded.
