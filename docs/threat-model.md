# Threat model

**Protect:** authorization, scope, operator identity, raw inputs, observations
and consent. Assume a malicious snapshot, misleading model suggestion,
untrusted contributor or accidental attempt to share a report.

**Trust:** the operator, authorization provenance, OS, interpreter, clock,
installed package, local home and its ancestors, and private terminal. Use a
dedicated non-root account on a trusted local Linux filesystem. The code
checks ownership and modes, rejects symlinks and hard-linked inputs, refuses
world/group-writable homes, checks `.git` markers above the data directory
and refuses existing outputs. Do not put the home under version control, in a
synced folder or on a shared mount. A marker check cannot identify every VCS setup.

**Limits:** no sandbox, encryption, file locking, immutable ledger or signature
verification. A compromised account, malicious Python module, concurrent
filesystem substitution or administrator can bypass local safeguards. Receipts
detect inconsistency, not an attacker rewriting the entire store. Local records
cannot prove identity, ongoing consent or the accuracy of observations.

**Failure handling:** reject unknown data rather than silently accepting partial
results. No active request path exists, so redirects, network timeouts and
service failures cannot be exercised as live assessment cases. Input size is
bounded, not total disk use or filesystem latency. No background jobs run.
