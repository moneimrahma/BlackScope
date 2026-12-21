# Single-resource HTTPS metadata

Use only with explicit written owner permission for **one** normal unauthenticated
GET to an exact public resource. Never use the offline sample authorization for
this purpose. Do not assess real targets in development. The automated tests use
synthetic DNS answers, private temporary certificates and connected Unix sockets;
there is no CLI flag to relax address checks, override trust or redirect traffic.

## Separate authorization

Use the [private template](../templates/authorization.md) and the same
owner, window, exclusions, disclosure rules and file protection as for
[offline inputs](assessment-workflow.md). Change the following fields:

- `reference`: a unique, opaque private grant reference. Do not reuse an
  offline reference. Use a fresh owner-approved reference per resource.
- `assets`: exactly one lowercase DNS name, not excluded.
- `activities`: exactly `["public-https-metadata"]`.
- `resource`: exactly `https://<asset>/` **or**
  `https://<asset>/.well-known/security.txt`. No port, query, fragment,
  credentials, wildcard, trailing dot or other path.

The file still needs `organization`, `owner`, `exclusions`, `starts`,
`expires`, `disclosure` and `status: "approved"`. Keep it outside Git
with mode 0600. Review the resource and written approval privately. The
operator must verify identity and current permission. `validate` checks the
local record only; it does not resolve a name or confirm anyone's authority.

```sh
id=$(blackscope init --live-authorization "$private_authorization")
blackscope validate "$id"
```

Only `blackscope collect "$id" --confirm-https` initiates a request.
One attempt is consumed **before DNS**, including on failure. Do not retry
with a new reference unless the owner has granted new permission. After
success, use the same `review`, `report`, and separate `approve` process as
offline. `revoke` records a local stop; it cannot retract a request or copy
already sent. Stop immediately on external withdrawal.

For [private retention](assessment-workflow.md#private-retention), inspect
and explicitly retire one sealed assessment at a time. Preserve its ID
directory and retirement marker even after failure or withdrawal: they
reserve the grant reference locally. Original inputs are outside this cleanup.

## What counts as evidence

| Resource | Stored facts | Not inferred |
| --- | --- | --- |
| Both | Successful verified TLS connection and HTTP 200, negotiated TLS 1.2/1.3, leaf expiry UTC | Other supported protocols, future renewal or revocation status |
| `/` | Nonempty HSTS, CSP and Referrer-Policy headers; X-Frame-Options or CSP frame-ancestors marker; Secure, HttpOnly and recognized SameSite attributes across all emitted cookies | Policy effectiveness, cookie purpose, missing cookies when none were set, behavior on other pages |
| `/.well-known/security.txt` | `Contact:` mailto/HTTPS and `Policy:` HTTPS marker presence | Validity of contact, authenticity or content of linked disclosure policy, RFC compliance |

Additional booleans use the same bytes. Root details cover one-year HSTS,
simple CSP script/default sources and embedding audiences, the last recognized
referrer policy, exact opener/embedder isolation tokens, nosniff, `__Host-`
scope and Secure on explicit SameSite=None cookies. Unsupported combinations
(such as multiple CSP policies or nonce-based script sources) omit the
corresponding detail. These are narrow baselines, not browser emulation.
For security.txt a single parseable timezone-qualified `Expires` date is
compared with capture time. Certificate renewal review is urgent within
seven days; this does not indicate failed renewal.

No raw headers, cookie names or values, body text, IPs, certificate subjects,
contact addresses or linked URLs are saved. The scoped resource, control
booleans, TLS version, expiry and local times are private. A missing marker
is a prompt for review, not a confirmed issue. No link is opened.

## Limits and failures

- Ubuntu system resolver, absolute name, one lookup (up to 32 answers).
  Reject the entire answer set on nonpublic, multicast, reserved, transition,
  mapped, scoped or known metadata destinations. Require a public IPv4 answer;
  pin the first one and check its connected peer. No DNS retry by the application.
- One direct TCP connection on port 443, SNI and certificate hostname check,
  TLS 1.2 minimum, system CA bundle `/etc/ssl/certs/ca-certificates.crt`.
  No proxy settings, client certificate, netrc, auth, cookies, referrer, key
  logging or redirects. No session reuse or HTTP fallback.
- Ten-second shared monotonic network budget. Resolver waiting is bounded;
  underlying OS resolver work may outlive the wait. The timer is not an OS
  sandbox or a limit on disk I/O. HTTP/1.0 or 1.1 status 200 only. Up to 100
  headers and 16 KiB through header parsing. Declared sizes over 1 MiB denied.
  Root body is not processed; bytes arriving with headers are discarded.
  `security.txt` additionally requires length-delimited, uncompressed
  `text/plain`, UTF-8, at most 32 KiB. No chunk decoding.
- A timeout, certificate failure, unsupported response or denial produces
  **no assessment result**. Investigate privately; do not treat failures as
  findings. The local attempt marker remains. Protect the resolver, CA bundle,
  routes and local files; this is not an egress firewall.
