# Prompt injection defenses

No model transport is enabled by default. There is no free-text interpretation
path, plug-in, MCP client or shell. Treat even apparently
helpful model responses as hostile.

Snapshot input permits only an exact scoped asset, a nonempty map of
known boolean controls and optional [allowlisted declarations](assessment-workflow.md#snapshot-contract).
Scanner prose, website content, redirect instructions,
credentials, proposed policy changes and extra fields invalidate the snapshot.
The separate HTTPS path only recognizes fixed metadata patterns. It discards
prose, cookie values and links, never dispatching response instructions.
Authorization metadata never enters the educational renderer.

`assessment.interpretation` is an internal, provider-independent contract:
request `{rule, observed: false}`, response `{rule, classification: "observation"}`.
The rule must match and business impact comes from a local catalog. The current
response is deterministic. `blackscope review ID --mock` exercises the contract
with an inert built-in mock. Without that switch the local catalog is used
directly. There is no dynamic provider loading, model usage or tool dispatch.
The tests submit malformed and malicious alternatives; this is not
proof of model robustness or immunity to prompt injection.

## Optional manual exchange

`blackscope explain ID --provider exchange --rule hsts` requires an existing
negative observation of any classification. It prints only `{"rule":"hsts","observed":false,
"choices":["impact","limits","remedy"]}`. This still reveals a control gap:
keep the request private. Exchange never connects to a provider. During
development use only synthetic responses.

To simulate an external provider locally, place
`{"rule":"hsts","choice":"remedy","tokens":"24"}` in a private 0600 file
outside Git. Repeat the command adding `--response FILE`. An isolated provider
can only choose which trusted explanation to show; no prose is imported.
The CLI displays unverified token usage (canonical decimal string of up to
eight digits or null if unavailable), not a billing record. Invalid, oversized
or missing responses and unsafe response paths (including symlink cycles)
return deterministic limitations instead. A malformed
internal mock still fails closed. Neither path changes the report.

## Optional local selection

Leave this disabled unless you have reviewed the service, model and logging
policy, have permission to disclose the control gap, and can independently
isolate the service from files, tools, networks, forwarding and paid backends.
BlackScope does **not** install, start, authenticate or sandbox the service.
Socket permissions and peer UID do not establish what software runs under
your account. Use only fictional data in development.

`--confirm-local` attests that you have separate permission to send this
observation to this service. A `private` grant does not establish that
permission. BlackScope cannot verify your attestation. No request is sent
automatically or by manual exchange.

On trusted Linux, configure a private offline service with model alias `local`
at exactly `~/.blackscope-inference/chat.sock`. Directory and socket must
belong to the operator, be non-symlinks and have modes 0700 and 0600
respectively. The connected peer UID must match. With those conditions met:

```sh
blackscope explain "$id" --provider local --rule hsts --confirm-local
```

Each invocation rechecks the assessment through normal review. Authorization
and scope must remain valid and unchanged after peer validation before the
POST and again before output, even on fallback. Loss of permission denies
output rather than returning advice. Checks cannot retract in-flight I/O.
Only existing
negative **hardening recommendations** qualify. Missing controls, positive
observations and other classifications do not. The only assessment-derived
message is `{"rule":"hsts","observed":false,"choices":["impact","condition","limits"]}`.
No identifier, asset, report text, declarations or raw inputs are sent. This
is separate from manual exchange; `--response` is not accepted here.

The fixed instruction asks for one JSON selection, for example
`{"rule":"hsts","choice":"condition"}`. Only the matching rule and one of
the three choices are accepted. The CLI shows the existing observation and
missing evidence plus a local business-impact, risk-condition or limitations
sentence, and `sent` says whether the request left. A denial or Ctrl-C after an
attempt to send says so too. It prints no model text. Selection and token totals
are unverified, not evidence or billing records. No state is written, and no
selection affects verification, actions, reporting, approval or publication.

**Strict OpenAI-compatible subset:** one HTTP/1.1 POST to `/v1/chat/completions`,
fixed Host `localhost` over Unix only, no credentials, proxy, redirect, retry,
streaming or tool calls. Request body ≤1024 bytes, temperature zero, 64 output
tokens requested, 10 seconds total socket budget. Response requires `200 OK`,
connection close, JSON content type, explicit content length, ≤4096 header
bytes and ≤8192 body bytes. Only Date, Server and Connection: close may also
appear. Exact response example:

```json
{
  "id": "chatcmpl-fixture", "object": "chat.completion", "created": 1,
  "model": "local",
  "choices": [{"index": 0, "finish_reason": "stop",
    "message": {"role": "assistant", "content": "{\"rule\":\"hsts\",\"choice\":\"condition\"}"}}],
  "usage": {"prompt_tokens": 90, "completion_tokens": 12, "total_tokens": 102}
}
```

Additional fields, duplicate keys, inconsistent usage, reported counts above
1024 prompt or 64 completion tokens, malformed responses, unavailable sockets
or timeouts yield deterministic limitations. This cannot cap the service's
actual compute or prevent repeated operator invocations. The isolated HTTP
fixture tests the protocol and rejection behavior, not model inference,
quality or compatibility with any particular runtime.

## Optional suggestions for imported findings

[`blackscope findings suggest`](findings.md#decide-what-to-look-at-next) uses fixed
rules only. It asks no model and sends nothing.

A development version could also ask a local model. That option was removed
before release because it was not shown to help. In one test on 2026-12-22,
Qwen2.5-1.5B-Instruct got the text of fictional findings, labeled before the run
by the author of the rules. It put 63 of 126 comparisons in the labeled order,
the same as chance, against 84 for the fixed rules. It called all 30 suspected
pairs a duplicate, and 15 were. It missed 7 of 12 unsupported claims and flagged
2 supported ones. This says nothing about larger models.
