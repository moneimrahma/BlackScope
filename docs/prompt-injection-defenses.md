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

`blackscope findings suggest RECORD order|duplicates|claims` works without a
model. `--provider local` adds a request to the same private socket, under the
same conditions as [local selection](#optional-local-selection): a service you
run, isolate and trust with this data. The record's permission does not cover
that, so `--confirm-local` attests that you have separate permission.

| Flags after `--provider local` | What happens |
| --- | --- |
| none, `order` only | Shows the request. Sends nothing |
| `--confirm-local`, `order` only | Sends facts without text |
| `--include-text` | Shows the request with titles and descriptions, and its SHA-256. Sends nothing |
| `--include-text --confirm-local --confirm-text SHA256` | Sends exactly that request, or refuses if anything changed |

For `duplicates` and `claims`, facts alone would repeat what the fixed rules
already used, so these need `--include-text`.

**What is sent.** At most eight entries, and for `duplicates` and `claims` only
those the fixed rules leave open. Facts are fixed words, yes or no values and a
count of sources: state, highest severity, source claims, evidence checks, and
for a pair why it is suspected and how much the wording overlaps. Items are
called A1 to A8 in a shuffled order. Record and item IDs, organization, source
names, categories, components, paths, evidence references, reviewer names and
reasons are never sent. `--include-text` adds sanitized titles and descriptions,
cut to 160 and 400 characters. Redaction is not complete, so read them first.
The request is shown with `|` before every row, so its text cannot pass for output.

**What an answer can do.** It must be one JSON object that names every alias of
this request exactly once, with an order or one of three fixed choices.
Anything else is refused as a whole. A choice is printed as `local model,
unverified` beside the result of the fixed rules, which stay in their order. It
can change which command is printed for you, never run one. It is not stored or
exported, and text from the model is never printed. A finding can contain text
that steers the model. Assume it works: the result is a wrong label next to the
fixed rules, so do not decide from the label alone.

**Failure and permission.** One connection, 60 seconds in total, no retry. If the
service is missing, slow or gives an unusable answer, or the text is too long to
send, you get the fixed rules and a line that says so. Permission, expiry and
withdrawal, also one that was started but not finished, are checked after
connecting and before sending, and again before an answer is shown. If
permission is gone you get a denial and no result. Every failure, denial and
Ctrl-C after a request was prepared for sending says whether it was sent, and
`--json` has `sent`. Withdrawal works while the service is thinking, but cannot take back
a request that was sent; other changes to the record wait until the command ends.

The [strict subset](#optional-local-selection) applies with other limits:
request up to 64 KiB, 256 answer tokens, 8192 prompt tokens and 1024 characters
of content. Common model servers send extra fields and need a small adapter.

**Does it help?** Not with the one model tried. On 2026-12-22 Qwen2.5-1.5B-Instruct
ran on 4 CPU cores without network, on fictional findings labeled before the run
by the author of these rules. Nothing about it is in the package.

| Task, with text | Fixed rules | Model |
| --- | --- | --- |
| `order`, 126 comparisons in 6 sets | 84 as labeled | 63 as labeled, the same as chance |
| `duplicates`, 30 pairs, half repeats | undecided on all | called all 30 a duplicate |
| `claims`, 24 items, half unsupported | flagged none | flagged 7, of which 5 were right |

Every answer in this table was valid and took 12 to 23 seconds. Without text, 2 of
6 `order` answers were refused for missing an alias. A larger model may do
better. Use the fixed rules unless you have checked yours on examples you labeled.
