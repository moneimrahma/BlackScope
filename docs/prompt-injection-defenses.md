# Prompt injection defenses

No model, prompt runner, plug-in, MCP client, shell or model transport is
enabled. There is no free-text interpretation path. Treat even apparently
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
negative observation. It prints only `{"rule":"hsts","observed":false,
"choices":["impact","limits","remedy"]}`. This still reveals a control gap:
keep the request private. No automated handoff, endpoint, key or provider
runtime is supported. Callable external provider adapters are deferred;
transport stays disabled. During development use only synthetic responses.

To simulate an external provider locally, place
`{"rule":"hsts","choice":"remedy","tokens":"24"}` in a private 0600 file
outside Git. Repeat the command adding `--response FILE`. An isolated provider
can only choose which trusted explanation to show; no prose is imported.
The CLI displays unverified token usage (canonical decimal string of up to
eight digits or null if unavailable), not a billing record. Invalid, oversized
or missing responses and unsafe response paths (including symlink cycles)
return deterministic limitations instead. A malformed
internal mock still fails closed. Neither path changes the report. Any future
transport requires separate consent, data review and independent evaluation.
