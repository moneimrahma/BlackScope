# Prompt injection defenses

No model, prompt runner, plug-in, MCP client, shell or model transport is
enabled. There is no free-text interpretation path. Treat even apparently
helpful model responses as hostile.

Snapshot input permits only an exact scoped asset and a nonempty map of
known boolean controls. Scanner prose, website content, redirect instructions,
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

Any future provider needs isolated execution, data review, explicit operator
consent, usage accounting and independent evaluation before enabling transport.
