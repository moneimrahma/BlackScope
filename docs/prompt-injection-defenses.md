# Prompt injection defenses

No model, prompt runner, plug-in, MCP client, shell or remote transport is
enabled. There is no free-text interpretation path. Treat even apparently
helpful model responses as hostile.

Snapshot input permits only an exact scoped asset and a nonempty map of
known boolean controls. Scanner prose, website content, redirect instructions,
credentials, proposed policy changes and extra fields invalidate the snapshot.
Authorization metadata never enters the educational renderer.

`assessment.interpretation` is an internal, provider-independent contract:
request `{rule, observed: false}`, response `{rule, classification: "observation"}`.
The rule must match and business impact comes from a local catalog. The current
response is deterministic. There is no provider selection, model usage or tool
dispatch. The tests submit malformed and malicious alternatives; this is not
proof of model robustness or immunity to prompt injection.

Any future provider needs isolated execution, data review, explicit operator
consent, usage accounting and independent evaluation before enabling transport.
