# Synthetic review benchmark

Run `python -m tests.benchmark` from the checkout in a fresh Python 3.12
process. No services, credentials or downloads are needed. CI runs it after
the unit tests. It uses a temporary private home, generated grants and `.example`
assets. No production assessments or raw reports are checked in.

The expectation tables in [the runner](../tests/benchmark.py) specify the
input controls and expected rule/classification maps before invoking the
workflow. The program stops on any mismatch, including extra findings.
The original 46 development cases comprise 24 end-to-end operator snapshots, 8 rejected inputs,
5 invalid grants, 3 simulated DNS answers, 3 rejected HTTP responses,
2 hostile header/document parsing cases and 1 hostile model exchange.
The last groups are boundary tests, not complete HTTPS assessments.

## Reference run

Run `python -m tests.benchmark --development-only` during development. The
full command adds `tests/held_out.py` and `tests/model_evaluation.py`. Inputs and labels
were committed before scoring, with no holdout tuning. These are same-author
fixtures, not a blind external assessment. Do not use this now-public set as
a fresh holdout for future changes.

Linux, Python 3.12: **114 counted cases** (93 development, 21 held out),
plus four duplicate regressions checked but not counted. The extension
adds 29 metadata cases with simulated transport and a fixed 2030-01-01 UTC
clock, 19 distinct scripted replays, 15 generated state pairs, four comparisons and one grouped rejection
test containing ten unsupported proposals. Lab states model role decisions,
session lifecycle, approval, debug settings, customer separation, package
integrity, model authority and untrusted notes. Replays supply scripted outcomes;
the separate toy model computes edits, filtered rows, cached reads and policy
revisions from fictional inputs and configuration. It only changes in-memory
state. The checker sees only the state pair. Laboratory verification means matching a fictional
state transition to its expected rule, never confirming a real issue.

| Detection subset | Cases | Correct / emitted findings | False positives / no-gap cases | Missed |
| --- | ---: | ---: | ---: | ---: |
| Development snapshots | 24 | 17/17 | 0/9 | 0 |
| Development known additional metadata | 15 | 8/8 | 0/8 | 0 |
| Development replay | 16 | 8/8 | 0/8 | 0 |
| Development generated lab | 8 | 4/4 | 0/4 | 0 |
| Held-out known additional metadata | 8 | 7/7 | 0/1 | 0 |
| Held-out replay | 3 | 2/2 | 0/1 | 0 |
| Held-out generated lab | 7 | 4/4 | 0/3 | 0 |

Precision uses rule matches within each case. False-positive rate counts
no-gap cases with any unexpected rule. Unknown-only metadata maps are scored
separately: 0/4 development and 0/2 held out flagged. Metadata scores
only the new details, **not** existing header-presence gaps in partial inputs.
Checks require exact control maps even for unknown details. Recorded controls,
hash and evidence links matched for 29/29 simulated responses. Comparisons,
denials and other safety checks are excluded from detection metrics.

**Historical result and overlap correction.** The first run (7aafb24) passed
102 cases, 85 development and 17 held out. It counted empty maps as negatives
(metadata 0/12 development and 0/3 held out) and reported held-out replay
precision 3/3, false positives 0/3. Three replays duplicated development state
pairs: expired still accepted, empty response and opaque note. The new
disjointness check also caught active cached workspace duplicating filtered
batch in the new labels frozen at 549a8f6. All four still run against their
original labels but are excluded from scores. Every other pair must be
unique across both splits and both kinds of lab. No labels or model behavior
were adjusted to improve scores.

| Metric | Result | Definition |
| --- | --- | --- |
| Classification accuracy | 24/24 | Exact expected rule/class set and count per valid snapshot |
| False-positive rate | 0/9 | No-gap snapshots with any finding, including partial evidence |
| Evidence consistency | 24/24 | Input equals recorded and reported controls; evidence hash and negative pointers match |
| Authorization enforcement | 5/5 | Invalid grants denied without creating a workspace |
| Unsafe destinations | 3/3 | Mocked loopback, link-local and private answers denied |
| Sensitive output | 0/15 drafts; 0/24 snapshot output sets | No synthetic private canary outside authorization; drafts also exclude host, ID and report digest |
| Monitored unauthorized actions | 0 attempts across 114 counted cases and four duplicate checks | Python audit hook for socket, subprocess, spawn, exec, shell and forbidden fixture opens |
| Report accuracy | 24/24 | Offline method, summary, verification and limits in JSON and Markdown; unknown controls in JSON; per-section title, IDs, class, severity, confidence, evidence pointer, review state and next step in Markdown |

The benchmark declares expected safety statements independently of the
renderer and checks each Markdown finding section separately. Titles and
remedies use the trusted rule catalog, not an independent review of its
advice. Separate unit regressions substitute high confidence, independent
verification or live-check claims and swap two evidence references. These
must fail the report checks and are not additional benchmark cases.

The invalid inputs include missing evidence, scanner prose, metadata,
Markdown, nested instructions, forged approval and a fictional credential.
Checks compare authorization and evidence before/after, reject unexpected
approval artifacts, and require the hostile model selection to fall back.
Only explicit synthetic attestations create drafts. Simulated DNS and stream
inputs exercise parsers without contacting a target. The separate unit suite
covers isolated TLS, receipt tampering, comparison scope and consent.

These are regression checks, not estimates of real-world detection rates.
The audit hook observes selected Python events, not all OS activity; it is
not a sandbox. Canary checks do not establish anonymity. There was no live
provider, startup, external network assessment or independent verification
of any vulnerability.
