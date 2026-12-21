# Retrospective archive check

From the checkout, call `scripts.archive.evaluate(labels, predictions,
edition=edition, label_sha256=digest)` in Python. This is a development
utility, not an installed command. It accepts two in-memory byte strings,
never paths, raw tool output, application data or free text. Do not commit
archives. There is no connection to assessment, review or publication.

Use one already published prediction set per call. Before comparing it,
independently freeze the full de-identified reference table, category mapping
and edition. Pass the trusted lowercase SHA-256 hex string of those exact
label bytes and the eight lowercase hex ASCII bytes identifying the edition.
Do not derive the expected digest from the candidate at evaluation time.
These checks detect mismatches, not dishonest provenance, incorrect mappings
or omissions in the original reference. Confirm prediction provenance and
edition independently too. Never infer negatives from silence.

Each table is strict ASCII, LF after every line including the last, at most
512 KiB and 10,000 rows plus header. The following shows the field order
with placeholders, not literal column headings:

```text
labels-v1,<edition>
<id>,<category>,<label>
```

```text
predictions-v1,<edition>
<id>,<category>,<prediction>,<basis>,<claim>
```

- Use unique opaque eight-digit lowercase hex IDs and `C00`–`C99` coarse
  category codes shared by both tables. One case, one category. Labels and
  predictions are `1` (positive), `0` (negative) or `?` (unknown).
- Basis is `scanner`, `ai`, `human` (archive documents human support)
  or `unknown`. Claim is `observation`, `verified` or `remediated`.
  These are untrusted declarations. Every verification or remediation claim
  counts as unsupported by this format, even with human support or a correct
  prediction. Basis and claim counts include **all** issued rows, even extras.
  No assertion changes a label, earns extra credit or authorizes action.
- Empty reference, repeated IDs on either side, category conflicts, changed
  labels, wrong versions or malformed input raise `ValueError` without a score.
  Header-only predictions are valid: all reference rows are missing decisions.

`overall` pools cases; `categories` gives the same statistics per code.
Only matched known pairs enter TP, FP, TN, FN, precision `TP/(TP+FP)` and
recall `TP/(TP+FN)`. Coverage is scored pairs / all reference rows. Each
ratio includes numerator, denominator and value (`None` for zero denominator).
`missing` counts references without predictions; `unmatched` counts extra
predictions. Unknown counts apply independently to each table and may overlap
with these counts or each other. `complete` requires full coverage and no
extra predictions; it says nothing about evidence quality. Partial scores can
be selection-biased. Keep counts and coverage with any interpretation.

Results describe agreement with archived labels only, **not BlackScope
detection performance**. Aggregates can still disclose small groups. Keep
them private. The unit checks are arithmetic and boundary regressions, not
additional cases in the [synthetic benchmark](benchmark.md).
