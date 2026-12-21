"""Offline descriptive statistics for frozen, de-identified binary archives."""

import re
from collections import Counter
from hashlib import sha256

MAX_ROWS = 10_000
MAX_BYTES = 512 * 1024
LABEL = rb"([0-9a-f]{8}),(C[0-9]{2}),([01?])"
PREDICTION = LABEL + rb",(scanner|ai|human|unknown),(observation|verified|remediated)"
OUTCOMES = {
    (b"1", b"1"): "tp",
    (b"0", b"1"): "fp",
    (b"0", b"0"): "tn",
    (b"1", b"0"): "fn",
}


def _rows(data, header, pattern):
    if type(data) is not bytes or len(data) > MAX_BYTES or not data.endswith(b"\n"):
        raise ValueError("Invalid archive size or framing")
    if data.count(b"\n") > MAX_ROWS + 1:
        raise ValueError("Too many archive rows")
    first, *lines = data[:-1].split(b"\n")
    if first != header:
        raise ValueError("Wrong archive schema or edition")
    rows = {}
    for line in lines:
        match = re.fullmatch(pattern, line)
        if not match:
            raise ValueError("Invalid archive row")
        case, *fields = match.groups()
        if case in rows:
            raise ValueError("Duplicate case")
        rows[case] = fields
    return rows


def _ratio(numerator, denominator):
    return {
        "numerator": numerator,
        "denominator": denominator,
        "value": numerator / denominator if denominator else None,
    }


def _summary(counts):
    tp, fp, tn, fn = (counts[key] for key in ("tp", "fp", "tn", "fn"))
    scored = tp + fp + tn + fn
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "coverage": _ratio(scored, counts["labels"]),
        "complete": scored == counts["labels"] and not counts["unmatched"],
        "missing": counts["missing"],
        "unmatched": counts["unmatched"],
        "unknown_labels": counts["unknown_labels"],
        "unknown_predictions": counts["unknown_predictions"],
        "declared_basis": {
            key: counts[key] for key in ("scanner", "ai", "human", "unknown")
        },
        "unsupported_verification": counts["verified"],
        "unsupported_remediation": counts["remediated"],
    }


def evaluate(labels, predictions, *, edition, label_sha256):
    """Compare archived decisions only. Caller pins edition and full label bytes."""
    if type(edition) is not bytes or not re.fullmatch(rb"[0-9a-f]{8}", edition):
        raise ValueError("Invalid archive edition")
    truth = _rows(labels, b"labels-v1," + edition, LABEL)
    if (
        not truth
        or type(label_sha256) is not str
        or sha256(labels).hexdigest() != label_sha256
    ):
        raise ValueError("Missing or changed label archive")
    issued = _rows(predictions, b"predictions-v1," + edition, PREDICTION)
    categories = {}
    for case in truth.keys() | issued.keys():
        label = truth.get(case)
        decision = issued.get(case)
        if label and decision and label[0] != decision[0]:
            raise ValueError("Category mismatch")
        category = (label or decision)[0].decode("ascii")
        counts = categories.setdefault(category, Counter())
        if label:
            counts["labels"] += 1
            counts["unknown_labels"] += label[1] == b"?"
        if decision:
            _, prediction, basis, claim = decision
            counts[basis.decode("ascii")] += 1
            counts[claim.decode("ascii")] += 1
            counts["unknown_predictions"] += prediction == b"?"
        if not label:
            counts["unmatched"] += 1
        elif not decision:
            counts["missing"] += 1
        elif outcome := OUTCOMES.get((label[1], decision[1])):
            counts[outcome] += 1

    overall = Counter()
    for counts in categories.values():
        overall.update(counts)
    return {
        "overall": _summary(overall),
        "categories": {key: _summary(categories[key]) for key in sorted(categories)},
    }
