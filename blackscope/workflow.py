from uuid import uuid4

from .assessment import demo, facts, report, synthetic
from .policy import authorize, digest, exact, now, require, stamp, timestamp
from .reporting import markdown, outline
from .storage import LIMIT, load, regular, save, workspace

ATTESTATIONS = (
    "founder_notified",
    "acknowledged",
    "remediation_confirmed",
    "publication_approved",
)


def initialize(authorization=None):
    current = now()
    record = (
        demo(current) if authorization is None else load(authorization, canonical=False)
    )
    authorize(record, current)
    key = uuid4().hex
    folder = workspace(key, create=True)
    save(
        folder / "authorization.json",
        {
            "assessment_id": key,
            "source": "synthetic" if authorization is None else "operator",
            "authorization": record,
        },
    )
    return key


def validate(key):
    folder = workspace(key)
    context = load(folder / "authorization.json")
    exact(context, ("assessment_id", "source", "authorization"))
    require(
        context["assessment_id"] == key
        and context["source"] in ("synthetic", "operator")
    )
    authorize(context["authorization"], now())
    return folder, context


def assess(key, snapshot=None):
    folder, context = validate(key)
    require(
        (snapshot is None) == (context["source"] == "synthetic"),
        "Use the built-in fixture only for demo assessments; otherwise supply a snapshot",
    )
    data = (
        synthetic()
        if snapshot is None
        else load(snapshot, private=False, canonical=False)
    )
    controls = facts(data, context["authorization"])
    current = now()
    authorize(context["authorization"], current)
    evidence = {
        "assessment_id": key,
        "asset": data["asset"],
        "timestamp": stamp(current),
        "source": context["source"],
        "authorization_sha256": digest(context),
        "controls": controls,
    }
    save(folder / "evidence.json", evidence)
    save(folder / "receipt.json", {"sha256": digest(evidence)})


def review(key):
    folder, context = validate(key)
    evidence = load(folder / "evidence.json")
    exact(
        evidence,
        (
            "assessment_id",
            "asset",
            "timestamp",
            "source",
            "authorization_sha256",
            "controls",
        ),
    )
    require(
        load(folder / "receipt.json") == {"sha256": digest(evidence)}
        and evidence["authorization_sha256"] == digest(context)
        and evidence["assessment_id"] == key
        and evidence["source"] == context["source"],
        "Evidence integrity check failed",
    )
    observed = timestamp(evidence["timestamp"])
    require(observed <= now())
    authorize(context["authorization"], observed)
    facts(
        {"asset": evidence["asset"], "controls": evidence["controls"]},
        context["authorization"],
    )
    return folder, context, report(evidence)


def write_report(key):
    folder, _, result = review(key)
    save(folder / "report.json", result)
    save(folder / "report.md", markdown(result))
    return digest(result)


def approve(key, rule, fingerprint, **attestations):
    exact(attestations, ATTESTATIONS)
    require(
        all(value is True for value in attestations.values()),
        "Missing human attestation",
    )
    folder, context, result = review(key)
    require(
        context["authorization"]["disclosure"] == "separate-approval",
        "Private-only authorization",
    )
    require(
        digest(result) == fingerprint and load(folder / "report.json") == result,
        "Review the current report before approving",
    )
    with regular(folder / "report.md", private=True) as stream:
        require(stream.read(LIMIT + 1) == markdown(result).encode(), "Report changed")
    finding = f"{key}-{rule}"
    require(
        any(item["id"] == finding for item in result["findings"]), "No such observation"
    )
    approval = {
        "finding": finding,
        "report_sha256": fingerprint,
        **attestations,
        "remediation_status": "operator-confirmed-closed",
        "verification": "observation",
        "timestamp": stamp(now()),
    }
    save(folder / "approval.json", approval)
    save(
        folder / "education.md",
        outline(rule, synthetic=context["source"] == "synthetic"),
    )
