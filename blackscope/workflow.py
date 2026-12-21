import os
from copy import deepcopy
from uuid import uuid4

from .assessment import (
    consistent_cookies,
    declarations,
    demo,
    facts,
    identity,
    report,
    synthetic,
    validate_live,
)
from .collection import collect
from .policy import authorize, digest, exact, now, require, stamp, timestamp
from .reporting import markdown, outline
from .reviewer import check_findings
from .storage import LIMIT, load, regular, save, workspace

ATTESTATIONS = (
    "founder_notified",
    "acknowledged",
    "remediation_confirmed",
    "publication_approved",
)


def pair(first, value, second, other):
    save(first, value)
    try:
        save(second, other)
    except BaseException:
        first.unlink()
        raise


def grant_id(record):
    return digest({"https_grant": record["reference"]})[:32]


def initialize(authorization=None, *, live=False):
    require(not live or authorization is not None)
    current = now()
    record = (
        demo(current) if authorization is None else load(authorization, canonical=False)
    )
    authorize(record, current, live=live)
    key = grant_id(record) if live else uuid4().hex
    folder = workspace(key, create=True)
    context = {
        "assessment_id": key,
        "source": "https"
        if live
        else ("synthetic" if authorization is None else "operator"),
        "authorization": record,
        "opened": stamp(current),
    }
    try:
        save(folder / "authorization.json", context | {"seal": digest(context)})
    except BaseException:
        folder.rmdir()
        raise
    return key


def validate(key):
    folder = workspace(key)
    require(not os.path.lexists(folder / "revoked.json"), "Authorization revoked")
    context = load(folder / "authorization.json")
    require(type(context) is dict)
    live = context.get("source") == "https"
    fields = ("assessment_id", "source", "authorization")
    if live or "seal" in context or "opened" in context:
        exact(context, (*fields, "opened", "seal"))
        require(
            context["seal"]
            == digest({k: v for k, v in context.items() if k != "seal"}),
            "Authorization changed",
        )
        opened = timestamp(context["opened"])
        require(opened <= now())
        authorize(context["authorization"], opened, live=live)
    else:
        exact(context, fields)
    require(
        context["assessment_id"] == key
        and context["source"] in ("synthetic", "operator", "https")
    )
    authorize(context["authorization"], now(), live=live)
    if live:
        require(key == grant_id(context["authorization"]), "HTTPS grant mismatch")
    return folder, context


def revoke(key):
    folder = workspace(key)
    save(folder / "revoked.json", {"assessment_id": key, "revoked": stamp(now())})


def assess(key, snapshot=None):
    folder, context = validate(key)
    require(
        context["source"] != "https", "Live assessments require explicit collection"
    )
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
    metadata = {"declarations": declarations(data)} if "declarations" in data else {}
    record_evidence(folder, context, data["asset"], controls, **metadata)


def collect_once(key, *, confirmed):
    folder, context = validate(key)
    require(
        confirmed is True and context["source"] == "https",
        "Separate HTTPS consent required",
    )
    require(
        not any(
            os.path.lexists(folder / name) for name in ("evidence.json", "receipt.json")
        )
    )
    record = context["authorization"]
    attempt = {
        "assessment_id": key,
        "authorization_sha256": digest(context),
        "started": stamp(now()),
    }
    save(folder / "attempt.json", attempt)

    def current():
        require(validate(key)[1] == context, "Authorization changed during collection")

    controls, transport = collect(record, current)
    current()
    record_evidence(
        folder,
        context,
        record["assets"][0],
        controls,
        resource=record["resource"],
        transport=transport,
        attempt_sha256=digest(attempt),
    )


def record_evidence(folder, context, asset, controls, **metadata):
    current = now()
    authorize(context["authorization"], current, live=context["source"] == "https")
    evidence = {
        "assessment_id": context["assessment_id"],
        "asset": asset,
        "timestamp": stamp(current),
        "source": context["source"],
        "authorization_sha256": digest(context),
        "controls": controls,
        **metadata,
    }
    pair(
        folder / "evidence.json",
        evidence,
        folder / "receipt.json",
        {"sha256": digest(evidence)},
    )


def review(key, *, mock=False):
    folder, context = validate(key)
    evidence = load(folder / "evidence.json")
    live = context["source"] == "https"
    exact(
        evidence,
        (
            "assessment_id",
            "asset",
            "timestamp",
            "source",
            "authorization_sha256",
            "controls",
            *(
                ("declarations",)
                if context["source"] == "operator" and "declarations" in evidence
                else ()
            ),
            *(("transport", "attempt_sha256", "resource") if live else ()),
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
    require(
        timestamp(context.get("opened", evidence["timestamp"])) <= observed <= now()
    )
    authorize(context["authorization"], observed, live=live)
    if live:
        attempt = load(folder / "attempt.json")
        exact(attempt, ("assessment_id", "authorization_sha256", "started"))
        require(
            attempt["assessment_id"] == key
            and evidence["resource"] == context["authorization"]["resource"]
            and digest(attempt) == evidence["attempt_sha256"]
            and attempt["authorization_sha256"] == digest(context)
            and timestamp(context["opened"])
            <= timestamp(attempt["started"])
            <= observed
        )
        transport = evidence["transport"]
        exact(transport, ("protocol", "certificate_expires"))
        require(
            transport["protocol"] in ("TLSv1.2", "TLSv1.3")
            and timestamp(transport["certificate_expires"]) > observed
        )
    facts(
        {"asset": evidence["asset"], "controls": evidence["controls"]},
        context["authorization"],
    )
    if live:
        validate_live(evidence["controls"], evidence["resource"])
    if "declarations" in evidence:
        require(evidence["declarations"] == declarations(evidence))
    result = report(deepcopy(evidence), mock=mock)
    check_findings(context, evidence, result)
    return folder, context, result


def comparison(first, second):
    _, old_context, old = first
    _, new_context, new = second
    require(
        old["date"] < new["date"]
        and old["scope"] == new["scope"]
        and old_context["source"] == new_context["source"]
        and all(
            old_context["authorization"][field] == new_context["authorization"][field]
            for field in (
                "organization",
                "owner",
                "assets",
                "exclusions",
                "activities",
                "disclosure",
            )
        ),
        "Require chronological observations with matching owner, scope, source and disclosure terms",
    )
    before, after = old["observations"], new["observations"]
    consistent_cookies(before)
    consistent_cookies(after)
    changes = {}
    for rule in sorted(before.keys() | after.keys()):
        if rule not in before or rule not in after:
            status = "unknown"
        elif before[rule] == after[rule]:
            status = "unchanged" if after[rule] else "still observed"
        else:
            status = "indicator now present" if after[rule] else "new gap"
        changes[rule] = {
            "finding_id": identity(old_context["source"], old["scope"], rule),
            "before": before.get(rule),
            "after": after.get(rule),
            "status": status,
        }
    for _, context, result in (first, second):
        require(
            validate(result["assessment_id"])[1] == context, "Authorization changed"
        )
    return {
        "before": old["assessment_id"],
        "after": new["assessment_id"],
        "before_evidence": old["evidence_sha256"],
        "after_evidence": new["evidence_sha256"],
        "controls": changes,
        "limitations": "Recorded control changes only. Not independently verified remediation or proof of reduced risk.",
    }


def compare(before, after):
    return comparison(review(before), review(after))


def write_report(key):
    folder, _, result = review(key)
    pair(folder / "report.json", result, folder / "report.md", markdown(result))
    return digest(result)


def reviewed_report(key, fingerprint):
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
    return folder, context, result


def approve(key, rule, fingerprint, *, after=None, after_sha256=None, **attestations):
    exact(attestations, ATTESTATIONS)
    require(
        all(value is True for value in attestations.values()),
        "Missing human attestation",
    )
    folder, context, result = reviewed_report(key, fingerprint)
    finding = f"{key}-{rule}"
    require(
        any(item["id"] == finding for item in result["findings"]), "No such observation"
    )
    require(
        (after is None) == (after_sha256 is None),
        "Supply both follow-up ID and fingerprint",
    )
    if after is not None:
        follow_up = reviewed_report(after, after_sha256)
        changes = comparison((folder, context, result), follow_up)
        require(
            changes["controls"][rule]["status"] == "indicator now present",
            "No supporting follow-up observation",
        )
    require(validate(key)[1] == context, "Authorization changed during review")
    approved_at = now()
    authorize(context["authorization"], approved_at, live=context["source"] == "https")
    approval = {
        "finding": finding,
        "report_sha256": fingerprint,
        **attestations,
        "remediation_status": "operator-confirmed-closed",
        "verification": "observation",
        "timestamp": stamp(approved_at),
    }
    if after is not None:
        require(validate(after)[1] == follow_up[1], "Follow-up authorization changed")
        authorize(
            follow_up[1]["authorization"],
            approved_at,
            live=context["source"] == "https",
        )
        approval.update(after=after, after_sha256=after_sha256)
    pair(
        folder / "approval.json",
        approval,
        folder / "education.md",
        outline(
            rule,
            synthetic=context["source"] == "synthetic",
            live=context["source"] == "https",
            improved=after is not None,
        ),
    )
