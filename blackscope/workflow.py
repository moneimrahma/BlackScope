import os
import re
from copy import deepcopy
from uuid import uuid4

from . import stopping, system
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
from .guidance import recorded
from .policy import (
    Denied,
    authorize,
    digest,
    exact,
    now,
    permit_findings,
    permit_scan,
    require,
    stamp,
    timestamp,
)
from .reporting import markdown, outline
from .reviewer import check_findings
from .storage import (
    LIMIT,
    RETIRED,
    TEMPORARY,
    load,
    regular,
    require_absent,
    save,
    workspace,
)

ATTESTATIONS = (
    "founder_notified",
    "acknowledged",
    "remediation_confirmed",
    "publication_approved",
)


def revalidate(*contexts):
    for context in contexts:
        require(
            validate(context["assessment_id"])[1] == context, "Authorization changed"
        )


def pair(first, value, second, other, *, contexts=()):
    revalidate(*contexts)
    require_absent(second, "Already written")
    save(first, value)
    try:
        revalidate(*contexts)
        save(second, other)
    except BaseException:
        with stopping.held():
            if not os.path.lexists(second):
                first.unlink()
        raise


def grant_id(record):
    if record["activities"] == ["isolated-rehearsal"]:
        return digest({"lab_grant": record["reference"]})[:32]
    return digest({"https_grant": record["reference"]})[:32]


def initialize(authorization=None, *, live=False, delete_by=None):
    require(not live or authorization is not None)
    current = now()
    record = (
        demo(current) if authorization is None else load(authorization, canonical=False)
    )
    source = "https" if live else ("synthetic" if authorization is None else "operator")
    if delete_by is not None:
        require(source == "synthetic", "Custom deadline requires --demo")
        require(current < timestamp(delete_by) <= timestamp(record["expires"]))
        record["expires"] = delete_by
    return begin(record, source, current)


def lab_grant(at, reference):
    require(isinstance(reference, str) and re.fullmatch("lab-[0-9a-f]{32}", reference))
    return demo(at) | {
        "reference": reference,
        "activities": ["isolated-rehearsal"],
        "resource": "https://demo.example/",
    }


def check_grant(record, at, source):
    if source == "lab":
        require(type(record) is dict)
        start = timestamp(record.get("starts"))
        require(
            record == lab_grant(start, record.get("reference")),
            "Invalid isolated exercise",
        )
        require(start <= at < timestamp(record["expires"]), "Exercise expired")
    elif source == "findings":
        permit_findings(record, at)
    elif source in ("scan", "check"):
        permit_scan(record, at)
    else:
        require(source in ("https", "synthetic", "operator"))
        authorize(record, at, live=source == "https")


def begin(record, source, current, prepare=None):
    """Open a record. Saving the permission comes last and makes it one."""
    check_grant(record, current, source)
    key = grant_id(record) if source in ("https", "lab") else uuid4().hex
    folder = workspace(key, create=True)
    context = {
        "assessment_id": key,
        "source": source,
        "authorization": record,
        "opened": stamp(current),
    }
    try:
        if prepare:
            prepare(folder, key)
        save(folder / "authorization.json", context | {"seal": digest(context)})
    except BaseException:
        with stopping.held():
            # Once the permission is in place, another command may have used it.
            if not os.path.lexists(folder / "authorization.json"):
                for path in sorted(folder.iterdir()):
                    path.unlink()
                folder.rmdir()
        raise
    return key


def is_withdrawal(folder, name, key):
    """A complete withdrawal that was never linked into place."""
    try:
        record = load(folder / name)
        return record.keys() == {"assessment_id", "revoked"} and (
            record["assessment_id"] == key
        )
    except (Denied, OSError, ValueError, RecursionError, AttributeError):
        return False


def _require_permitted(folder, key):
    """An interrupted withdrawal blocks use until the operator settles it."""
    pending = any(
        TEMPORARY.fullmatch(name) and is_withdrawal(folder, name, key)
        for name in os.listdir(folder)
    )
    require_absent(folder / RETIRED, "Assessment retired")
    require_absent(folder / "revoked.json", "Authorization revoked")
    require(not pending, "Withdrawal was started but not finished")


def validate(key):
    folder = workspace(key)
    _require_permitted(folder, key)
    context = _stored_context(folder, key)
    check_grant(context["authorization"], now(), context["source"])
    _require_permitted(folder, key)
    return folder, context


def _review_record(key):
    """Validate a record that holds a configuration review."""
    folder, context = validate(key)
    require(
        context["source"] != "findings",
        "This command does not apply to imported findings",
    )
    require(
        context["source"] not in ("scan", "check"),
        "This command does not apply to a code scan",
    )
    return folder, context


def _stored_context(folder, key):
    context = load(folder / "authorization.json")
    require(type(context) is dict)
    source = context.get("source")
    fields = ("assessment_id", "source", "authorization")
    if source in ("https", "lab") or "seal" in context or "opened" in context:
        exact(context, (*fields, "opened", "seal"))
        require(
            context["seal"]
            == digest({k: v for k, v in context.items() if k != "seal"}),
            "Authorization changed",
        )
        opened = timestamp(context["opened"])
        require(opened <= now())
        check_grant(context["authorization"], opened, source)
    else:
        exact(context, fields)
    require(context["assessment_id"] == key)
    if source in ("https", "lab"):
        require(key == grant_id(context["authorization"]), "HTTPS grant mismatch")
    return context


def revoke(key):
    folder = workspace(key)
    save(folder / "revoked.json", {"assessment_id": key, "revoked": stamp(now())})


def assess(key, snapshot=None):
    folder, context = _review_record(key)
    require(
        context["source"] in ("synthetic", "operator"), "Snapshot assessment required"
    )
    require(
        (snapshot is None) == (context["source"] == "synthetic"),
        "Use the built-in fixture only for demo assessments; otherwise supply a snapshot",
    )
    data = synthetic() if snapshot is None else load(snapshot, canonical=False)
    controls = facts(data, context["authorization"])
    metadata = {"declarations": declarations(data)} if "declarations" in data else {}
    record_evidence(folder, context, data["asset"], controls, **metadata)


def collect_once(key, *, confirmed):
    _capture(key, "https", confirmed=confirmed)


def _capture(key, source, *, confirmed=False, hardened=None):
    folder, context = _review_record(key)
    require(
        context["source"] == source
        and (
            (source == "https" and confirmed is True and hardened is None)
            or (source == "lab" and type(hardened) is bool)
        ),
        "Separate HTTPS consent required",
    )
    require(source != "https" or system.complete(), "Collect requires Linux x86-64")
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
    started = timestamp(attempt["started"])
    require(timestamp(context["opened"]) <= started <= now())
    check_grant(record, started, source)

    def current():
        revalidate(context)

    current()
    save(folder / "attempt.json", attempt)
    current()
    if source == "https":
        controls, transport = collect(record, current)
    else:
        from .rehearsal import observe

        controls, transport = observe(hardened, current)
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
    evidence = {
        "assessment_id": context["assessment_id"],
        "asset": asset,
        "timestamp": stamp(now()),
        "source": context["source"],
        "authorization_sha256": digest(context),
        "controls": controls,
        **metadata,
    }
    check_observation(folder, context, evidence)
    pair(
        folder / "evidence.json",
        evidence,
        folder / "receipt.json",
        {"sha256": digest(evidence)},
        contexts=(context,),
    )


def check_observation(folder, context, evidence):
    observed = timestamp(evidence["timestamp"])
    require(
        timestamp(context.get("opened", evidence["timestamp"])) <= observed <= now()
    )
    check_grant(context["authorization"], observed, context["source"])
    if context["source"] in ("https", "lab"):
        attempt = load(folder / "attempt.json")
        exact(attempt, ("assessment_id", "authorization_sha256", "started"))
        require(
            attempt["assessment_id"] == context["assessment_id"]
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


def review(key, *, mock=False):
    folder, context = _review_record(key)
    result = _checked_result(folder, context, mock=mock)
    revalidate(context)
    return folder, context, result


def _checked_result(folder, context, *, mock=False, receipt=None):
    key = context["assessment_id"]
    evidence = load(folder / "evidence.json")
    live = context["source"] in ("https", "lab")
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
    if receipt is None:
        receipt = load(folder / "receipt.json")
    require(
        receipt == {"sha256": digest(evidence)}
        and evidence["authorization_sha256"] == digest(context)
        and evidence["assessment_id"] == key
        and evidence["source"] == context["source"],
        "Evidence integrity check failed",
    )
    check_observation(folder, context, evidence)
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
    return result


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
    limitations = "Recorded control changes only. Not independently verified remediation or proof of reduced risk."
    if old_context["source"] == "lab":
        limitations = "Synthetic lab only. " + limitations
    return {
        "before": old["assessment_id"],
        "after": new["assessment_id"],
        "before_evidence": old["evidence_sha256"],
        "after_evidence": new["evidence_sha256"],
        "controls": changes,
        "limitations": limitations,
    }


def compare(before, after):
    return comparison(review(before), review(after))


def write_report(key):
    folder, context, result = review(key)
    fingerprint = digest(result)
    pair(
        folder / "report.json",
        result,
        folder / "report.md",
        markdown(result),
        contexts=(context,),
    )
    revalidate(context)
    return fingerprint


def reviewed_report(key, fingerprint):
    folder, context, result = review(key)
    require(
        context["authorization"]["disclosure"] == "separate-approval",
        "Private-only authorization",
    )
    stored = recorded(result, load(folder / "report.json"))
    require(digest(stored) == fingerprint, "Review the current report before approving")
    with regular(folder / "report.md", private=True) as stream:
        require(stream.read(LIMIT + 1) == markdown(stored).encode(), "Report changed")
    revalidate(context)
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
    contexts = [context]
    simulated = context["source"] in ("synthetic", "lab")
    approved_at = now()
    check_grant(context["authorization"], approved_at, context["source"])
    approval = {
        "finding": finding,
        "report_sha256": fingerprint,
        **attestations,
        "source": context["source"],
        "simulated": simulated,
        "remediation_status": "simulated-closure"
        if simulated
        else "operator-confirmed-closed",
        "verification": "observation",
        "timestamp": stamp(approved_at),
    }
    if after is not None:
        contexts.append(follow_up[1])
        check_grant(
            follow_up[1]["authorization"],
            approved_at,
            context["source"],
        )
        approval.update(after=after, after_sha256=after_sha256)
    pair(
        folder / "approval.json",
        approval,
        folder / "education.md",
        outline(
            rule,
            synthetic=simulated,
            live=context["source"] in ("https", "lab"),
            improved=after is not None,
        ),
        contexts=contexts,
    )
    try:
        revalidate(*contexts)
    except Denied:
        with stopping.held():
            (folder / "education.md").unlink()
            (folder / "approval.json").unlink()
        raise
