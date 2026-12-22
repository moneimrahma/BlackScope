"""Fail closed on unsupported proposals. This is not independent verification."""

from .assessment import (
    CONDITIONS,
    IMPACT,
    LIVE_DEFAULT,
    LIVE_GAPS,
    OFFLINE_GAP,
    RULES,
    consistent_cookies,
    reasoning,
    report_context,
)
from .guidance import OVERVIEW, detail, overview
from .policy import digest, require, scope


def check_findings(context, evidence, result):
    source = context["source"]
    live = source in ("https", "lab")
    asset = evidence["asset"]
    scope(context["authorization"], asset)
    resource = context["authorization"]["resource"] if live else asset
    key = context["assessment_id"]
    controls = evidence["controls"]
    consistent_cookies(controls)
    pending = {rule for rule, value in controls.items() if value is False}
    expected_context = report_context(evidence) | {
        "summary": (
            f"{len(pending)} marker gaps across {len(controls)} controls from one HTTPS response. No verified findings."
            if live
            else f"{len(pending)} observations across {len(controls)} supplied controls. No verified findings."
        ),
        "verification": "Neither independently verified findings nor verified remediation can be established from these observations.",
    }
    require(
        type(result) is dict
        and "findings" in result
        and {k: v for k, v in result.items() if k not in ("findings", *OVERVIEW)}
        == expected_context,
        "Unsupported report claims",
    )
    require(
        key == evidence["assessment_id"] == result["assessment_id"]
        and source == evidence["source"]
        and resource == evidence.get("resource", asset) == result["scope"]
        and result["evidence_sha256"] == digest(evidence)
        and result["observations"] == controls
        and result.get("declarations", []) == evidence.get("declarations", []),
        "Review scope or evidence mismatch",
    )
    proposals = result["findings"]
    require(type(proposals) is list and len(proposals) == len(pending))
    for item in proposals:
        require(type(item) is dict and type(item.get("rule")) is str)
        rule = item["rule"]
        require(rule in pending, "Unsupported or duplicate finding")
        pending.remove(rule)
        suspected = rule in {"https", "certificate_valid", "secure"}
        if suspected:
            kind = "potential security issue"
        elif rule in {
            "security_policy",
            "security_contact",
            "privacy_notice",
            "version_minimized",
        }:
            kind = "informational observation"
        else:
            kind = "hardening recommendation"
        category, title, remedy = RULES[rule]
        expected = {
            "rule": rule,
            "category": category,
            "id": f"{key}-{rule}",
            "assessment_id": key,
            "finding_id": digest([source, resource, rule]),
            "affected_component": asset,
            "source": source,
            "evidence": f"evidence.json#/controls/{rule}",
            "title": title,
            "classification": kind,
            "severity": "low" if suspected else "informational",
            "confidence": "medium" if live else "low",
            "assessment_level": "suspected weakness (unverified)"
            if suspected
            else "configuration observation (unverified)",
            "verification": "observation",
            "review_status": "awaiting human review",
            "publication_approved": False,
            "remediation_status": "pending",
            "remediation": remedy,
            "business_impact": IMPACT[category],
            "risk_condition": CONDITIONS[rule],
            "unknown": "Applicability, other safeguards and actual customer exposure were not verified.",
            "description": LIVE_GAPS.get(rule, LIVE_DEFAULT) if live else OFFLINE_GAP,
            "context": reasoning(evidence, rule),
            **detail(rule, live=live),
        }
        require(
            item == expected and item["publication_approved"] is False,
            "Finding failed evidence review",
        )
    require(
        {k: result.get(k) for k in OVERVIEW} == overview(result, source),
        "Unsupported report claims",
    )
