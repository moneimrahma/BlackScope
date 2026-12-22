from .assessment import IMPACT, RULES
from .guidance import totals
from .policy import require


def _original_markdown(report):
    """Frozen rendering of unversioned reports. Saved copies are checked against it."""
    transport = report.get("transport")
    details = (
        f"\nNegotiated {transport['protocol']}; certificate expires {transport['certificate_expires']}.\n\n{report['expiry_review']}\n"
        if transport
        else ""
    )
    positive = ", ".join(RULES[k][1] for k, v in report["observations"].items() if v)
    unknown = ", ".join(RULES[k][1] for k in report["unknown_controls"])
    text = f"""# BlackScope · Private review

## Executive summary

{report["summary"]}

**Authorized scope reviewed:** `{report["scope"]}` · {report["date"]}

**Assessment:** `{report["assessment_id"]}`

**Evidence SHA-256:** `{report["evidence_sha256"]}`

**Method:** {report["method"]}{details}

**Limits:** {report["limitations"]}

**Verification:** {report["verification"]}

**Responsible disclosure:** {report["disclosure"]}

## Observations

Positive indicators (not assurance): {positive or "none"}.

Unknown or not assessed: {unknown or "none omitted"}.

## Findings by severity and confidence
"""
    if not report["findings"]:
        text += "\nNo explicit gaps recorded.\n"
    for item in report["findings"]:
        text += f"""
### {item["title"]}

`{item["id"]}` · {item["severity"]} severity · {item["confidence"]} confidence · {item["classification"]}

Stable ID: `{item["finding_id"]}` · {item["review_status"]}

{item["description"]}

{item["assessment_level"]}. {item["context"]}

**Business impact:** {item["business_impact"]} {item["risk_condition"]}

**Unknown:** {item["unknown"]}

**Next step ({item["remediation_status"]}):** {item["remediation"]}

Evidence: `{item["evidence"]}`. Private at report creation.
"""
    return text


def _names(rules):
    return "".join(f"- {RULES[rule][1]}\n" for rule in rules)


def markdown(report):
    if "schema" not in report:
        return _original_markdown(report)
    overview = report["executive_summary"]
    transport = report.get("transport")
    connection = (
        f"\n**Connection:** Negotiated {transport['protocol']}; certificate expires {transport['certificate_expires']}. {report['expiry_review']}\n"
        if transport
        else ""
    )
    positive = [rule for rule, value in report["observations"].items() if value]
    text = f"""# BlackScope · Private review

Private. Share only with people the owner has agreed to. Not approved for publication.

## Executive summary

**What matters:** {overview["what_matters"]}

**First action:** {overview["first_action"]}

**What was not checked:** {overview["not_checked"]}

{totals(report)}

## About this review

**Authorized scope reviewed:** `{report["scope"]}` · {report["date"]}

**Assessment:** `{report["assessment_id"]}`

**Evidence SHA-256:** `{report["evidence_sha256"]}`

**Method:** {report["method"]}
{connection}
**Limits:** {report["limitations"]}

**Verification:** {report["verification"]}

**Responsible disclosure:** {report["disclosure"]}

**After a change:** {report["recheck"]}

## Observations to decide on
"""
    if not report["findings"]:
        text += "\nNothing to decide on was recorded.\n"
    for item in report["findings"]:
        context = f" {item['context']}" if item["context"] else ""
        text += f"""
### {item["title"]}

`{item["id"]}` · {item["severity"]} severity · {item["confidence"]} confidence · {item["classification"]}

Stable ID: `{item["finding_id"]}` · {item["review_status"]}

**What was recorded:** {item["description"]}{context}

Evidence: `{item["evidence"]}` (kept by the reviewer). Private at report creation.

**Why it may matter:** {item["business_impact"]} {item["risk_condition"]}

**Confidence:** {item["confidence_basis"]} Status: {item["assessment_level"]}.

**Next step ({item["remediation_status"]}):** {item["remediation"]}

**This may not apply if:** {item["may_not_apply"]}

**How to check the change:** {item["verify_change"]}

**Unknown:** {item["unknown"]}
"""
    if report["unknown_controls"]:
        text += "\n## Not recorded, so unknown\n\n" + _names(report["unknown_controls"])
    if positive:
        text += (
            "\n## Recorded as present\n\nAn indicator was present. This is not assurance that it works.\n\n"
            if transport
            else "\n## Reported as in place\n\nThe supplied answers say these are in place. BlackScope did not check them.\n\n"
        )
        text += _names(positive)
    return text


def outline(rule, *, synthetic, live=False, improved=False):
    require(rule in RULES)
    category, title, remedy = RULES[rule]
    context = (
        "Synthetic exercise. All participation, consent and closure are simulated."
        if synthetic
        else "Operator-supplied snapshot."
    )
    if live and not synthetic:
        context = (
            "Single authorized HTTPS response. Limited configuration markers only."
        )
    method = (
        "Explain the limits of a single HTTPS response."
        if live
        else "Explain the authorized snapshot review. We did not test a live system."
    )
    observation = (
        "the expected marker was not consistently observed"
        if live
        else "the snapshot marked this control as not met"
    )
    change = (
        (
            "The later review recorded the expected marker."
            if live
            else "The later snapshot marked this control as met."
        )
        if improved
        else "No before-and-after evidence included."
    )
    return f"""# Hacking Your Startup · {title}

Opening hook: What can one configuration check tell a founder, and what can it miss?

{context}

1. Meet a startup team reviewing how its service protects customers. Keep the team anonymous.
2. {method}
3. Observation: for **{title}**, {observation}. This is not proof of compromise.
4. Why it matters: {IMPACT[category]}
5. General guidance: {remedy}
6. Founder response: use only separately cleared remarks; none included here.
7. Outcome: {change} The operator recorded closure. BlackScope did not independently verify the fix.
8. Limits: this review cannot rule out vulnerabilities or establish security across the service.

Local draft only. Review context and consent before any distribution.
"""
