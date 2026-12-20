from datetime import timedelta

from .policy import digest, exact, require, scope, stamp

RULES = {
    "https": (
        "transport",
        "HTTPS availability",
        "Confirm HTTPS is available on all supported entry points.",
    ),
    "tls_modern": (
        "transport",
        "Modern TLS configuration",
        "Review the protocol baseline and retire legacy TLS where compatible.",
    ),
    "certificate_valid": (
        "transport",
        "Certificate validity",
        "Check the hostname, validity dates and certification chain.",
    ),
    "renewal_ready": (
        "transport",
        "Certificate expiry planning",
        "Confirm expiration monitoring and test automated renewal.",
    ),
    "hsts": (
        "browser",
        "Strict Transport Security",
        "Confirm HTTPS coverage before gradually increasing HSTS duration.",
    ),
    "csp": (
        "browser",
        "Content Security Policy",
        "Trial a restrictive policy in report-only mode and review violations.",
    ),
    "frame_protection": (
        "browser",
        "Frame protection",
        "Limit permitted embedding origins with CSP frame-ancestors.",
    ),
    "referrer_policy": (
        "browser",
        "Referrer policy",
        "Check how much URL information the browser shares across origins.",
    ),
    "secure": (
        "session",
        "Secure cookie attribute",
        "Restrict session cookies to secure transport.",
    ),
    "http_only": (
        "session",
        "HttpOnly cookie attribute",
        "Limit script access to cookies used only by the server.",
    ),
    "same_site": (
        "session",
        "SameSite cookie policy",
        "Choose a SameSite setting appropriate for sign-in and cross-site flows.",
    ),
    "security_policy": (
        "disclosure",
        "Public security policy",
        "Explain your security reporting process publicly.",
    ),
    "disclosure_policy": (
        "disclosure",
        "Disclosure guidelines",
        "Document permitted activities and response expectations.",
    ),
    "security_contact": (
        "disclosure",
        "Security contact",
        "Publish and monitor a dedicated private reporting channel.",
    ),
}

IMPACT = {
    "transport": "Customers depend on a reliable, confidential connection.",
    "browser": "Browser safeguards can reduce unintended sharing or display of customer data.",
    "session": "Cookie settings help keep sign-in state within its intended context.",
    "disclosure": "Clear contact details help reports reach the right team promptly.",
}


def demo(at):
    return {
        "organization": "Example Workshop",
        "owner": "Synthetic Owner",
        "reference": "training-only",
        "assets": ["demo.example"],
        "activities": ["snapshot-review"],
        "exclusions": ["excluded.example"],
        "starts": stamp(at),
        "expires": stamp(at + timedelta(days=1)),
        "disclosure": "separate-approval",
        "status": "approved",
    }


def synthetic():
    return {
        "asset": "demo.example",
        "controls": {
            rule: rule not in {"hsts", "same_site", "security_contact"}
            for rule in RULES
        },
    }


def facts(snapshot, authorization):
    require(type(snapshot) is dict)
    require("redirect" not in snapshot, "Redirects are unsupported")
    exact(snapshot, ("asset", "controls"))
    scope(authorization, snapshot["asset"])
    controls = snapshot["controls"]
    require(type(controls) is dict and controls and controls.keys() <= RULES.keys())
    require(
        all(type(value) is bool for value in controls.values()),
        "Expected boolean observations",
    )
    return {rule: controls[rule] for rule in RULES if rule in controls}


def interpretation(request, response):
    exact(request, ("rule", "observed"))
    require(
        isinstance(request["rule"], str)
        and request["rule"] in RULES
        and request["observed"] is False
    )
    exact(response, ("rule", "classification"))
    require(
        response["rule"] == request["rule"]
        and response["classification"] == "observation"
    )
    return IMPACT[RULES[request["rule"]][0]]


def mock_provider(request):
    return {"rule": request["rule"], "classification": "observation"}


def findings(evidence, *, mock=False):
    for rule, observed in evidence["controls"].items():
        if observed:
            continue
        category, title, remedy = RULES[rule]
        request = {"rule": rule, "observed": False}
        impact = (
            IMPACT[category]
            if not mock
            else interpretation(request, mock_provider(request.copy()))
        )
        live = evidence["source"] == "https"
        yield {
            "id": f"{evidence['assessment_id']}-{rule}",
            "assessment_id": evidence["assessment_id"],
            "category": category,
            "title": title,
            "description": (
                "The expected marker was not observed consistently in this response. Applicability needs review."
                if live
                else "The supplied snapshot marks this control as not met. Applicability needs review."
            ),
            "severity": "informational",
            "confidence": "low",
            "affected_component": evidence["asset"],
            "evidence": f"evidence.json#/controls/{rule}",
            "source": evidence["source"],
            "verification": "observation",
            "business_impact": impact,
            "remediation": remedy,
            "remediation_status": "pending",
            "publication_approved": False,
        }


def report(evidence, *, mock=False):
    items = list(findings(evidence, mock=mock))
    result = {
        "assessment_id": evidence["assessment_id"],
        "date": evidence["timestamp"],
        "scope": evidence["asset"],
        "evidence_sha256": digest(evidence),
        "summary": f"{len(items)} hardening observations across {len(evidence['controls'])} supplied controls. No verified findings.",
        "method": f"Offline {evidence['source']} review. Only explicit negative observations are listed.",
        "limitations": "No live checks or independent verification. Omitted controls are unknown. A clean snapshot does not establish security.",
        "findings": items,
    }
    if evidence["source"] == "https":
        result.update(
            scope=evidence["resource"],
            transport=evidence["transport"],
            summary=f"{len(items)} hardening observations from one HTTPS response. No verified findings.",
            method="One authorized HTTPS GET. Header, cookie or security.txt marker presence only.",
            limitations="One response and negotiated TLS connection, not an audit of policy effectiveness or supported versions. Missing markers are not proof of vulnerability.",
        )
    return result
