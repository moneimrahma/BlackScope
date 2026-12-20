from datetime import timedelta

from .policy import digest, exact, require, scope, stamp, timestamp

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
    "csp_script_restricted": (
        "browser",
        "Script source restrictions",
        "Review broad script sources and inline exceptions; stage changes in report-only mode.",
    ),
    "privacy_notice": (
        "privacy",
        "Public privacy notice",
        "Explain data collection, purpose and retention in an accessible notice.",
    ),
    "version_minimized": (
        "technology",
        "Software version disclosure",
        "Remove unnecessary version details from public response metadata; keep software updated.",
    ),
}

IMPACT = {
    "transport": "Customers depend on a reliable, confidential connection.",
    "browser": "Browser safeguards can reduce unintended sharing or display of customer data.",
    "session": "Cookie settings help keep sign-in state within its intended context.",
    "disclosure": "Clear contact details help reports reach the right team promptly.",
    "privacy": "People need clear information before sharing personal data.",
    "technology": "Unnecessary detail can disclose internal deployment choices.",
}

CONDITIONS = {
    "https": "If customers submit data without protected transport, it may be exposed.",
    "tls_modern": "If clients negotiate obsolete protocols, traffic protection may be weaker.",
    "certificate_valid": "If a production certificate fails trust checks, customers may lose access.",
    "renewal_ready": "If renewal fails unnoticed, browsers may block access after expiry.",
    "hsts": "Returning visitors using HTTP links may lack an enforced upgrade to HTTPS.",
    "csp": "If untrusted content reaches a page, browser restrictions may not contain it.",
    "csp_script_restricted": "If injected markup reaches a page, broad script permissions may limit containment.",
    "frame_protection": "If sensitive pages can be embedded, visitors might be misled into unintended actions.",
    "referrer_policy": "If URLs include sensitive details, outgoing links may share them.",
    "secure": "If a sign-in cookie travels over HTTP, its contents may be exposed.",
    "http_only": "If scripts run unexpectedly, script-readable session cookies may be exposed.",
    "same_site": "If browsers attach sign-in cookies across sites, sensitive actions need other safeguards.",
    "security_policy": "Without public instructions, customers may not know how to raise concerns.",
    "disclosure_policy": "Without clear boundaries, reporters may misunderstand permitted review activities.",
    "security_contact": "If no monitored channel is available, urgent reports may be delayed.",
    "privacy_notice": "If personal data is collected, customers may not understand how it is used.",
    "version_minimized": "If exact versions are advertised, deployment details may be visible. Patch status is unknown.",
}


def validate_live(controls, resource):
    core = {"https", "tls_modern", "certificate_valid"}
    expected = core | {"security_contact", "disclosure_policy"}
    if resource.endswith("/"):
        expected = core | {"hsts", "csp", "frame_protection", "referrer_policy"}
        cookies = {"secure", "http_only", "same_site"}
        if cookies.intersection(controls):
            expected.update(cookies)
    require(
        controls.keys() == expected and all(controls[k] for k in core),
        "Controls inconsistent with HTTPS resource",
    )


def identity(source, scope, rule):
    return digest([source, scope, rule])


def classification(rule):
    if rule in {"https", "certificate_valid", "secure"}:
        return "potential security issue", "low"
    if rule in {
        "security_policy",
        "security_contact",
        "privacy_notice",
        "version_minimized",
    }:
        return "informational observation", "informational"
    return "hardening recommendation", "informational"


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
        kind, severity = classification(rule)
        yield {
            "id": f"{evidence['assessment_id']}-{rule}",
            "finding_id": identity(
                evidence["source"], evidence.get("resource", evidence["asset"]), rule
            ),
            "rule": rule,
            "classification": kind,
            "assessment_id": evidence["assessment_id"],
            "category": category,
            "title": title,
            "description": (
                "The expected marker was not observed consistently in this response. Applicability needs review."
                if live
                else "The supplied snapshot marks this control as not met. Applicability needs review."
            ),
            "severity": severity,
            "confidence": "medium" if live else "low",
            "risk_condition": CONDITIONS[rule],
            "unknown": "Applicability, other safeguards and actual customer exposure were not verified.",
            "review_status": "awaiting human review",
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
    items = sorted(
        findings(evidence, mock=mock),
        key=lambda item: (
            item["severity"] != "low",
            item["confidence"] != "medium",
            item["rule"],
        ),
    )
    result = {
        "assessment_id": evidence["assessment_id"],
        "date": evidence["timestamp"],
        "scope": evidence["asset"],
        "evidence_sha256": digest(evidence),
        "summary": f"{len(items)} observations across {len(evidence['controls'])} supplied controls. No verified findings.",
        "observations": evidence["controls"],
        "unknown_controls": sorted(RULES.keys() - evidence["controls"].keys()),
        "disclosure": "Private at creation; no notification, closure or publication consent inferred.",
        "verification": "Neither independently verified findings nor verified remediation can be established from these observations.",
        "method": f"Offline {evidence['source']} review. Only explicit negative declarations produce findings; confidence is low without direct observation.",
        "limitations": "No live checks or independent verification. Omitted controls are unknown. A clean snapshot does not establish security.",
        "findings": items,
    }
    if evidence["source"] == "https":
        result.update(
            scope=evidence["resource"],
            transport=evidence["transport"],
            summary=f"{len(items)} observations from one HTTPS response. No verified findings.",
            method="One authorized HTTPS GET. Medium confidence in marker observations from one response, not in policy quality or customer impact.",
            limitations="One response and negotiated TLS connection, not an audit of policy effectiveness or supported versions. Missing markers are not proof of vulnerability.",
        )
        remaining = timestamp(evidence["transport"]["certificate_expires"]) - timestamp(
            evidence["timestamp"]
        )
        result["expiry_review"] = (
            (
                "Certificate valid at capture; expires within 30 days. Confirm renewal scheduling."
                if remaining <= timedelta(days=30)
                else "Certificate valid at capture with more than 30 days remaining."
            )
            + " Renewal readiness is unknown. See evidence.json#/transport/certificate_expires."
        )
    result["limitations"] += (
        " This assessment does not establish the absence of vulnerabilities."
    )
    return result
