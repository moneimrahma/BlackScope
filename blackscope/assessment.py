from datetime import timedelta

from . import guidance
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
        "Check HTTPS coverage and certificate renewal first. Trial a short HSTS max-age on this host before extending it.",
    ),
    "csp": (
        "browser",
        "Content Security Policy",
        "Inventory required page resources. Trial a restrictive policy in report-only mode, review violations, then enforce it.",
    ),
    "frame_protection": (
        "browser",
        "Frame protection",
        "If embedding is unnecessary, set CSP frame-ancestors 'none'; otherwise list only required embedding origins.",
    ),
    "referrer_policy": (
        "browser",
        "Referrer policy",
        "Check page and link overrides. Test Referrer-Policy: strict-origin-when-cross-origin and remove secrets from URLs.",
    ),
    "secure": (
        "session",
        "Secure cookie attribute",
        "Identify which cookies carry private state and set Secure on them. Check other cookies before assuming exposure.",
    ),
    "http_only": (
        "session",
        "HttpOnly cookie attribute",
        "Limit script access to cookies used only by the server.",
    ),
    "same_site": (
        "session",
        "SameSite cookie policy",
        "Choose SameSite per cookie. Test Lax or Strict against sign-in flows; use None with Secure only where cross-site use is needed.",
    ),
    "security_policy": (
        "disclosure",
        "Public security policy",
        "Explain your security reporting process publicly.",
    ),
    "disclosure_policy": (
        "disclosure",
        "Disclosure guidelines",
        "Document permitted activities and response expectations. Link the guidelines with a Policy field in security.txt.",
    ),
    "security_contact": (
        "disclosure",
        "Security contact",
        "Publish a monitored private reporting channel in the security.txt Contact field and test delivery internally.",
    ),
    "csp_script_restricted": (
        "browser",
        "Script source restrictions",
        "Review broad script sources and inline exceptions. Stage a narrower script-src in report-only mode before enforcement.",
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
    "hsts_year": (
        "browser",
        "One-year HSTS lifetime",
        "Check rollout and renewal readiness before extending max-age to at least one year.",
    ),
    "frame_restricted": (
        "browser",
        "Embedding audience",
        "Check which partners need embedding. Limit frame-ancestors to those origins and test the intended flows.",
    ),
    "referrer_limited": (
        "privacy",
        "Cross-origin URL privacy",
        "Prefer strict-origin-when-cross-origin or a stricter policy; keep sensitive data out of URLs.",
    ),
    "opener_isolated": (
        "browser",
        "Opener isolation",
        "Test same-origin opener isolation with sign-in and payment popups before enforcing it.",
    ),
    "embedder_isolated": (
        "browser",
        "Embedder isolation",
        "Inventory embedded resources before trialing require-corp or credentialless.",
    ),
    "nosniff": (
        "browser",
        "Content type enforcement",
        "Check MIME types and serve X-Content-Type-Options: nosniff.",
    ),
    "host_cookie_scope": (
        "session",
        "Host-prefixed cookie scope",
        "Set Secure and Path=/ without Domain on each __Host- cookie.",
    ),
    "none_secure": (
        "session",
        "Secure cross-site cookies",
        "Set Secure on each SameSite=None cookie; review whether cross-site use is needed.",
    ),
    "contact_current": (
        "disclosure",
        "Disclosure document freshness",
        "Recheck the reporting details and renew the security.txt Expires field.",
    ),
    "retention_documented": (
        "privacy",
        "Retention terms",
        "Explain retention periods and deletion practices to customers.",
    ),
    "session_revocation": (
        "session",
        "Session revocation practice",
        "Check that sign-out invalidates the server-side session, not just the browser cookie.",
    ),
}

IMPACT = {
    "transport": "Customers depend on a reliable, confidential connection.",
    "browser": "Browser safeguards can reduce unintended sharing or display of customer data.",
    "session": "Session safeguards help keep customer access within its intended context and lifetime.",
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
    "hsts_year": "If visitors return after the upgrade policy expires, HTTP links may no longer be upgraded.",
    "frame_restricted": "If broad embedding is unintended, sensitive interactions may appear on unrelated pages.",
    "referrer_limited": "If links include private details, other origins may receive the full URL.",
    "opener_isolated": "If isolation is needed, a shared browsing context group may weaken window separation.",
    "embedder_isolated": "If the page needs cross-origin isolation, loading resources without opt-in may prevent that isolation.",
    "nosniff": "If files have unexpected types, browsers may interpret content differently than intended.",
    "host_cookie_scope": "If a prefixed cookie violates browser rules, it may be rejected and interrupt sign-in.",
    "none_secure": "If cross-site cookies lack Secure, browsers may reject them and interrupt customer workflows.",
    "contact_current": "If disclosure instructions are stale, reports may not reach the right team.",
    "retention_documented": "If records are retained, customers may not understand when they will be removed.",
    "session_revocation": "If sessions survive logout, access may last longer than customers expect.",
}

LIVE_DEFAULT = "The expected marker was not observed consistently in this response. Applicability needs review."
OFFLINE_GAP = (
    "The supplied snapshot marks this control as not met. Applicability needs review."
)
LIVE_GAPS = {
    "hsts": "No nonempty HSTS header on this response. An inherited policy, cached policy or preload entry may still apply.",
    "csp": "No nonempty enforcing CSP header on this response. HTML policies and report-only coverage were not assessed.",
    "frame_protection": "No recognized framing header marker on this response. Page sensitivity and actual embedding behavior are unknown.",
    "referrer_policy": "No nonempty Referrer-Policy header here. Browser defaults, HTML and link-level policies may limit sharing.",
    "secure": "At least one emitted cookie lacks a standalone Secure marker. It may not carry private or sign-in state.",
    "http_only": "At least one emitted cookie lacks a standalone HttpOnly marker. Some cookies intentionally allow script access.",
    "same_site": "At least one emitted cookie lacks a recognized explicit SameSite setting. Browser defaults may apply.",
    "security_contact": "No recognized mailto or HTTPS Contact line in this document. Other reporting channels were not checked.",
    "disclosure_policy": "No recognized HTTPS Policy line here. This optional field does not establish whether guidelines exist elsewhere.",
    "hsts_year": "The stated HSTS lifetime is below the one-year planning baseline. Short lifetimes may be intentional during rollout.",
    "frame_restricted": "The enforced CSP lists a wildcard for frame ancestors. Check whether broad embedding is intentional.",
    "csp_script_restricted": "The single enforced CSP lacks a script/default restriction or includes a broad script exception. Other controls may apply.",
    "referrer_limited": "The last recognized referrer policy allows full URLs on some cross-origin links.",
    "opener_isolated": "The opener policy explicitly selects unsafe-none. Isolation is not required for every page.",
    "embedder_isolated": "The embedder policy explicitly selects unsafe-none. Review whether this page needs isolation.",
    "nosniff": "The content type options field does not match nosniff. File types were not tested.",
    "host_cookie_scope": "At least one host-prefixed cookie lacks the expected Secure, root path or host-only configuration.",
    "none_secure": "At least one cookie explicitly marked SameSite=None lacks the Secure marker. Cookie purpose is unknown.",
    "contact_current": "The security.txt expiry date had passed at capture. This does not establish that the contact is inactive.",
}

DECLARATIONS = {
    "all_cookies_secure": "secure",
    "hsts_enforced": "hsts",
    "restricted_scripts": "csp_script_restricted",
    "private_referrers": "referrer_limited",
    "logout_revokes_sessions": "session_revocation",
    "published_retention": "retention_documented",
}


def declarations(snapshot):
    values = snapshot.get("declarations", [])
    require(type(values) is list and len(values) <= len(DECLARATIONS) + 1)
    require(
        all(type(v) is str and (v in DECLARATIONS or v == "django") for v in values)
    )
    require(len(values) == len(set(values)))
    return sorted(values)


def reasoning(evidence, rule):
    controls = evidence["controls"]
    claims = evidence.get("declarations", [])
    notes = []
    for claim in claims:
        if DECLARATIONS.get(claim) == rule:
            notes.append(
                f"Check the discrepancy with the supplied declaration ({claim}); compare dates and scope before relying on it."
            )
    if rule == "secure" and "django" in claims:
        notes.append(
            "For declared Django deployments, check SESSION_COOKIE_SECURE if this is the session cookie."
        )
    for target, related, value, note in (
        (
            "secure",
            "none_secure",
            False,
            "Review cross-site cookie requirements in the same change.",
        ),
        (
            "hsts",
            "https",
            True,
            "HTTPS availability alone does not upgrade later HTTP visits.",
        ),
        (
            "csp_script_restricted",
            "csp",
            True,
            "A policy marker alone does not limit scripts.",
        ),
        (
            "referrer_limited",
            "privacy_notice",
            True,
            "Compare URL sharing with the notice; its presence is not evidence of compliance.",
        ),
        (
            "security_contact",
            "disclosure_policy",
            True,
            "A policy link alone does not establish a working contact.",
        ),
        (
            "embedder_isolated",
            "opener_isolated",
            True,
            "Opener policy alone does not establish cross-origin isolation.",
        ),
        (
            "certificate_valid",
            "renewal_ready",
            True,
            "A renewal plan does not establish current certificate trust.",
        ),
        (
            "csp",
            "csp_script_restricted",
            True,
            "Conflicting markers: reconcile the reported script restriction with the missing policy.",
        ),
        (
            "hsts",
            "hsts_year",
            True,
            "Conflicting markers: reconcile the reported lifetime with the missing policy.",
        ),
        (
            "secure",
            "none_secure",
            True,
            "The Secure indicator for cross-site cookies does not cover all cookies.",
        ),
    ):
        if rule == target and controls.get(related) is value:
            notes.append(note)
    return " ".join(notes)


def validate_live(controls, resource):
    core = {"https", "tls_modern", "certificate_valid"}
    expected = core | {"security_contact", "disclosure_policy"}
    optional = {"contact_current"}
    if resource.endswith("/"):
        expected = core | {"hsts", "csp", "frame_protection", "referrer_policy"}
        optional = {"nosniff", "opener_isolated", "embedder_isolated"}
        for marker, detail in (
            ("hsts", "hsts_year"),
            ("csp", "csp_script_restricted"),
            ("frame_protection", "frame_restricted"),
            ("referrer_policy", "referrer_limited"),
        ):
            if controls.get(marker):
                optional.add(detail)
        cookies = {"secure", "http_only", "same_site"}
        if cookies.intersection(controls):
            expected.update(cookies)
            optional.update(("host_cookie_scope", "none_secure"))
        require(
            controls.get("frame_restricted") is not False or controls.get("csp") is True
        )
    consistent_cookies(controls)
    require(
        expected <= controls.keys() <= expected | optional
        and all(controls[k] for k in core),
        "Controls inconsistent with HTTPS resource",
    )


def consistent_cookies(controls):
    require(
        not (controls.get("none_secure") is False and controls.get("secure") is True),
        "Contradictory Secure cookie observations",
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
            if rule != "hsts_year"
        },
    }


def facts(snapshot, authorization):
    require(type(snapshot) is dict)
    require("redirect" not in snapshot, "Redirects are unsupported")
    exact(
        snapshot,
        ("asset", "controls", "declarations")
        if "declarations" in snapshot
        else ("asset", "controls"),
    )
    declarations(snapshot)
    scope(authorization, snapshot["asset"])
    controls = snapshot["controls"]
    require(type(controls) is dict and controls and controls.keys() <= RULES.keys())
    require(
        all(type(value) is bool for value in controls.values()),
        "Expected boolean observations",
    )
    consistent_cookies(controls)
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
        live = evidence["source"] in ("https", "lab")
        kind, severity = classification(rule)
        yield {
            "id": f"{evidence['assessment_id']}-{rule}",
            "finding_id": identity(
                evidence["source"], evidence.get("resource", evidence["asset"]), rule
            ),
            "rule": rule,
            "classification": kind,
            "assessment_level": "suspected weakness (unverified)"
            if kind == "potential security issue"
            else "configuration observation (unverified)",
            "context": reasoning(evidence, rule),
            "assessment_id": evidence["assessment_id"],
            "category": category,
            "title": title,
            "description": LIVE_GAPS.get(rule, LIVE_DEFAULT) if live else OFFLINE_GAP,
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
            **guidance.detail(rule, live=live),
        }


def report_context(evidence):
    result = {
        "assessment_id": evidence["assessment_id"],
        "date": evidence["timestamp"],
        "scope": evidence["asset"],
        "evidence_sha256": digest(evidence),
        "observations": evidence["controls"],
        "unknown_controls": sorted(RULES.keys() - evidence["controls"].keys()),
        "disclosure": "Private at creation; no notification, closure or publication consent inferred.",
        "method": f"Offline {evidence['source']} review. Only explicit negative declarations produce findings; confidence is low without direct observation.",
        "limitations": "No live checks or independent verification. Omitted controls are unknown. A clean snapshot does not establish security.",
    }
    if evidence["source"] in ("https", "lab"):
        result.update(
            scope=evidence["resource"],
            transport=evidence["transport"],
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
        if remaining <= timedelta(days=7):
            result["expiry_review"] += (
                " Prioritize renewal review now: seven days or less remain."
            )
        if evidence["source"] == "lab":
            result["method"] = (
                "Synthetic lab only. One HTTPS GET over a private socket pair. No public destination, DNS or public trust check."
            )
            result["expiry_review"] = (
                "Disposable lab certificate trusted only for this exercise. No renewal action."
            )
    if evidence.get("declarations"):
        result["declarations"] = evidence["declarations"]
    result["limitations"] += (
        " This assessment does not establish the absence of vulnerabilities."
    )
    return result


def report(evidence, *, mock=False):
    items = sorted(
        findings(evidence, mock=mock),
        key=lambda item: (
            item["severity"] != "low",
            not item["context"],
            item["confidence"] != "medium",
            item["rule"],
        ),
    )
    count = len(evidence["controls"])
    summary = (
        f"{len(items)} marker gaps across {count} controls from one HTTPS response."
        if evidence["source"] in ("https", "lab")
        else f"{len(items)} observations across {count} supplied controls."
    )
    result = report_context(evidence) | {
        "summary": f"{summary} No verified findings.",
        "verification": "Neither independently verified findings nor verified remediation can be established from these observations.",
        "findings": items,
    }
    return result | guidance.overview(result, evidence["source"])
