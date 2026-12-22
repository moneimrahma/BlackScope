"""Read-only advisory selection for one reviewed hardening observation."""

from . import local_chat
from .assessment import RULES, classification
from .policy import Denied, decode, exact, require


def project(report, rule):
    require(
        type(rule) is str
        and rule in RULES
        and classification(rule)[0] == "hardening recommendation"
        and report["observations"].get(rule) is False
        and any(item["rule"] == rule for item in report["findings"]),
        "Choose a recorded negative hardening observation",
    )
    return {
        "rule": rule,
        "observed": False,
        "choices": ["impact", "condition", "limits"],
    }


def interpret(report, rule, *, consent, current, delivery):
    require(consent is True, "Explicit private local inference consent required")
    request = project(report, rule)
    item = next(item for item in report["findings"] if item["rule"] == rule)
    options = {
        "impact": item["business_impact"],
        "condition": item["risk_condition"],
        "limits": item["unknown"],
    }
    result = {
        "status": "deterministic fallback",
        "rule": rule,
        "observation": item["description"],
        "missing_evidence": item["unknown"],
        "advice": options["limits"],
        "tokens": None,
    }
    try:
        content, tokens = local_chat.complete(request, current, delivery)
        answer = decode(content.encode())
        exact(answer, ("rule", "choice"))
        choice = answer["choice"]
        require(answer["rule"] == rule and type(choice) is str and choice in options)
    except local_chat.AuthorizationChanged:
        raise
    except (Denied, OSError, ValueError, RuntimeError, OverflowError):
        return result | {"sent": delivery.sent}
    return result | {
        "status": "local selection (unverified)",
        "advice": options[choice],
        "tokens": tokens,
        "sent": delivery.sent,
    }
