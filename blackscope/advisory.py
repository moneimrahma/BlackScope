"""File exchange only. No provider code, generated text or policy decisions."""

import re

from .policy import Denied, exact, require
from .storage import load


def explain(report, rule, response=None):
    item = next((i for i in report["findings"] if i["rule"] == rule), None)
    require(item is not None, "Choose a recorded observation")
    request = {
        "rule": rule,
        "observed": False,
        "choices": ["impact", "limits", "remedy"],
    }
    if response is None:
        return request
    options = {
        "impact": item["business_impact"],
        "limits": item["unknown"],
        "remedy": item["remediation"],
    }
    try:
        answer = load(response, canonical=False)
        exact(answer, ("rule", "choice", "tokens"))
        usage = answer["tokens"]
        require(
            usage is None
            or (isinstance(usage, str) and re.fullmatch(r"0|[1-9][0-9]{0,7}", usage))
        )
        choice = answer["choice"]
        require(
            answer["rule"] == rule and isinstance(choice, str) and choice in options
        )
    except (Denied, OSError, ValueError, RecursionError, OverflowError):
        return {
            "status": "deterministic fallback",
            "advice": options["limits"],
            "tokens": None,
        }
    return {
        "status": "external selection (unverified)",
        "advice": options[choice],
        "tokens": usage,
    }
