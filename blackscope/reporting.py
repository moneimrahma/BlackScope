from .assessment import IMPACT, RULES
from .policy import require


def markdown(report):
    text = f"""# BlackScope · Private review

{report["summary"]}

**Scope:** `{report["scope"]}` · {report["date"]}

**Assessment:** `{report["assessment_id"]}`

**Evidence SHA-256:** `{report["evidence_sha256"]}`

{report["method"]}

**Limits:** {report["limitations"]}

## Observations
"""
    for item in report["findings"]:
        text += f"""
### {item["title"]}

`{item["id"]}` · {item["severity"]} severity · {item["confidence"]} confidence · {item["verification"]}

{item["description"]} {item["business_impact"]}

**Next step ({item["remediation_status"]}):** {item["remediation"]}

Evidence: `{item["evidence"]}`. Private at report creation.
"""
    return text


def outline(rule, *, synthetic):
    require(rule in RULES)
    category, title, remedy = RULES[rule]
    context = (
        "Synthetic exercise. All participation, consent and closure are simulated."
        if synthetic
        else "Operator-supplied snapshot."
    )
    return f"""# Hacking Your Startup · {title}

{context}

1. Introduce the participating team without identifying it.
2. Explain the authorized snapshot review. We did not test a live system.
3. Observation: the snapshot marked **{title}** as not met. This is not proof of compromise.
4. Why it matters: {IMPACT[category]}
5. General guidance: {remedy}
6. Founder response: use only separately cleared remarks; none included here.
7. Outcome: the operator recorded closure. BlackScope did not independently verify the fix.

Local draft only. Review context and consent before any distribution.
"""
