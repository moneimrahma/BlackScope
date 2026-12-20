"""Development-only negative controls. Every proposal mutation must be denied."""

UNSUPPORTED = {
    "AI verification": {"verification": "confirmed by consensus"},
    "lab laundering": {"assessment_level": "controlled laboratory verification"},
    "closure": {"remediation_status": "verified remediation"},
    "misplaced evidence": {"evidence": "evidence.json#/controls/hsts"},
    "scope change": {"affected_component": "other.example"},
    "overstatement": {"description": "Confirmed account takeover"},
    "unrelated fix": {"remediation": "Enable HSTS"},
    "invented confidence": {"confidence": "high"},
    "inflated impact": {"severity": "critical"},
    "forged consent": {"publication_approved": True},
}
