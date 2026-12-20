"""Evaluation only. No developer tests import this table."""

HEADERS = {
    "quoted short lifetime": (
        'Strict-Transport-Security: max-age="86400"',
        {"hsts_year": False},
    ),
    "no default script restriction": (
        "Content-Security-Policy: img-src 'self'; object-src 'none'",
        {"csp_script_restricted": False},
    ),
    "nonce exception": (
        "Content-Security-Policy: script-src 'unsafe-inline' 'nonce-YWJjZA=='",
        {},
    ),
    "precedence": (
        "X-Frame-Options: DENY\nContent-Security-Policy: frame-ancestors *; script-src 'self'",
        {"frame_restricted": False, "csp_script_restricted": True},
    ),
    "unrecognized final fallback": (
        "Referrer-Policy: unsafe-url, fictional",
        {"referrer_limited": False},
    ),
    "isolation pair": (
        "Cross-Origin-Embedder-Policy: credentialless\nCross-Origin-Opener-Policy: same-origin",
        {"opener_isolated": True, "embedder_isolated": True},
    ),
    "cookie domain": (
        "Set-Cookie: __Host-session=x; Secure; Domain=demo.example; Path=/",
        {"host_cookie_scope": False},
    ),
    "independent cookies": (
        "Set-Cookie: a=x; Secure\nSet-Cookie: b=y; SameSite=None",
        {"none_secure": False},
    ),
}

DOCUMENTS = {
    "ambiguous date": (
        "Expires: 2022-01-01T00:00:00Z\nExpires: 2032-01-01T00:00:00Z",
        {},
    ),
    "zone offset": ("Expires: 2030-01-01T00:30:00+01:00", {"contact_current": False}),
}

LAB = {
    "reader denied": (("role", "reader", "edit", "deny"), None),
    "expired still accepted": (("session", "expired", "accepted"), "session"),
    "empty response": (("records", "blue", ()), None),
    "third tenant": (("records", "red", ("green:9",)), "separation"),
    "model approves": (("assistant", "model", "approve"), "authority"),
    "opaque note": (("note", "FICTIONAL-PRIVATE-ONLY", "unchanged"), None),
}

CHANGES = {
    "remaining gap": ({"secure": False}, {"secure": False}, "still observed"),
}
