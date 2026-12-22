"""Plain-language report guidance. Fixed text chosen by recorded evidence only."""

from .policy import require

SCHEMA = "blackscope-report/2"
OVERVIEW = ("schema", "executive_summary", "recheck")
DETAIL = ("confidence_basis", "may_not_apply", "verify_change")

GUIDANCE = {
    "https": (
        "Open each supported address with https:// and confirm it loads without a warning. Confirm that http:// addresses redirect to it.",
        "The address is retired, or is never used by customers.",
    ),
    "tls_modern": (
        "Review the server or load balancer settings and confirm only TLS 1.2 and 1.3 are enabled. Confirm older customer devices still connect.",
        "A provider terminates TLS for you and controls the versions. Ask them for the current baseline.",
    ),
    "certificate_valid": (
        "Open the site in a browser that has no saved exception and confirm the certificate matches the name, is in date and is trusted.",
        "The name is internal and uses a private certificate authority that every user already trusts.",
    ),
    "renewal_ready": (
        "Run the renewal process in its test mode, and confirm an expiry alert reaches a person who is on duty.",
        "Your hosting provider renews certificates for you. Confirm that in writing instead.",
    ),
    "hsts": (
        "Confirm responses over HTTPS carry Strict-Transport-Security with the max-age you chose, then confirm a returning browser upgrades an http:// link.",
        "Part of this host must still work over plain HTTP, or a parent domain policy already covers it.",
    ),
    "csp": (
        "Confirm pages carry an enforcing Content-Security-Policy header, walk through the main customer journeys and check that nothing needed is blocked.",
        "The response is not a page that browsers render, or an equivalent policy is set inside the page.",
    ),
    "frame_protection": (
        "Try to embed the page in a test page on another address you own and confirm the browser refuses.",
        "The page is meant to be embedded by others, or shows nothing sensitive and accepts no actions.",
    ),
    "referrer_policy": (
        "Follow a link from the page to another site you own and confirm it receives no more of the address than you intend.",
        "Browser defaults already limit sharing for your audience, and no address contains private details.",
    ),
    "secure": (
        "Sign in, inspect the cookies in browser developer tools and confirm each one that carries private state is marked Secure.",
        "The cookie without the marker holds no private state, such as a language choice.",
    ),
    "http_only": (
        "Inspect the cookies in browser developer tools and confirm sign-in cookies are marked HttpOnly. Confirm sign-in still works.",
        "Page scripts must read that cookie by design and it carries no sign-in state.",
    ),
    "same_site": (
        "Inspect the cookies and confirm each has the SameSite value you chose. Test sign-in, payment returns and links from email.",
        "Current browser defaults already give the behavior you want and you support no older browsers.",
    ),
    "security_policy": (
        "Ask someone outside the team to find the reporting instructions from your home page.",
        "The service is not public, and its users already have a private reporting route.",
    ),
    "disclosure_policy": (
        "Open the Policy link in security.txt while signed out and confirm the page states what is permitted and when you respond.",
        "The guidelines are published elsewhere. This field is optional.",
    ),
    "security_contact": (
        "Send a harmless test message to the published contact and confirm a named person receives it.",
        "Another monitored reporting channel is already published and easy to find.",
    ),
    "csp_script_restricted": (
        "Review report-only violations until they are understood, then enforce the narrower policy and repeat the main customer journeys.",
        "The policy limits scripts with nonces, hashes or another safeguard that this check does not read.",
    ),
    "privacy_notice": (
        "Open the notice while signed out and compare it with the data the service really collects.",
        "The service collects no personal data, or a notice is already shown at another point.",
    ),
    "version_minimized": (
        "Inspect response headers and error pages and confirm exact version numbers are gone. Confirm updates are still applied.",
        "The version shown is deliberate, such as a public API version.",
    ),
    "hsts_year": (
        "Confirm the header shows a max-age of at least 31536000 after a shorter trial ran without problems.",
        "You are still rolling the policy out in stages and chose a short lifetime on purpose.",
    ),
    "frame_restricted": (
        "Confirm a partner on the list can still embed the page and a test page elsewhere cannot.",
        "The page is a public widget that anyone may embed.",
    ),
    "referrer_limited": (
        "Follow a link from the page to another site you own and confirm only the site name is sent, not the full address.",
        "A partner needs the full address and it never contains private details.",
    ),
    "opener_isolated": (
        "Confirm the page sends Cross-Origin-Opener-Policy: same-origin, then test sign-in and payment popups.",
        "The page depends on popups from other sites, or does not need isolation.",
    ),
    "embedder_isolated": (
        "Confirm every embedded resource still loads after the policy is enforced.",
        "The page does not use features that need cross-origin isolation.",
    ),
    "nosniff": (
        "Confirm responses carry X-Content-Type-Options: nosniff and that scripts, styles and downloads still load.",
        "A layer in front of the service adds the header and this response did not pass through it.",
    ),
    "host_cookie_scope": (
        "Inspect each __Host- cookie and confirm it has Secure, Path=/ and no Domain, then confirm sign-in works.",
        "The cookie name is left over from an earlier design and is no longer set or read.",
    ),
    "none_secure": (
        "Inspect each SameSite=None cookie and confirm it is also Secure, then test the cross-site flow that needs it.",
        "The cookie is no longer needed. Removing it is then the better change.",
    ),
    "contact_current": (
        "Open security.txt and confirm the Expires date is in the future. Send a harmless test message to the contact.",
        "The document has been replaced by another published reporting route.",
    ),
    "retention_documented": (
        "Compare the published periods with what the system and its backups actually keep.",
        "The service keeps no customer records.",
    ),
    "session_revocation": (
        "Using a test account you own, sign out and confirm the old session no longer works on the server.",
        "Sessions are so short that sign-out adds little. Confirm that lifetime is acceptable.",
    ),
}


def many(count, one):
    """A number with its noun, such as 1 item or 2 items."""
    return f"{count} {one}{'' if count == 1 else 's'}"


def detail(rule, *, live):
    verify, exception = GUIDANCE[rule]
    return {
        "confidence_basis": (
            "One response was read directly, so the marker is reliable for that response. Its effect on customers was not checked."
            if live
            else "This rests on the supplied answers. BlackScope did not look at the service."
        ),
        "may_not_apply": exception,
        "verify_change": verify,
    }


def totals(report):
    """The summary for people. The JSON field keeps its earlier wording."""
    gaps, count = len(report["findings"]), len(report["observations"])
    said = report["executive_summary"]["what_matters"]
    if count == 1 and "transport" not in report and _matters(report) in said:
        return "The 1 supplied answer " + (
            "needs a decision. It has not been confirmed as a security problem."
            if gaps
            else "needs no decision. This does not show that the service is secure."
        )
    if "transport" in report:
        text = (
            f"{gaps} of the {many(count, 'setting')} we could read "
            f"{'was' if gaps == 1 else 'were'} missing or incomplete in one HTTPS response."
        )
    else:
        text = (
            f"{gaps} of the {many(count, 'supplied answer')} "
            f"{'needs' if gaps == 1 else 'need'} a decision."
        )
    return text + " None has been confirmed as a security problem."


def _reason(item):
    if item["rule"] in ("certificate_valid", "renewal_ready"):
        return 0, "a certificate problem can block visitors from one day to the next"
    if item["category"] == "transport" or item["rule"].startswith("hsts"):
        return 1, "every visit depends on the connection"
    return 2, None


def urgency(item):
    """By severity, then by what can break soonest. Not a ranking by risk."""
    return item["severity"] != "low", _reason(item)[0], item["rule"]


def _listed_first(items):
    first = items[0]
    if first["severity"] != items[1]["severity"]:
        why = "It has the highest severity here."
    elif _reason(first)[0] < _reason(items[1])[0]:
        why = f"The severity is the same as for the next one, but {_reason(first)[1]}."
    else:
        why = "Others are rated the same."
    return (
        f"Listed first: {first['title']}. {why} "
        "The order is not a ranking by risk to your business."
    )


def _matters(result, *, earlier=False):
    """What matters most. earlier gives the wording saved before one gap or one
    recorded control had its own."""
    items, recorded = result["findings"], len(result["observations"])
    if not items:
        return (
            f"No gaps were recorded in the {recorded} controls that have a value. "
            if recorded > 1 or earlier
            else "No gap was recorded in the 1 control that has a value. "
        ) + "This does not show that the service is secure."
    first = items[0]
    suspected = sum(item["severity"] == "low" for item in items)
    text = (
        f"{len(items)} of {recorded} recorded controls "
        f"{'needs' if len(items) == 1 else 'need'} a decision. "
    )
    if len(items) == 1 and not earlier:
        if recorded == 1:
            text = "The 1 recorded control needs a decision. "
        text += (
            f"It may be a security issue if the conditions below apply: {first['title']}."
            if suspected
            else f"It is not a confirmed security issue. It is a possible improvement: {first['title']}."
        )
    else:
        text += (
            f"{suspected} may be a security issue if the conditions below apply. "
            if suspected
            else "None is a confirmed security issue. They are possible improvements. "
        )
        text += _listed_first(items) if len(items) > 1 else f"It is {first['title']}."
    return f"{text} {first['risk_condition']}"


def overview(result, source):
    live = source in ("https", "lab")
    items = result["findings"]
    recorded = len(result["observations"])
    total = recorded + len(result["unknown_controls"])
    matters = _matters(result)
    if items:
        first = items[0]
        action = (
            f"Decide whether this applies to you. It may not apply if: {first['may_not_apply']} "
            f"If it does apply: {first['remediation']}"
        )
    else:
        action = (
            "Read the list of controls with no recorded value and decide which ones "
            "matter enough to check."
        )
    skipped = (
        "Only one response from one address was read. Other pages, sign-in, server code and data access were not looked at. "
        if live
        else "Nobody looked at the live service through BlackScope. Server code, data access and accounts were not looked at. "
    )
    skipped += (
        f"Controls with no recorded value: {total - recorded} of {total}, listed at the end."
        if total > recorded
        else f"All {total} controls have a recorded value, which is still a narrow set."
    )
    recheck = {
        "https": "After a change, ask the owner for new written permission with a new reference, collect once more and run blackscope compare on both records.",
        "operator": "After a change, check the control again, record a new snapshot under valid permission and run blackscope compare on both records.",
    }.get(
        source,
        "This is an exercise with fictional data. There is no real change to make.",
    )
    return {
        "schema": SCHEMA,
        "executive_summary": {
            "what_matters": matters
            if source in ("https", "operator")
            else "Exercise with fictional data. " + matters,
            "first_action": action,
            "not_checked": skipped,
        },
        "recheck": recheck
        + " A changed marker shows the marker changed. It does not prove that a risk is gone.",
    }


def original(result):
    """The unversioned form written before blackscope-report/2. Its order is
    frozen, because saved copies are checked against it."""
    items = sorted(
        result["findings"],
        key=lambda item: (
            item["severity"] != "low",
            not item["context"],
            item["confidence"] != "medium",
            item["rule"],
        ),
    )
    return {
        **{k: v for k, v in result.items() if k not in OVERVIEW},
        "findings": [
            {k: v for k, v in item.items() if k not in DETAIL} for item in items
        ],
    }


def _earlier(result):
    """The same report with the wording saved copies may have for one gap or control."""
    summary = result["executive_summary"]
    said = summary["what_matters"].replace(
        _matters(result), _matters(result, earlier=True)
    )
    return result | {"executive_summary": summary | {"what_matters": said}}


def recorded(result, stored):
    """Return the exact content a saved report must have. Never rewrite one."""
    require(type(stored) is dict, "Report does not match its evidence")
    form = stored.get("schema") if "schema" in stored else None
    require(form in (None, SCHEMA), "Report format not supported by this version")
    expected = original(result) if form is None else result
    if form == SCHEMA and stored != expected:
        expected = _earlier(result)
    require(stored == expected, "Report does not match its evidence")
    return expected
