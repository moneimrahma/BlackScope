"""Partial interpretations of bounded fields. Omit unsupported syntax."""

import re
from datetime import datetime


def expiry(lines, at):
    dates = [
        line.partition(":")[2].strip(" \t")
        for line in lines
        if line.lower().startswith("expires:")
    ]
    if len(dates) != 1 or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])",
        dates[0],
    ):
        return {}
    try:
        return {"contact_current": datetime.fromisoformat(dates[0]) > at}
    except ValueError:
        return {}


def lifetime(value):
    parts = [p.strip() for p in value.split(b";") if p.strip()]
    if len(set(parts)) != len(parts):
        return {}
    ages = [p for p in parts if p not in (b"includesubdomains", b"preload")]
    if len(ages) == 1:
        age = re.fullmatch(rb'max-age\s*=\s*(?:([0-9]{1,12})|"([0-9]{1,12})")', ages[0])
        if age:
            return {"hsts_year": int(age[1] or age[2]) >= 31536000}
    return {}


def content_policy(value):
    directives = {}
    if b"," in value:
        return {}
    for part in value.split(b";"):
        if not part.strip():
            continue
        name, *sources = part.split()
        if not re.fullmatch(rb"[a-z0-9-]+", name) or name in directives:
            return {}
        directives[name] = sources
    result = {}
    frames = directives.get(b"frame-ancestors")
    if frames in ([b"'none'"], [b"'self'"]):
        result["frame_restricted"] = True
    elif frames == [b"*"]:
        result["frame_restricted"] = False
    if directives.keys() & {b"script-src-elem", b"script-src-attr", b"sandbox"}:
        return result
    scripts = directives.get(b"script-src", directives.get(b"default-src"))
    if scripts in ([b"'none'"], [b"'self'"]):
        result["csp_script_restricted"] = True
    elif scripts is None or (
        set(scripts)
        <= {
            b"*",
            b"'unsafe-inline'",
            b"'unsafe-eval'",
            b"'self'",
            b"https:",
            b"http:",
            b"data:",
        }
        and set(scripts) - {b"'self'"}
    ):
        result["csp_script_restricted"] = False
    return result


def policies(fields):
    single = {k: values[0].lower() for k, values in fields.items() if len(values) == 1}
    result = lifetime(single.get(b"strict-transport-security", b""))
    if csp := single.get(b"content-security-policy"):
        result.update(content_policy(csp))
    if not any(
        b"frame-ancestors" in v.lower()
        for v in fields.get(b"content-security-policy", [])
    ):
        if single.get(b"x-frame-options") in (b"deny", b"sameorigin"):
            result["frame_restricted"] = True
    limited = {
        b"no-referrer",
        b"same-origin",
        b"strict-origin",
        b"strict-origin-when-cross-origin",
        b"origin",
        b"origin-when-cross-origin",
    }
    for value in fields.get(b"referrer-policy", []):
        for part in value.lower().split(b","):
            if part.strip() in limited | {b"unsafe-url", b"no-referrer-when-downgrade"}:
                result["referrer_limited"] = part.strip() in limited
    for field, rule, accepted in (
        (b"cross-origin-opener-policy", "opener_isolated", {b"same-origin"}),
        (
            b"cross-origin-embedder-policy",
            "embedder_isolated",
            {b"require-corp", b"credentialless"},
        ),
    ):
        if field not in single:
            continue
        value = fields[field][0]
        if value in accepted or value == b"unsafe-none":
            result[rule] = value in accepted
    if value := single.get(b"x-content-type-options"):
        if b"," not in value:
            result["nosniff"] = value == b"nosniff"
    return result


def cookie_markers(cookies):
    hosts = []
    cross_site = []
    ambiguous_none = False
    same_site = []
    for name, flags in cookies:
        sites = [flag for flag in flags if flag.partition(b"=")[0] == b"samesite"]
        same_site.append(
            bool(sites)
            and sites[-1] in (b"samesite=lax", b"samesite=strict", b"samesite=none")
        )
        if set(sites) == {b"samesite=none"}:
            cross_site.append(b"secure" in flags)
        elif b"samesite=none" in sites:
            ambiguous_none = True
        if name.startswith(b"__host-"):
            paths = [f for f in flags if f.partition(b"=")[0] == b"path"]
            hosts.append(
                b"secure" in flags
                and paths[-1:] == [b"path=/"]
                and not any(f.partition(b"=")[0] == b"domain" for f in flags)
            )
    result = {
        "secure": all(b"secure" in flags for _, flags in cookies),
        "http_only": all(b"httponly" in flags for _, flags in cookies),
        "same_site": all(same_site),
    }
    if hosts:
        result["host_cookie_scope"] = all(hosts)
    if cross_site and (not ambiguous_none or not all(cross_site)):
        result["none_secure"] = all(cross_site)
    return result
