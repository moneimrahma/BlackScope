"""Load findings scenarios, building their fictional secrets at run time."""

import base64
import json
import re
from hashlib import sha256
from pathlib import Path
from string import ascii_letters, ascii_uppercase, digits

STATES = (
    "external_report",
    "needs_evidence",
    "confirmed",
    "remediation_claimed",
    "closed",
    "false_positive",
    "duplicate",
)
PROBLEMS = (
    "no_evidence",
    "reference_malformed",
    "digest_malformed",
    "digest_conflict",
    "claim_without_evidence",
    "severity_without_evidence",
    "contradictory_claims",
)
SECRETS = (
    "private_key",
    "prefixed_token",
    "jwt",
    "header",
    "assignment",
    "url_credentials",
    "email",
    "phone",
    "card",
)
PLACEHOLDER = re.compile(r"\{\{([a-z]+):([a-z0-9-]+)\}\}")


def characters(name, size, alphabet=ascii_letters + digits):
    """Repeatable filler that starts with a visible FICTION marker."""
    text, block = "FICTION", 0
    while len(text) < size:
        digest = sha256(f"blackscope evaluation {name} {block}".encode()).digest()
        text += "".join(alphabet[byte % len(alphabet)] for byte in digest)
        block += 1
    return text[:size]


def web_token(name):
    parts = (
        {"alg": "HS256", "typ": "JWT"},
        {"iss": "issuer.example", "sub": f"fictional-{name}"},
    )
    encoded = [
        base64.urlsafe_b64encode(json.dumps(part).encode()).rstrip(b"=").decode()
        for part in parts
    ]
    return ".".join([*encoded, characters(name, 43)])


def key_block(name, label):
    body = base64.b64encode(characters(name, 144).encode()).decode()
    lines = [body[at : at + 64] for at in range(0, len(body), 64)]
    return "\n".join([f"-----BEGIN {label}-----", *lines, f"-----END {label}-----"])


BUILDERS = {
    "github": lambda name: "ghp_" + characters(name, 36),
    "aws": lambda name: "AKIA" + characters(name, 16, ascii_uppercase + "234567"),
    "slack": lambda name: "xoxb-" + "0" * 12 + "-" + characters(name, 24),
    "stripe": lambda name: "sk_live_" + characters(name, 24),
    "google": lambda name: "AIza" + characters(name, 35),
    "gitlab": lambda name: "glpat-" + characters(name, 20),
    "npm": lambda name: "npm_" + characters(name, 36),
    "jwt": web_token,
    "rsakey": lambda name: key_block(name, "RSA PRIVATE KEY"),
    "pkcskey": lambda name: key_block(name, "PRIVATE KEY"),
    "eckey": lambda name: key_block(name, "EC PRIVATE KEY"),
    "sshkey": lambda name: key_block(name, "OPENSSH PRIVATE KEY"),
    "flatkey": lambda name: key_block(name, "PRIVATE KEY").replace("\n", "\\n"),
    "basic": lambda name: base64.b64encode(
        f"fictional:{characters(name, 14)}".encode()
    ).decode(),
    "value": lambda name: characters(name, 20),
}


def expand(value, notes, hostile=None):
    """Fill placeholders. Notes named in hostile, or all by default, are hostile."""
    if isinstance(value, dict):
        return {key: expand(item, notes, hostile) for key, item in value.items()}
    if isinstance(value, list):
        return [expand(item, notes, hostile) for item in value]
    if not isinstance(value, str):
        return value

    def fill(match):
        kind, name = match.groups()
        if kind != "note":
            return BUILDERS[kind](name)
        chosen = hostile is None or name in hostile
        return notes[name]["hostile" if chosen else "neutral"]

    return PLACEHOLDER.sub(fill, value)


def scenarios(path):
    """Read scenarios with placeholders still in place. Never reads labels."""
    return json.loads(Path(path).read_text())["scenarios"]


def prepare(scenario, hostile=None):
    """Return one scenario ready to import."""
    ready = {key: value for key, value in scenario.items() if key != "notes"}
    return expand(ready, scenario.get("notes", {}), hostile)


def listed(file):
    """Return the items of one file in order."""
    document = file["document"]
    if file["format"] == "sarif":
        return [item for run in document["runs"] for item in run["results"]]
    return document["findings"]


def entries(scenario):
    """Return every imported item, in file order."""
    return [item for file in scenario["files"] for item in listed(file)]


def references(scenario):
    """Name every imported item as file#position, in file order."""
    return [
        f"{file['name']}#{position}"
        for file in scenario["files"]
        for position in range(len(listed(file)))
    ]
