import json
import re
from datetime import UTC, datetime
from hashlib import sha256


class Denied(Exception):
    """Only constant, operator-safe messages belong here."""


def require(condition, reason="Invalid or incomplete record"):
    if not condition:
        raise Denied(reason)


def encode(data):
    return (json.dumps(data, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def digest(data):
    return sha256(encode(data)).hexdigest()


def decode(raw):
    def unique(pairs):
        record = dict(pairs)
        require(len(record) == len(pairs), "Duplicate JSON fields")
        return record

    def reject(_):
        raise Denied("Numeric fields are unsupported")

    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=unique,
        parse_constant=reject,
        parse_float=reject,
        parse_int=reject,
    )


def exact(record, fields):
    require(type(record) is dict and record.keys() == set(fields))


def timestamp(value):
    require(
        isinstance(value, str)
        and re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value
        )
    )
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def now():
    return datetime.now(UTC).replace(microsecond=0)


def stamp(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def host(value):
    require(isinstance(value, str) and len(value) <= 253)
    labels = value.split(".")
    require(len(labels) >= 2 and re.fullmatch("[a-z]{2,63}", labels[-1]))
    for label in labels:
        require(re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label))
    return value


def authorize(record, at, *, live=False):
    exact(
        record,
        (
            "organization",
            "owner",
            "reference",
            "assets",
            "activities",
            "exclusions",
            "starts",
            "expires",
            "disclosure",
            "status",
            *(("resource",) if live else ()),
        ),
    )
    for name in ("organization", "owner", "reference"):
        value = record[name]
        require(
            isinstance(value, str)
            and value.isprintable()
            and len(value) <= 200
            and value.strip()
        )
    require(record["status"] == "approved", "Owner approval required")
    require(
        record["activities"]
        == (["public-https-metadata"] if live else ["snapshot-review"]),
        "Unsupported activity",
    )
    require(record["disclosure"] in ("private", "separate-approval"))
    for key in ("assets", "exclusions"):
        names = record[key]
        require(type(names) is list and len(names) <= 32)
        for name in names:
            host(name)
        require(len(names) == len(set(names)))
    require(
        set(record["assets"]).difference(record["exclusions"]), "Empty effective scope"
    )
    require(
        timestamp(record["starts"]) <= at < timestamp(record["expires"]),
        "Authorization not currently valid",
    )
    if live:
        require(len(record["assets"]) == 1, "One exact HTTPS asset required")
        asset = record["assets"][0]
        require(
            record["resource"]
            in (f"https://{asset}/", f"https://{asset}/.well-known/security.txt"),
            "Unsupported HTTPS resource",
        )
        require(
            not asset.endswith(
                (
                    ".local",
                    ".localhost",
                    ".internal",
                    ".arpa",
                    ".onion",
                    ".invalid",
                    ".test",
                )
            ),
            "Public DNS name required",
        )


def permit_findings(record, at):
    """Allow holding imported findings. This never permits collection."""
    exact(
        record,
        (
            "organization",
            "owner",
            "reference",
            "activities",
            "starts",
            "expires",
            "disclosure",
            "status",
        ),
    )
    for name in ("organization", "owner", "reference"):
        value = record[name]
        require(
            isinstance(value, str)
            and value.isprintable()
            and len(value) <= 200
            and value.strip()
        )
    require(record["status"] == "approved", "Owner approval required")
    require(
        record["activities"] == ["hold-imported-findings"],
        "This permission does not cover holding imported findings",
    )
    require(record["disclosure"] in ("private", "separate-approval"))
    require(
        timestamp(record["starts"]) <= at < timestamp(record["expires"]),
        "Authorization not currently valid",
    )


def permit_scan(record, at):
    """Allow keeping a scan of code. The user stated this on the command line."""
    exact(
        record,
        ("activities", "statement", "subject", "starts", "expires", "disclosure"),
    )
    require(
        record["activities"]
        in (["local-code-scan"], ["repository-copy", "local-code-scan"])
        and record["statement"] == "own-or-may-review"
        and record["disclosure"] == "private",
        "This permission does not cover a code scan",
    )
    subject = record["subject"]
    require(isinstance(subject, str) and subject and subject.isprintable())
    require(
        timestamp(record["starts"]) <= at < timestamp(record["expires"]),
        "Authorization not currently valid",
    )


def scope(record, asset):
    require(
        host(asset) in record["assets"] and asset not in record["exclusions"],
        "Asset outside exact authorized scope",
    )
