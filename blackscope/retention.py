"""Local housekeeping only. Never authorize review or traverse a follow-up ID."""

import os
import re
from hashlib import sha256

from . import findings_store, workflow
from .assessment import demo, synthetic
from .guidance import recorded
from .policy import Denied, digest, exact, now, require, timestamp
from .recovery import recognized
from .reporting import markdown, outline
from .storage import LIMIT, RETIRED, load, locked, regular, workspace


def _check_draft(folder, context, result, end):
    require(context["authorization"]["disclosure"] == "separate-approval")
    approval = load(folder / "approval.json")
    require(type(approval) is dict)
    approved = timestamp(approval.get("timestamp"))
    require(timestamp(result["date"]) <= approved <= end)
    workflow.check_grant(context["authorization"], approved, context["source"])
    after = approval.get("after")
    fingerprint = approval.get("after_sha256")
    if after is not None:
        require(
            isinstance(after, str)
            and re.fullmatch("[a-f0-9]{32}", after)
            and after != context["assessment_id"]
            and isinstance(fingerprint, str)
            and re.fullmatch("[a-f0-9]{64}", fingerprint)
        )
    finding = next(
        (item for item in result["findings"] if item["id"] == approval.get("finding")),
        None,
    )
    require(finding is not None, "Draft not tied to a recorded observation")
    source = context["source"]
    simulated = source in ("synthetic", "lab")
    expected = {
        "finding": finding["id"],
        "report_sha256": digest(result),
        **dict.fromkeys(workflow.ATTESTATIONS, True),
        "verification": "observation",
        "timestamp": approval["timestamp"],
        "remediation_status": "operator-confirmed-closed",
    }
    if after is not None:
        expected.update(after=after, after_sha256=fingerprint)
    if "source" in approval:
        expected.update(source=source, simulated=simulated)
        if simulated:
            expected["remediation_status"] = "simulated-closure"
    elif source == "lab":
        expected.update(simulated=True, remediation_status="simulated-closure")
    require(approval == expected)
    draft = outline(
        finding["rule"],
        synthetic=simulated,
        live=source in ("https", "lab"),
        improved=after is not None,
    )
    with regular(folder / "education.md", private=True) as stream:
        require(stream.read(LIMIT + 1) == draft.encode())


def _check_records(folder, key, names):
    context = workflow._stored_context(folder, key)
    source = context["source"]
    require(
        source in ("synthetic", "lab", "operator", "https", "findings")
        and "seal" in context,
        "Sealed assessments only",
    )
    opened = timestamp(context["opened"])
    grant = context["authorization"]
    deadline = timestamp(grant["expires"])
    if source == "synthetic":
        original = demo(opened)
        require(deadline <= timestamp(original["expires"]))
        require(grant == original | {"expires": grant["expires"]})
    expected = {"authorization.json"}
    end = now()
    revoked = "revoked.json" in names
    if revoked:
        record = load(folder / "revoked.json")
        exact(record, ("assessment_id", "revoked"))
        require(record["assessment_id"] == key)
        require(opened <= timestamp(record["revoked"]) <= end)
        end = timestamp(record["revoked"])
        expected.add("revoked.json")
    if source in ("lab", "https") and "attempt.json" in names:
        attempt = load(folder / "attempt.json")
        exact(attempt, ("assessment_id", "authorization_sha256", "started"))
        started = timestamp(attempt["started"])
        require(
            attempt["assessment_id"] == key
            and attempt["authorization_sha256"] == digest(context)
            and opened <= started <= end
            and started < deadline
        )
        expected.add("attempt.json")
    if source == "findings":
        expected.update(findings_store.managed(folder, context, names, end))
    elif "evidence.json" in names:
        result = workflow._checked_result(folder, context)
        require(timestamp(result["date"]) <= end)
        if source == "synthetic":
            require(result["observations"] == synthetic()["controls"])
        expected.update(("evidence.json", "receipt.json"))
        if "report.json" in names:
            result = recorded(result, load(folder / "report.json"))
            with regular(folder / "report.md", private=True) as stream:
                require(stream.read(LIMIT + 1) == markdown(result).encode())
            expected.update(("report.json", "report.md"))
            if "approval.json" in names:
                _check_draft(folder, context, result, end)
                expected.update(("approval.json", "education.md"))
    require(names == expected, "Unexpected or incomplete inventory")
    return {
        "assessment_id": key,
        "source": source,
        "delete_by": grant["expires"],
        "due": revoked or now() >= deadline,
        "revoked": revoked,
        "files": sorted(expected),
    }


def unverified(folder, key, names):
    """Allow removal of a record whose content this version cannot check.

    It must still be the named record and hold only private regular files of ours.
    """
    require(names and all(map(recognized, names)), "Unrecognized file in record")
    for name in names:
        with regular(folder / name, private=True):
            continue
    context = {}
    try:
        context = load(folder / "authorization.json", canonical=False)
        stored = context["assessment_id"]
    except (Denied, OSError, ValueError, RecursionError, KeyError, TypeError):
        stored = key
    require(stored == key, "Permission belongs to another record")
    source, expires = None, None
    try:
        if context["source"] in ("synthetic", "lab", "operator", "https"):
            source = context["source"]
        deadline = timestamp(context["authorization"]["expires"])
        expires = context["authorization"]["expires"]
    except (Denied, ValueError, KeyError, TypeError):
        deadline = None
    revoked = "revoked.json" in names
    return {
        "assessment_id": key,
        "source": source,
        "delete_by": expires,
        "due": revoked or (None if deadline is None else now() >= deadline),
        "revoked": revoked,
        "files": sorted(names),
        "verified": False,
    }


def _summary(folder, key, names, accept):
    try:
        return _check_records(folder, key, names) | {"verified": True}
    except (Denied, OSError, ValueError, RecursionError, KeyError, TypeError):
        if not accept:
            raise
    return unverified(folder, key, names)


def _identity(fd, name):
    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
    return info.st_dev, info.st_ino, info.st_ctime_ns


def _inventory(folder, fd, key, accept):
    names = set(os.listdir(fd))
    identities = {name: _identity(fd, name) for name in names}
    summary = _summary(folder, key, names, accept)
    hashes = {}
    for name in summary["files"]:
        limit = findings_store.limit(name) if summary["source"] == "findings" else LIMIT
        with regular(folder / name, private=True, limit=limit) as stream:
            hashes[name] = sha256(stream.read(limit + 1)).hexdigest()
    require(os.path.samestat(os.fstat(fd), folder.lstat()))
    require(identities == {name: _identity(fd, name) for name in os.listdir(fd)})
    bound = {"id": key, "files": hashes, "identities": identities}
    if not summary["verified"]:
        bound["verified"] = False
    summary["inventory_sha256"] = digest(bound)
    return summary, identities


def inspect(key, *, accept_unverified=False):
    folder = workspace(key)
    with locked(folder, exclusive=True) as fd:
        return _inventory(folder, fd, key, accept_unverified)[0]


def delete(key, confirmation, fingerprint, *, accept_unverified=False):
    require(confirmation == key, "Repeat the exact assessment ID")
    folder = workspace(key)
    with locked(folder, exclusive=True) as fd:
        summary, identities = _inventory(folder, fd, key, accept_unverified)
        require(summary["inventory_sha256"] == fingerprint, "Inspect inventory again")
        marker = os.open(
            RETIRED,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=fd,
        )
        try:
            os.close(marker)
            os.fsync(fd)
            for name in summary["files"]:
                require(_identity(fd, name) == identities[name])
                os.unlink(name, dir_fd=fd)
            os.fsync(fd)
            require(os.listdir(fd) == [RETIRED])
        except (Denied, OSError, KeyboardInterrupt) as error:
            raise Denied(
                "Deletion incomplete or uncertain; preserve retirement marker and check privately"
            ) from error
