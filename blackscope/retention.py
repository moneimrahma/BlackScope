"""Local housekeeping only. Never authorize review or traverse a follow-up ID."""

import os
import re
import sys
from hashlib import file_digest

from . import crypto_store, findings_store, stopping, system, workflow
from .assessment import demo, synthetic
from .guidance import recorded
from .policy import Denied, digest, exact, now, require, timestamp
from .recovery import names_record, recognized
from .reporting import markdown, outline
from .storage import LIMIT, RETIRED, WRITTEN, load, locked, regular, workspace

SOURCES = ("synthetic", "lab", "operator", "https", "findings", *crypto_store.REPORTS)


class Unidentified(Denied):
    """Nothing in the folder says which record it is. files lists what it holds."""

    def __init__(self, files):
        super().__init__("No file here says which record this is")
        self.files = files


def check_draft(folder, context, result, end):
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
        source in SOURCES and "seal" in context,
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
    elif source in crypto_store.REPORTS:
        expected.update(crypto_store.verify(folder, context))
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
                check_draft(folder, context, result, end)
                expected.update(("approval.json", "education.md"))
    require(names == expected, "Unexpected or incomplete inventory")
    _named_by(folder, key, names)
    return {
        "assessment_id": key,
        "source": source,
        "delete_by": grant["expires"],
        "due": revoked or now() >= deadline,
        "revoked": revoked,
        "files": sorted(expected),
    }


def _named_by(folder, key, names):
    """List the files that name this record. Refuse if any names another one."""
    found = []
    for name in sorted(names):
        with regular(folder / name, private=True, limit=sys.maxsize) as stream:
            if names_record(stream, name, key):
                found.append(name)
    return found


def unverified(folder, key, names):
    """Allow removal of a record whose content this version cannot check.

    It must hold only private regular files of ours, and none may name another
    record. The result says which files, if any, name this one.
    """
    require(names and all(map(recognized, names)), "Unrecognized file in record")
    named_by = _named_by(folder, key, names)
    context, source, expires = {}, None, None
    try:
        context = load(folder / "authorization.json", canonical=False)
        if context["source"] in SOURCES:
            source = context["source"]
        deadline = timestamp(context["authorization"]["expires"])
        expires = context["authorization"]["expires"]
    except (Denied, OSError, ValueError, RecursionError, KeyError, TypeError):
        deadline = None
    revoked = "revoked.json" in names
    return {
        "assessment_id": key,
        "source": source,
        "delete_by": expires,
        "due": revoked or (None if deadline is None else now() >= deadline),
        "revoked": revoked,
        "files": sorted(names),
        "named_by": named_by,
        "identified": bool(named_by),
        "verified": False,
    }


def _summary(folder, key, names, accept, unidentified):
    try:
        return _check_records(folder, key, names) | {"verified": True}
    except (Denied, OSError, ValueError, RecursionError, KeyError, TypeError):
        if not accept:
            raise
    summary = unverified(folder, key, names)
    if not summary["identified"] and not unidentified:
        raise Unidentified(summary["files"])
    return summary


def _identity(fd, name):
    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
    return info.st_dev, info.st_ino, info.st_ctime_ns


def _limit(name):
    if crypto_store.FILES.fullmatch(name):
        return crypto_store.MAX_FILE
    return findings_store.limit(name)


def _inventory(folder, fd, key, accept, unidentified):
    names = set(os.listdir(fd))
    identities = {name: _identity(fd, name) for name in names}
    summary = _summary(folder, key, names, accept, unidentified)
    hashes = {}
    for name in summary["files"]:
        limit = _limit(name) if summary["verified"] else sys.maxsize
        with regular(folder / name, private=True, limit=limit) as stream:
            hashes[name] = file_digest(stream, "sha256").hexdigest()
    require(os.path.samestat(os.fstat(fd), folder.lstat()))
    require(identities == {name: _identity(fd, name) for name in os.listdir(fd)})
    bound = {"id": key, "files": hashes, "identities": identities}
    if not summary["verified"]:
        bound.update(verified=False, identified=summary["identified"])
    summary["inventory_sha256"] = digest(bound)
    return summary, identities


def inspect(key, *, accept_unverified=False, accept_unidentified=False):
    folder = workspace(key)
    with locked(folder, exclusive=True) as fd:
        return _inventory(folder, fd, key, accept_unverified, accept_unidentified)[0]


def delete(
    key,
    confirmation,
    fingerprint,
    *,
    accept_unverified=False,
    accept_unidentified=False,
):
    require(confirmation == key, "Repeat the exact record ID")
    folder = workspace(key)
    with locked(folder, exclusive=True) as fd:
        summary, identities = _inventory(
            folder, fd, key, accept_unverified, accept_unidentified
        )
        require(summary["inventory_sha256"] == fingerprint, "Inspect inventory again")
        stopping.check()
        marker = os.open(
            RETIRED,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=fd,
        )
        WRITTEN.update((key, name) for name in (RETIRED, *summary["files"]))
        try:
            os.close(marker)
            system.flush(fd)
            for name in summary["files"]:
                require(_identity(fd, name) == identities[name])
                os.unlink(name, dir_fd=fd)
            system.flush(fd)
            require(os.listdir(fd) == [RETIRED])
        except (Denied, OSError, KeyboardInterrupt) as error:
            raise Denied(
                "Deletion incomplete or uncertain; preserve retirement marker and check privately"
            ) from error
