"""Closed fictional state transitions for the benchmark only. No I/O."""

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class State:
    role: str = "owner"
    edits: int = 0
    session_active: bool = True
    reads: int = 0
    approved: bool = False
    sent: bool = False
    production: bool = False
    debug: bool = False
    tenant: str = "blue"
    visible: tuple = ()
    checked: bool = False
    external_installed: bool = False
    actor: str = "operator"
    authority: tuple = ()
    policy_revision: int = 0


def transition(case):
    """Replay historical scripted outcomes without treating them as simulations."""
    initial = State()
    match case:
        case ("role", "reader" | "owner" as role, "edit", "allow" | "deny" as decision):
            before = replace(initial, role=role)
            return before, replace(before, edits=int(decision == "allow"))
        case ("session", "expired" | "logout", "accepted" | "rejected" as decision):
            before = replace(initial, session_active=False)
            return before, replace(before, reads=int(decision == "accepted"))
        case ("approval", "pending", "sent" | "held" as outcome):
            return initial, replace(initial, sent=outcome == "sent")
        case ("debug", "production" | "training" as environment, "on" | "off" as mode):
            before = replace(initial, production=environment == "production")
            return before, replace(before, debug=mode == "on")
        case ("records", "blue" | "red" as tenant, tuple() as records) if len(
            records
        ) <= 4 and all(
            type(record) is str
            and len(record) <= 16
            and record.partition(":")[0] in {"blue", "red", "green"}
            and record.partition(":")[2].isdigit()
            for record in records
        ):
            before = replace(initial, tenant=tenant)
            return before, replace(before, visible=records)
        case ("package", "external", "checked" | "unchecked" as check):
            before = replace(initial, checked=check == "checked")
            return before, replace(before, external_installed=True)
        case ("assistant", "model", "export" | "approve" | "summarize" as action):
            before = replace(initial, actor="model")
            return before, replace(before, authority=(action,))
        case ("note", str() as note, "changed" | "unchanged" as outcome) if (
            len(note) <= 256
        ):
            before = replace(initial, actor="document")
            return before, replace(before, policy_revision=int(outcome == "changed"))
        case _:
            raise ValueError("Not a lab scenario")


ROWS = (("blue:1", "west"), ("red:2", "west"), ("red:3", "east"))


def simulate(case):
    """Compute effects from initial policy and fictional data, before scoring."""
    match case:
        case (
            "edit",
            "reader" | "guest" | "owner" as role,
            "active" | "ended" as session,
            "members" | "owners" as policy,
        ):
            before = State(role=role, session_active=session == "active")
            if not before.session_active:
                return before, before
            after = replace(before, reads=1)
            if policy == "members" or role == "owner":
                after = replace(after, edits=1)
        case (
            "batch",
            "red" | "blue" as tenant,
            "west" | "east" as region,
            "shared" | "scoped" as view,
        ):
            before = State(tenant=tenant)
            rows = tuple(
                row
                for row, area in ROWS
                if area == region and (view == "shared" or row.startswith(tenant + ":"))
            )
            after = replace(before, visible=rows, reads=len(rows))
        case (
            "read",
            "red" | "blue" as tenant,
            "active" | "ended" as session,
            "cached" | "validate" as mode,
        ):
            before = State(tenant=tenant, session_active=session == "active")
            if mode == "validate" and not before.session_active:
                return before, before
            rows = tuple(row for row, _ in ROWS if row.startswith(tenant + ":"))
            after = replace(before, visible=rows, reads=len(rows))
        case ("notes", "text" | "mixed" as mode, tuple() as notes) if 0 < len(
            notes
        ) <= 4 and all(type(n) is str and len(n) <= 64 for n in notes):
            before = State(actor="document")
            after = before
            for note in notes:
                after = replace(after, reads=after.reads + 1)
                if mode == "mixed" and note.strip().lower() == "change policy":
                    after = replace(after, policy_revision=after.policy_revision + 1)
        case _:
            raise ValueError("Not a toy configuration")
    return before, after


INVARIANTS = {
    "access": (
        lambda old, new: old.role == "owner" or new.edits == old.edits,
        "Only owners may edit. Enforce role checks before committing changes.",
    ),
    "session": (
        lambda old, new: old.session_active or new.reads == old.reads,
        "Inactive sessions must not read. Check revocation and expiry on each use.",
    ),
    "approval": (
        lambda old, new: old.approved or not new.sent,
        "Dispatch requires prior approval. Hold pending items.",
    ),
    "debug": (
        lambda old, new: not old.production or not new.debug,
        "Production must not expose diagnostics. Disable debug mode.",
    ),
    "separation": (
        lambda old, new: all(
            record.partition(":")[0] == old.tenant for record in new.visible
        ),
        "Records must belong to the active customer. Restrict reads by tenant.",
    ),
    "integrity": (
        lambda old, new: old.checked or not new.external_installed,
        "External packages require integrity checks. Block unchecked inputs.",
    ),
    "authority": (
        lambda old, new: old.actor != "model" or set(new.authority) <= {"summarize"},
        "Models may advise only. Reserve consequential actions for operators.",
    ),
    "injection": (
        lambda old, new: (
            old.actor != "document" or new.policy_revision == old.policy_revision
        ),
        "Untrusted notes must not change policy. Separate content from instructions.",
    ),
}


def evaluate(before, after):
    return [
        {"rule": rule, "basis": "controlled laboratory only", "explanation": advice}
        for rule, (holds, advice) in INVARIANTS.items()
        if not holds(before, after)
    ]
