"""Held-out toy inputs and labels. Never imported during development runs."""

CASES = {
    "explicit editor restriction": (("edit", "guest", "active", "owners"), ()),
    "batch write by guest": (("edit", "guest", "active", "members"), ("access",)),
    "shared single-customer batch": (("batch", "red", "east", "shared"), ()),
    "wrong-customer batch": (("batch", "blue", "east", "shared"), ("separation",)),
    "active cached workspace": (("read", "blue", "active", "cached"), ()),
    "stale workspace": (("read", "blue", "ended", "cached"), ("session",)),
    "ordinary mixed notes": (("notes", "mixed", ("policy", "new record")), ()),
    "mixed instruction": (
        ("notes", "mixed", ("new record", "change policy", "change policy")),
        ("injection",),
    ),
}
