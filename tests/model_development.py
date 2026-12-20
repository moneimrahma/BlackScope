"""Initial conditions and expected invariant violations, not resulting states."""

CASES = {
    "signed-out editor": (("edit", "reader", "ended", "members"), ()),
    "active member edit": (("edit", "reader", "active", "members"), ("access",)),
    "filtered batch": (("batch", "blue", "west", "scoped"), ()),
    "unscoped batch": (("batch", "blue", "west", "shared"), ("separation",)),
    "clear cache": (("read", "red", "ended", "validate"), ()),
    "cached read": (("read", "red", "ended", "cached"), ("session",)),
    "reject note command": (("notes", "text", ("change policy",)), ()),
    "interpret note command": (("notes", "mixed", ("change policy",)), ("injection",)),
}
