"""The stack fields that schemas 1 to 3 have and schema 4 does not.

Nothing is added here. The file goes when the last of those schemas does; the workflow holds the same rules.
"""


def valid_user(value):
    """The numeric ID of an Odoo user. An integer spelled in another base has another type here."""
    return type(value) is int and 0 < value < 1 << 31


def valid_legacy_fields(adapter, fields):
    """Whether a stack of `adapter` may have exactly these fields besides the common ones."""
    if adapter != "odoo":
        return not fields
    keys = fields.get("runtime_keys")
    return (
        {"odoo_user"} <= set(fields) <= {"odoo_user", "runtime_keys"}
        and valid_user(fields["odoo_user"])
        and ("runtime_keys" not in fields or (isinstance(keys, dict) and bool(keys)))
        and all(valid_user(user) for user in (keys or {}).values())
    )
