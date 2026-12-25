"""What the `odoo` adapter owns besides its tool: its field in the signed scope and its login."""


def valid_fields(fields):
    """The numeric ID of the Odoo user. An integer spelled in another base has another type here."""
    return set(fields) == {"odoo_user"} and type(fields["odoo_user"]) is int and 0 < fields["odoo_user"] < 1 << 31


def environment(credentials):
    """The variables Odoo's client reads, from what the broker issued for the stack."""
    return {
        "ODOO_URL": credentials["url"],
        "ODOO_DB": credentials["database"],
        "ODOO_USER": credentials["login"],
        "ODOO_PASSWORD": credentials["api_key"],
    }
