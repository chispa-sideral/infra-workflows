"""The stacks whose login the broker issues for each job.

A module holds its own scope fields (`valid_fields`, the same rule as the broker's issuer module) and
turns one stack's issued credentials into the variables its tool reads (`environment`). It serves the
adapter it is registered under or, with `ADAPTER` and `FIELD`, the stacks of that adapter that declare
that field; its `PROVIDER` is then the one whose login it issues.
"""

from . import cloudflare, odoo

ISSUED = {"cloudflare": cloudflare, "odoo": odoo}


def issuer(stack):
    """The name of the one issuer that serves a stack, None when the broker issues nothing for it."""
    for name, module in ISSUED.items():
        adapter, field = getattr(module, "ADAPTER", name), getattr(module, "FIELD", None)
        if stack["adapter"] == adapter and (field is None or field in stack):
            return name
    return None


def issued_provider(stack):
    """The provider whose login the broker issues for a stack, in place of the tenant's shared one."""
    return getattr(ISSUED.get(issuer(stack)), "PROVIDER", None)
