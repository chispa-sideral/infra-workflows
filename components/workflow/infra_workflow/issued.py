"""The adapters whose login the broker issues for each job.

An adapter's module holds its own scope fields (`valid_fields`, the same rule as the broker's issuer
module) and turns one stack's issued credentials into the variables its tool reads (`environment`).
"""

from . import odoo

ISSUED = {"odoo": odoo}
