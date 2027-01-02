"""What the broker issues for each job: a login per stack for some adapters, and the login of some providers.

A login for a stack goes by the stack's ID. A provider's goes by the provider, `cloudflare/cloudflare`, or for
another tenant by that tenant's owner ID and the provider, `789/cloudflare/cloudflare`: names no stack can have.
"""

from . import cloudflare, odoo

# By adapter, which is also the issuer's name at the broker.
STACKS = {"odoo": odoo}
LOGINS = {module.PROVIDER: module for module in (cloudflare,)}
# The adapter whose stacks use logins by provider.
PROVIDER_ADAPTER = "opentofu"


def issued_providers(stack, opted_in):
    """The providers of a stack whose login is issued for the tenant itself, in place of its shared one."""
    return sorted(set(stack["providers"]) & set(opted_in)) if stack["adapter"] == PROVIDER_ADAPTER else []


def login_names(stacks, opted_in):
    """The logins by provider that one phase of these reviewed stacks needs."""
    own = {provider for stack in stacks for provider in issued_providers(stack, opted_in)}
    return sorted(own.union(*(stack.get("tenant_logins", []) for stack in stacks)))


def split(login):
    """The other tenant's owner ID, None for the tenant's own login, and the provider."""
    parts = login.split("/")
    return (parts[0] if len(parts) == 3 else None), "/".join(parts[-2:])


def expected(stacks, logins):
    """The issuer of each login a job receives, by the login's name, as `/v1/revoke` names the issuer."""
    found = {stack["id"]: stack["adapter"] for stack in stacks if stack["adapter"] in STACKS}
    for login in logins:
        tenant, provider = split(login)
        issuer = LOGINS[provider].ISSUER
        found[login] = f"{tenant}/{issuer}" if tenant else issuer
    return found


def tenant_variable(login):
    """The name of the variable that receives another tenant's login."""
    tenant, provider = split(login)
    return f"{LOGINS[provider].TENANT_VARIABLE}{tenant}"
