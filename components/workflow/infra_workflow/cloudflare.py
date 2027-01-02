"""The Cloudflare login the broker issues: one API token for a whole account, shared by the job's stacks."""

PROVIDER = "cloudflare/cloudflare"
# The name of this login's issuer at the broker.
ISSUER = "cloudflare"
# A root that also acts on another tenant's account declares this variable with that tenant's owner ID at its end.
TENANT_VARIABLE = "cloudflare_api_token_"


def environment(credentials):
    """The variable the provider reads, from what the broker issued."""
    return {"CLOUDFLARE_API_TOKEN": credentials["api_token"]}


def tenant_value(credentials):
    """The value of a tenant's variable, from what the broker issued at that tenant."""
    return credentials["api_token"]
