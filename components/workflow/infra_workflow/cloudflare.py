"""The login of an `opentofu` stack that declares `cloudflare`: a Cloudflare API token issued per job.

The field rules are the broker's own for the same field; the contract suite holds both to one verdict.
"""

import re

# It serves the stacks of this adapter that declare this field, in place of this provider's shared login.
ADAPTER, FIELD, PROVIDER = "opentofu", "cloudflare", "cloudflare/cloudflare"

ZONE = re.compile(r"[0-9a-f]{32}")
GROUP_NAME = re.compile(r"[\x21-\x7e](?:[\x20-\x7e]{0,126}[\x21-\x7e])?")
LEVELS = {"account", "zone"}


def distinct(value, valid):
    return (
        isinstance(value, list)
        and 1 <= len(value) <= 32
        and all(isinstance(item, str) and valid(item) for item in value)
        and len(value) == len(set(value))
    )


def valid_group(name):
    """Any group but one that manages API tokens: with that, a job could mint itself a lasting one."""
    return bool(GROUP_NAME.fullmatch(name)) and (name.endswith(" Read") or "api token" not in name.lower())


def valid_phase(groups, valid):
    return (
        isinstance(groups, dict)
        and bool(groups)
        and groups.keys() <= LEVELS
        and all(distinct(names, valid) for names in groups.values())
    )


def valid_fields(fields):
    """The permission groups of each phase by level, a preview's read-only, and the zones of zone groups."""
    own = fields.get(FIELD)
    return (
        set(fields) == {FIELD}
        and isinstance(own, dict)
        and {"preview", "apply"} <= set(own) <= {"preview", "apply", "zones"}
        and valid_phase(own["preview"], lambda name: valid_group(name) and name.endswith(" Read"))
        and valid_phase(own["apply"], valid_group)
        and ("zones" in own) == ("zone" in own["preview"] or "zone" in own["apply"])
        and ("zones" not in own or own["zones"] == ["*"] or distinct(own["zones"], ZONE.fullmatch))
    )


def environment(credentials):
    """The variable the provider reads, from what the broker issued for the stack."""
    return {"CLOUDFLARE_API_TOKEN": credentials["api_token"]}
