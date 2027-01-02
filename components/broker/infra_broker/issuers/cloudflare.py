"""Cloudflare API tokens: one per job, for the tenant's whole account and the caller's addresses.

They are account-owned tokens of the tenant's one account: they read in a preview and write in an apply.
Their names say which job they belong to.
"""

from datetime import UTC, datetime
import ipaddress
import re
import time

from ..transport import Denied, fetch, json_object

# The OpenTofu provider whose login this is.
PROVIDER = "cloudflare/cloudflare"

ACCOUNTS = "https://api.cloudflare.com/client/v4/accounts/"
IDENTIFIER = re.compile(r"[0-9a-f]{32}")
TOKEN_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
SECRET = re.compile(r"[\x21-\x7e]{16,512}")
GROUP_NAME = re.compile(r"[\x21-\x7e](?:[\x20-\x7e]{0,126}[\x21-\x7e])?")
# The resource each level of a phase names, as Cloudflare spells it in a permission group's `scopes`.
LEVELS = {"account": "com.cloudflare.api.account", "zone": "com.cloudflare.api.account.zone"}
LIST_LIMIT = 256

PREFIX = "infra-workflows job "
JOB_NAME = re.compile(re.escape(PREFIX) + r"[1-9][0-9]{0,19} [a-z0-9-]{1,32}")
PRUNE_MODES = {"own": "own", "all": "all", "none": "none", True: "all", False: "none"}
# Few enough to fit in a revoke request beside the job's own tokens; the next one continues.
PRUNE_LIMIT = 10
# A token is expired only when no clock difference can explain it.
PRUNE_MARGIN = 60
PAGE_SIZE, PAGE_LIMIT = 50, 100
BODY_LIMIT = 1 << 22


def distinct(value, valid):
    return (
        isinstance(value, list)
        and 1 <= len(value) <= LIST_LIMIT
        and all(isinstance(item, str) and valid(item) for item in value)
        and len(value) == len(set(value))
    )


def manages_tokens(name):
    """Whether a group can manage API tokens: with that, a job could mint itself a lasting one.

    Cloudflare refuses such a group to a token that another token creates.
    """
    return "api token" in name.lower() and not reads(name)


def reads(name):
    return name.endswith(" Read")


def valid_phase(groups, phase):
    """Group names by level, in place of the phase's default; a preview's are read-only."""
    return (
        isinstance(groups, dict)
        and bool(groups)
        and groups.keys() <= LEVELS.keys()
        and all(distinct(names, GROUP_NAME.fullmatch) for names in groups.values())
        and all(allowed(name, phase) for names in groups.values() for name in names)
    )


def allowed(name, phase):
    return reads(name) if phase == "preview" else not manages_tokens(name)


def valid_permissions(permissions):
    return (
        isinstance(permissions, dict)
        and bool(permissions)
        and permissions.keys() <= {"preview", "apply"}
        and all(valid_phase(groups, phase) for phase, groups in permissions.items())
    )


def valid_settings(settings):
    ttl, prune = settings.get("ttl_minutes", 50), settings.get("prune_expired", "own")
    return (
        {"account_id"} <= set(settings) <= {"account_id", "ttl_minutes", "prune_expired", "permissions"}
        and isinstance(settings["account_id"], str)
        and bool(IDENTIFIER.fullmatch(settings["account_id"]))
        # At least as long as the longest managed job.
        and type(ttl) is int
        and 45 <= ttl <= 60
        and (type(prune) is bool or (isinstance(prune, str) and prune in PRUNE_MODES))
        and ("permissions" not in settings or valid_permissions(settings["permissions"]))
    )


def need(condition, category="cloudflare", status=502):
    if not condition:
        raise Denied(status, category)


def issue_login(settings, secret, job, *, write, request_ip):
    # Without addresses a token would work from anywhere.
    need(request_ip, "request_ip", 403)
    account, phase = Account(settings, secret), "apply" if write else "preview"
    expires = int(time.time()) + settings.get("ttl_minutes", 50) * 60
    request = {
        "name": f"{PREFIX}{job} {phase}",
        "policies": policies(settings, phase, account.pages("tokens/permission_groups")),
        "expires_on": datetime.fromtimestamp(expires, UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "condition": {"request.ip": {"in": list(request_ip)}},
    }
    created = []
    try:
        return {"api_token": account.create(request, expires, created)}
    except Exception:
        # Also a token whose answer was lost or refused. What this cannot remove expires soon.
        for clean in (lambda: account.delete(created), lambda: account.delete(account.issued_to(job))):
            try:
                clean()
            except Denied:
                pass
        raise


def revoke(settings, secret, job):
    account = Account(settings, secret)
    tokens = account.tokens()
    account.delete([token["id"] for token in tokens if belongs(token, job)])
    mode = PRUNE_MODES[settings.get("prune_expired", "own")]
    expired = [
        token["id"]
        for token in tokens
        if not belongs(token, job)
        and (mode == "all" or (mode == "own" and JOB_NAME.fullmatch(token["name"])))
        and 0 < timestamp(token.get("expires_on")) < time.time() - PRUNE_MARGIN
    ]
    try:
        account.delete(expired[:PRUNE_LIMIT])
    except Denied:
        # This job's tokens are gone, which is all that was asked; a later revoke prunes again.
        pass


def belongs(token, job):
    # With the space: job 12 is not job 123.
    return token["name"].startswith(f"{PREFIX}{job} ")


def timestamp(value):
    """Seconds since the epoch, or 0 for a value that names no exact time, such as the `null` of no expiry."""
    try:
        moment = datetime.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        moment = None
    return moment.timestamp() if moment is not None and moment.tzinfo is not None else 0


def networks(addresses):
    try:
        return {ipaddress.ip_network(address) for address in addresses}
    except (TypeError, ValueError):
        return None


def policies(settings, phase, groups):
    """One policy per level, because an account and its zones are different resources."""
    account = f"{LEVELS['account']}.{settings['account_id']}"
    # Every zone of the account. Cloudflare checks a token for one zone against the minter's own permissions.
    resources = {"account": {account: "*"}, "zone": {account: {LEVELS["zone"] + ".*": "*"}}}
    named = settings.get("permissions", {}).get(phase)
    selected = {
        level: every_group(groups, level, phase)
        if named is None
        else [group_id(groups, level, name) for name in named.get(level, [])]
        for level in LEVELS
    }
    need(any(selected.values()), "cloudflare_permission", 403)
    return [
        {"effect": "allow", "resources": resources[level], "permission_groups": [{"id": group} for group in found]}
        for level, found in selected.items()
        if found
    ]


def selectable(groups, level):
    """The groups of this level that Cloudflare lets the minter grant."""
    return [
        group
        for group in groups
        if isinstance(group.get("scopes"), list)
        and LEVELS[level] in group["scopes"]
        and group.get("is_selectable", True) is True
    ]


def every_group(groups, level, phase):
    return [group["id"] for group in selectable(groups, level) if allowed(group["name"], phase)]


def group_id(groups, level, name):
    """The one selectable group of this name at this level; the same name can exist at both."""
    found = [group["id"] for group in selectable(groups, level) if group["name"] == name]
    need(len(found) == 1, "cloudflare_permission", 403)
    return found[0]


def restricted(token, request, expires):
    """Whether Cloudflare's answer confirms the addresses and the expiry that were asked for.

    Cloudflare's guide spells the condition `request.ip` and its API schema `request_ip`. Either may
    come back; a token without it, should the API ignore what it was sent, is not handed out.
    """
    condition = token.get("condition")
    if not isinstance(condition, dict) or len(condition) != 1:
        return False
    addresses = condition.get("request.ip", condition.get("request_ip"))
    return (
        isinstance(addresses, dict)
        and addresses.keys() <= {"in", "not_in"}
        and not addresses.get("not_in")
        and isinstance(addresses.get("in"), list)
        and networks(addresses["in"]) == networks(request["condition"]["request.ip"]["in"])
        and time.time() < timestamp(token.get("expires_on")) <= expires
    )


class Account:
    """The token endpoints of the one account the tenant's minter token was wrapped for."""

    def __init__(self, settings, secret):
        token = secret.get("api_token")
        need(
            secret == {"account_id": settings["account_id"], "api_token": token}
            and isinstance(token, str)
            and bool(SECRET.fullmatch(token)),
            "key",
            403,
        )
        self.url = ACCOUNTS + settings["account_id"] + "/"
        self.headers = {"Authorization": "Bearer " + token, "User-Agent": "infra-broker"}

    def call(self, method, path, body=None):
        """Status and `result`. Cloudflare's own error text can quote the request, so none of it is kept."""
        status, data = fetch(method, self.url + path, self.headers, body, BODY_LIMIT)
        need(status not in {401, 403}, "cloudflare_login")
        answer = json_object(data) or {}
        # A `200` that does not say it succeeded confirms nothing, a deletion least of all.
        need(status != 200 or answer.get("success") is True)
        return status, answer.get("result") if status == 200 else None

    def pages(self, path, query=""):
        """Every entry of a list. Its counts ignore filters, so it ends with a page that brings nothing new."""
        found = {}
        for page in range(1, PAGE_LIMIT + 1):
            _, rows = self.call("GET", f"{path}?{query}page={page}&per_page={PAGE_SIZE}")
            need(
                isinstance(rows, list)
                and all(
                    isinstance(row, dict)
                    and isinstance(row.get("name"), str)
                    and isinstance(row.get("id"), str)
                    and TOKEN_ID.fullmatch(row["id"])
                    for row in rows
                )
            )
            fresh = {row["id"]: row for row in rows if row["id"] not in found}
            if not fresh:
                return list(found.values())
            found |= fresh
        raise Denied(502, "cloudflare")

    def tokens(self):
        return self.pages("tokens", "include_expired=true&")

    def issued_to(self, job):
        return [token["id"] for token in self.tokens() if belongs(token, job)]

    def create(self, request, expires, created):
        """The new token's value. Its ID joins `created` before anything about it can be refused."""
        _, token = self.call("POST", "tokens", request)
        need(isinstance(token, dict) and isinstance(token.get("id"), str) and TOKEN_ID.fullmatch(token["id"]))
        created.append(token["id"])
        need(restricted(token, request, expires), "cloudflare_restriction")
        value = token.get("value")
        need(isinstance(value, str) and SECRET.fullmatch(value))
        return value

    def delete(self, tokens):
        """Delete each token, also after one failed; a token that is already gone is no failure."""
        failure = None
        for token in tokens:
            try:
                status, _ = self.call("DELETE", "tokens/" + token)
                need(status in {200, 404})
            except Denied as denied:
                failure = failure or denied
        if failure is not None:
            raise failure
