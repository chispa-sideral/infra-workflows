"""Odoo API keys, minted and revoked by the server action a tenant deploys in its Odoo.

The action ships with this project as `components/odoo/job-keys.mjs`.
"""

import re

from ..transport import Denied, fetch, json_object

# An exact https origin: the service password is posted there and nowhere else.
SETTINGS = {
    "url": re.compile(r"https://[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::[1-9][0-9]{0,4})?"),
    "database": re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}"),
    "login": re.compile(r"[\x21-\x7e]{1,128}"),
}
KEY = {"login": re.compile(r"[^\x00-\x1f\x7f]{1,256}"), "api_key": re.compile(r"[\x21-\x7e]{16,256}")}


def matches(value, patterns):
    return all(
        isinstance(value.get(name), str) and pattern.fullmatch(value[name]) for name, pattern in patterns.items()
    )


def valid_user(value):
    """The numeric ID of an Odoo user. An integer spelled in another base has another type here."""
    return type(value) is int and 0 < value < 1 << 31


def valid_fields(fields):
    """The user the stack runs as and, by name, the user of each runtime key."""
    keys = fields.get("runtime_keys")
    return (
        {"odoo_user"} <= set(fields) <= {"odoo_user", "runtime_keys"}
        and valid_user(fields["odoo_user"])
        and ("runtime_keys" not in fields or (isinstance(keys, dict) and bool(keys)))
        and all(valid_user(user) for user in (keys or {}).values())
    )


def valid_settings(settings):
    return (
        set(settings) == {*SETTINGS, "action_id"}
        and matches(settings, SETTINGS)
        and int(settings["url"].partition(":")[2].partition(":")[2] or 443) < 1 << 16
        and type(settings["action_id"]) is int
        and settings["action_id"] > 0
    )


def issue(settings, secret, job, stacks, **_):
    # Odoo keys have no read-only form and no address limit.
    keys = mint(settings, secret, "mint", job, [stack["odoo_user"] for stack in stacks])
    target = {"url": settings["url"], "database": settings["database"]}
    return [target | {"login": key["login"], "api_key": key["api_key"]} for key in keys]


def issue_runtime(settings, secret, job, users):
    return [key["api_key"] for key in mint(settings, secret, "mint_runtime", job, users)]


def mint(settings, secret, operation, job, users):
    """A key per user, in two calls and one Odoo transaction: all of them or none."""
    keys = run(settings, secret, {"operation": operation, "check_run_id": job, "user_ids": users}).get("keys")
    need(isinstance(keys, list) and len(keys) == len(users))
    need(all(isinstance(key, dict) and matches(key, KEY) for key in keys))
    return keys


def revoke(settings, secret, job):
    need(type(run(settings, secret, {"operation": "revoke", "check_run_id": job}).get("revoked")) is int)


def need(condition, category="odoo"):
    if not condition:
        raise Denied(502, category)


def run(settings, secret, request):
    """Log in as the tenant's service account and run the action with `request`."""
    password = secret.get("password")
    # The password was wrapped together with the one host it may be sent to.
    if secret != {"url": settings["url"], "password": password} or not isinstance(password, str) or not password:
        raise Denied(403, "key")
    database = settings["database"]
    user = rpc(settings, "common", "authenticate", database, settings["login"], password, {})
    need(type(user) is int and user > 0, "odoo_login")
    call = ("ir.actions.server", "run", [[settings["action_id"]]], {"context": {"infra_workflows": request}})
    answer = rpc(settings, "object", "execute_kw", database, user, password, *call)
    need(isinstance(answer, dict))
    return answer


def rpc(settings, service, method, *arguments):
    body = {
        "jsonrpc": "2.0",
        "method": "call",
        "id": 1,
        "params": {"service": service, "method": method, "args": arguments},
    }
    status, data = fetch("POST", settings["url"] + "/jsonrpc", {"User-Agent": "infra-broker"}, body)
    answer = json_object(data) or {}
    # Odoo reports a failure as `error`, with a traceback that can quote the request. None of it is kept.
    need(status == 200 and "error" not in answer and "result" in answer)
    return answer["result"]
