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


def valid_fields(fields):
    """The numeric ID of the Odoo user. An integer spelled in another base has another type here."""
    return set(fields) == {"odoo_user"} and type(fields["odoo_user"]) is int and 0 < fields["odoo_user"] < 1 << 31


def valid_settings(settings):
    return (
        set(settings) == {*SETTINGS, "action_id"}
        and matches(settings, SETTINGS)
        and int(settings["url"].partition(":")[2].partition(":")[2] or 443) < 1 << 16
        and type(settings["action_id"]) is int
        and settings["action_id"] > 0
    )


def issue(settings, secret, job, stacks):
    """A key per stack, in two calls and one Odoo transaction: all of them or none."""
    request = {"operation": "mint", "check_run_id": job, "user_ids": [stack["odoo_user"] for stack in stacks]}
    keys = run(settings, secret, request).get("keys")
    need(isinstance(keys, list) and len(keys) == len(stacks))
    need(all(isinstance(key, dict) and matches(key, KEY) for key in keys))
    target = {"url": settings["url"], "database": settings["database"]}
    return [target | {"login": key["login"], "api_key": key["api_key"]} for key in keys]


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
