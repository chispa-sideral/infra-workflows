"""Per-job Odoo API keys, minted and revoked by the server action a tenant deploys in its Odoo.

The action ships with this project as `components/odoo/job-keys.mjs`. `settings` is the tenant's
`odoo` entry in the operator's configuration, so no request chooses the host or the action.
"""

import re

from .transport import Denied, fetch, json_object

API_KEY = re.compile(r"[\x21-\x7e]{16,256}")


def need(condition, category="odoo"):
    if not condition:
        raise Denied(502, category)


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


def run(settings, password, request):
    """Log in as the tenant's service account and run the action with `request`."""
    database = settings["database"]
    user = rpc(settings, "common", "authenticate", database, settings["login"], password, {})
    need(type(user) is int and user > 0, "odoo_login")
    call = ("ir.actions.server", "run", [[settings["action_id"]]], {"context": {"infra_workflows": request}})
    answer = rpc(settings, "object", "execute_kw", database, user, password, *call)
    need(isinstance(answer, dict))
    return answer


def mint(settings, password, check_run_id, login):
    """A new API key of the active user `login`, named after the job execution."""
    request = {"operation": "mint", "check_run_id": check_run_id, "login": login}
    key = run(settings, password, request).get("api_key")
    need(isinstance(key, str) and bool(API_KEY.fullmatch(key)))
    return key


def revoke(settings, password, check_run_id):
    """Delete the job execution's key; returns how many keys there were, zero included."""
    revoked = run(settings, password, {"operation": "revoke", "check_run_id": check_run_id}).get("revoked")
    need(type(revoked) is int)
    return revoked
