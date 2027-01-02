"""Issuer modules: credentials of one target system, issued for one job execution and revoked when it ends.

`ISSUERS` registers a module under the name its tenant settings have. A module owns nothing in the signed
scope, whose fields are the core's alone (docs/intent.md#the-signed-scope-is-closed). It defines:

- `valid_settings(settings)`: whether these are its tenant settings, without the wrapped `secret`.
- `revoke(settings, secret, job)`: end everything it issued to `job`, and nothing `issue_runtime` did.
  It may be called again, and for a job that was given nothing.

and one of two ways to issue:

- `issue(settings, secret, job, stacks)`, for the stacks of the adapter with the module's name: one flat map of
  strings per entry of `stacks`, in the same order.
- `PROVIDER` and `issue_login(settings, secret, job, write, request_ip)`, for the login of that OpenTofu provider:
  one flat map of strings that every stack of the job shares. `write` is true only for `apply`, and
  `request_ip` lists the CIDRs the calling tenant's jobs come from, empty when it declares none.

`secret` is the unwrapped object and `job` the verified job execution ID. Each is called once per job execution and
tenant, and a call that fails leaves nothing behind that it could remove. The workflow masks a value of at least
eight characters, surrounding spaces not counted, whose name contains `key`, `token`, `password`, `secret` or
`private` and does not end in `_id`, so every secret one must be like that.

- `issue_runtime(settings, secret, job, users)`, only for the runtime keys that scopes of schemas 1 to 3 declare:
  one lasting key, a string, per entry of `users`, in the same order. `job` only names the execution that asked.

A failure is a `Denied` with a fixed category. No key, password or text from the target goes into it.
docs/broker.md#responsibilities-and-boundaries says when a target belongs here.
"""

from types import ModuleType

from . import cloudflare, odoo

# A module has only the functions its kind needs, so what each defines is not one type.
ISSUERS: dict[str, ModuleType] = {"cloudflare": cloudflare, "odoo": odoo}
