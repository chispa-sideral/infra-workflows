"""Issuer modules: credentials of one target system, issued for one job execution and revoked when it ends.

A signed scope can also declare runtime keys: lasting ones, for a consumer's application instead of a job.

`ISSUERS` registers a module under the name its tenant settings have. It serves the stacks of the adapter
with that name, or, when it defines `ADAPTER` and `FIELD`, the stacks of that adapter that declare that
field. A module defines:

- `valid_fields(fields)`: whether these are its own fields on a signed scope stack, that is every
  field beyond `id`, `adapter`, `path`, `providers` and `tenant`. The workflow holds the same rule.
  A module that accepts `runtime_keys` holds it to a nonempty map from key names to its target's users;
  the core holds the names to the scope's `exports`.
- `valid_settings(settings)`: whether these are its tenant settings, without the wrapped `secret`.
- `issue(settings, secret, job, stacks, write, request_ip)`: one flat map of strings per entry of
  `stacks`, in the same order. `secret` is the unwrapped object, `job` the verified job execution ID,
  and each entry a stack's `id` and own fields. `write` is true only for `apply`, and `request_ip`
  lists the CIDRs the calling tenant's jobs come from, empty when it declares none. It is called once
  per job execution and tenant, and a call that fails leaves nothing behind that it could remove.
  The workflow masks a value of at least
  eight characters, surrounding spaces not counted, whose name contains `key`, `token`, `password`,
  `secret` or `private` and does not end in `_id`, so every secret one must be like that.
- `issue_runtime(settings, secret, job, users)`: one lasting key, a string, per entry of `users`, in the
  same order. `job` only names the execution that asked.
- `revoke(settings, secret, job)`: end everything `issue` gave to `job`, and nothing `issue_runtime` did.
  It may be called again, and for a job that was given nothing.

A failure is a `Denied` with a fixed category. No key, password or text from the target goes into it.
docs/broker.md#responsibilities-and-boundaries says when a target belongs here.
"""

from types import ModuleType

from . import cloudflare, odoo

# A module has only the functions its stacks can need, so what each defines is not one type.
ISSUERS: dict[str, ModuleType] = {"cloudflare": cloudflare, "odoo": odoo}
