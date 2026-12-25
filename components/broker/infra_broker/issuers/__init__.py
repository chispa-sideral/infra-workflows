"""Issuer modules: credentials of one target system, issued for one job execution and revoked when it ends.

`ISSUERS` registers a module under the stack adapter it serves. A module defines:

- `valid_fields(fields)`: whether these are its adapter's own fields on a signed scope stack, that is
  every field beyond `id`, `adapter`, `path` and `providers`. The workflow holds the same rule.
- `valid_settings(settings)`: whether these are its tenant settings, without the wrapped `secret`.
- `issue(settings, secret, job, stacks)`: one flat map of strings per entry of `stacks`, in the same
  order. `secret` is the unwrapped object, `job` the verified job execution ID, and each entry a
  stack's own fields. It is called once per job execution. The workflow masks a value of at least
  eight characters, surrounding spaces not counted, whose name contains `key`, `token`, `password`,
  `secret` or `private` and does not end in `_id`, so every secret one must be like that.
- `revoke(settings, secret, job)`: end everything `issue` gave to `job`. It may be called again, and
  for a job that was given nothing.

A failure is a `Denied` with a fixed category. No key, password or text from the target goes into it.
docs/broker.md#responsibilities-and-boundaries says when a target belongs here.
"""

from . import odoo

ISSUERS = {"odoo": odoo}
