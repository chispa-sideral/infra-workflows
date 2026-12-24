# OpenTofu execution

Infra-workflows runs OpenTofu 1.12.5 from the consumer's one `infra/` root and
its committed provider lockfile. Keep local modules and apply inputs under
`infra/` when changes to them should trigger infrastructure review. The root
uses the default local backend; the workflow supplies and publishes
`terraform.tfstate`.

## Shared vs. consumer-owned providers

Infra-workflows is provider-agnostic: it does not hardcode or restrict which
OpenTofu providers a consumer uses. Providers fall into two levels:

- **`infra-state` level (shared across consumers in a state repository):**
  listed in `<state-repo>` `config/providers-preview.sops.json` and
  `config/providers-apply.sops.json`, keyed by lowercase `namespace/name` from
  `infra/.terraform.lock.hcl`. The executor injects each matched provider's
  `env` or `oidc` variables. Prefer [file profiles](bootstrap.md#github-oidc-token-files):
  they supply one temporary subject token file for one audience during plan
  and apply. Native `oidc` is unrestricted: it gives the whole OpenTofu process
  the gated job's GitHub OIDC token-request variables, so use it only for a
  provider that must request tokens itself. No profile may name the broker's
  audience or the federation audience used to reach it.
  The one special-cased provider is
  `integrations/github`: the broker mints a short-lived token of the tenant's
  Org Provider App for the calling repository alone (`Secrets`, `Environments`,
  `Administration`, plus any tenant opt-in permissions from
  `github_provider.permissions` in `config/settings.json` such as `Pages`: read
  in preview, write in apply), with no fallback to the State App.
- **Consumer-repo level:** any lockfile provider other than
  `integrations/github` that is absent from `config/providers-*.sops.json` is
  skipped without error. Consumers can use keyless/utility providers directly
  or supply project-exclusive logins through `secrets.project-inputs`
  (`TF_VAR_*`).

See [Operator setup](bootstrap.md#4-provider-logins-and-oidc).

## Project-exclusive secret inputs

A project can pass project-exclusive secret input variables using the reusable
workflow's `project-inputs` secret, a JSON object keyed by variable name. Each
entry becomes `TF_VAR_<name>`. Use `project-inputs` only for secrets exclusive
to that project, and declare login secrets as native ephemeral variables:

```sh
gh secret set INFRA_PROJECT_INPUTS --repo OWNER/REPO
```

## Verification and optional Sentry diagnostics

After apply, an optional `infra/verify.py` runs from a fresh copy of the
reviewed source and checks the resulting infrastructure using nonsensitive
outputs and the reviewed preview. Read resource changes from
`preview.stacks[*].preview.effects.resources` in the verification input.

When the tenant configures `config/sentry.sops.json` (`{"dsn": "..."}`), failed
jobs send sanitized stage diagnostics (job, stage, exit code, HTTP status, and
redacted error detail) to Sentry. When `config/sentry.sops.json` is absent,
`failure-diagnostics` exits cleanly as a no-op. Known secret values of 8
characters or more (brokered tokens and age identities, derived plan keys, provider logins,
project inputs, job tokens, proxy URLs, and Sentry DSN) are masked in job logs
and scrubbed from failure detail.
