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
  `env` or `oidc` variables. Native `oidc` enables the gated job's GitHub
  OIDC token-request variables. [File profiles](bootstrap.md#github-oidc-token-files)
  supply a temporary subject token file during plan and apply instead.
  The one special-cased provider is
  `integrations/github`, which decrypts `config/github-provider.sops.json` at
  the pinned config commit and mints a short-lived repository-scoped GitHub App
  token (`Secrets`, `Environments`, `Administration`, plus any tenant opt-in
  permissions from `github_provider.permissions` in `config/settings.json` such
  as `Pages`: read in preview, write in apply), with no fallback to the
  state-repository bootstrap App.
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
characters or more (bootstrap keys/PEMs, derived plan keys, provider logins,
project inputs, job tokens, proxy URLs, and Sentry DSN) are masked in job logs
and scrubbed from failure detail.
