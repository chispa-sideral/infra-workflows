# Credentials and state encryption

Projects are trusted within their tenant's state-repository trust domain. The
signed scope and two reviews check source and planned effects before apply.
Projects own their deployment identities; native infrastructure can grant a
scoped identity access when the provider supports it, or use shared tenant
providers when narrower authority is unavailable.

## Bootstrap and config custody

Each job receives `INFRA_BOOTSTRAP` (`state_repository`, `state_age_key`,
`app_id`, `app_private_key`). The state App is installed only on the tenant's
private state repository. `state_age_recipient` and the saved-plan master key
are derived from `state_age_key` in memory.

Non-secret policy (`config/allowed_signers`, `config/settings.json`) and
SOPS-encrypted control-plane secrets (`providers-preview.sops.json`,
`providers-apply.sops.json`, `reviewer.sops.json`, optional
`github-provider.sops.json`, optional `sentry.sops.json`) live on the protected
`main` branch of `<state-repo>`. `trust-gate` pins the `main` commit SHA and
binds `state_repository`, `config_commit`, and `workflow_repository` into the
authorization digest verified by `plans-preview`, `scope-gate`, and `apply`.

**Trust boundary note:** Any consumer repository that holds `INFRA_BOOTSTRAP`
can read the bootstrap credentials in its own workflows. Keep one state
repository and `INFRA_BOOTSTRAP` secret per trust domain, protect
`.github/workflows/**` in consumer repositories, and protect `main` on
`<state-repo>` with no bypass for the state-writer App. `GH_TOKEN`,
`INFRA_BOOTSTRAP`, and `INFRA_STATE_TOKEN` are cleared from `claude` and
`codex` reviewer steps; each reviewer action receives only its own inference
credential (note that `codex` runs with `safety-strategy: read-only` to
preserve reused custom runners, which does not isolate the runner host from a
privileged runner user). When `reviewer` configures a custom HTTPS `base_url` (top-level or per-adapter
under `reviewer.adapters`), explicit `"auth": "none"` is required so
`config/reviewer.sops.json` is never decrypted when that keyless adapter is
selected and stored credentials (`openai_api_key`, `anthropic_api_key`,
`claude_oauth_token`) never reach a custom endpoint: `claude` receives only
`ANTHROPIC_BASE_URL` and a non-secret `"keyless"` placeholder with inherited
`ANTHROPIC_AUTH_TOKEN` and `ANTHROPIC_CUSTOM_HEADERS` cleared, and `codex`
runs in an allowlisted subprocess environment with an isolated `CODEX_HOME`
and no `Authorization` header. When a tenant uses vendor credentials for one
or more adapters, `config/reviewer.sops.json` is decrypted as one JSON object
only after the selected `(adapter, model)` pair passes tenant allowlist
validation, and only the selected adapter's credential is passed to its gate
step. Ordered reviews validate the full selection first. The trusted preparation
process installs the pinned CLIs with a filtered environment. It decrypts
vendor credentials only on reaching a vendor attempt. Each CLI runs in a
fresh private directory with just its own authentication, receives the same
packet on standard input and has shell or file tools disabled. The report
receives reviewer labels and fixed failure categories. Raw CLI diagnostics
stay out of artifacts and logs.

On pull requests, the active reviewer selection is resolved from the verified
signed `infra/scope.md` on the admitted base branch (bound into
`INFRA_AUTHORIZATION_BINDING` across `trust-gate`, `plans-preview`, and
`scope-gate`), preventing historical signed-scope replay downgrades; when
neither `infra/scope.md` nor `infra/scope.md.sig` exists on the admitted base
branch (first-time onboarding, or after scope deletion), PR runs inherit the tenant or shared defaults. Bootstrap secrets and state tokens are excluded from OpenTofu
subprocesses, verification scripts, and artifacts.

Changing `config/` takes two things that only the tenant's administrator
holds: administrator access to `<state-repo>`, and, to edit an encrypted file
or its recipient list, a private identity that is already a recipient (see
[change config on a running tenant](bootstrap.md#change-config-on-a-running-tenant)).
Neither is stored in infra-workflows. An agent that
[operates a state repository from the infra-workflows project](intent.md#tenant-state-repositories-operated-from-this-project)
acts with the administrator's access and receives such an identity only for
the operation that needs it.

## State encryption

Git stores `state/<repository-id>-<owner>-<repo>.enc.tfstate` on the orphan
`state` branch. OpenTofu's JSON view supplies sensitivity marks; SOPS encrypts
sensitive values and opaque provider state with age and authenticates the
digest of the readable portion.

Each state file is encrypted to:
- the tenant's `state_age_recipient` (derived from `state_age_key`),
- the project's `project-age-recipient` (optional for a [self-managed state repository](bootstrap.md#self-managed-infra-in-state-repo)), and
- the tenant's optional `recovery_recipient` from `config/settings.json`.

Any one of the configured identities can decrypt the state file. Consumer
release jobs authenticate with the read-only state-reader App and their own
project age identity (`INFRA_STATE_AGE_KEY`), which cannot decrypt `config/`
files or sibling consumers' states.

When consumer repositories use [per-repository `state_age_key`
identities](bootstrap.md#personal-github-accounts-per-repository-state_age_key)
(for example, on a personal GitHub account), a repository's bootstrap identity
cannot decrypt sibling repositories' state files or derive their saved-plan
keys. All identities still decrypt the shared `config/*.sops.json`.

This SOPS layer is strictly internal to `infra-workflows` (`<state-repo>`
`config/*.sops.json`, `state/*.enc.tfstate`, and
`outputs/<repository-id>/*.sops.json`). When a consumer's signed scope declares
`exports`, `apply` also writes `outputs/<repository-id>/<output>.sops.json` on
the `state` branch encrypted with SOPS binary mode to the configured age
recipients (defaulting to the state recipients above, or explicit recipients
plus the tenant's optional `recovery_recipient`), without requiring CI to hold
any recipient's private key. Any SOPS setup inside a consumer repository (app
secrets, `.sops.yaml`, host-delivery keys) is completely independent and owned
by the consumer; see [project credentials](consumers/credentials.md).
