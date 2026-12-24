# Operator setup

Each tenant (organization or trust domain) owns one private state repository,
its GitHub Apps, and its optional custom runners. One organization may host
multiple independent state repositories (for example, company and personal
trust domains) by giving each consumer group its own `INFRA_BOOTSTRAP` secret
and `state-repository`.

A tenant's administrator performs this setup and every later change to the
state repository. For the tenants that the maintainers of infra-workflows
administer, an agent working in the infra-workflows project does it on
request; see
[tenant state repositories operated from this project](intent.md#tenant-state-repositories-operated-from-this-project).

## 1. Create the state repository

Create a private GitHub repository (for example, `OWNER/infra-state`) with two
branches:

- `main`: holds tenant configuration under `config/` and `.sops.yaml`.
  Protect `main` with a repository ruleset allowing only administrators to
  push, with **no bypass** for the state-writer GitHub App.
- `state` (orphan branch): holds encrypted consumer state files under `state/`.
  Allow fast-forward pushes from the state-writer App; block force-pushes and
  branch deletion.

Initialize the orphan `state` branch:

```sh
git checkout --orphan state
git rm -rf .
git commit --allow-empty -m "Initialize state branch"
git push -u origin state
```

## 2. Create GitHub Apps and bootstrap secret

1. **State App** (required): register a private GitHub App owned by the tenant
   with `Contents: Read & Write`, installed **only** on `OWNER/infra-state`.
   Store its Client ID and private key in `INFRA_BOOTSTRAP` below.
2. **State-reader App** (recommended for consumer `read-state` jobs): register
   a private GitHub App with `Contents: Read` only, installed **only** on
   `OWNER/infra-state`. Store its Client ID in `INFRA_STATE_READER_CLIENT_ID`
   (variable) and private key in `INFRA_STATE_READER_PRIVATE_KEY` (secret),
   with the same organization visibility as `INFRA_BOOTSTRAP` (`private` for
   zero-touch onboarding across all private repositories in the trust domain,
   or `selected` / per-repository for narrower trust domains).
3. **State age identity**: generate an age keypair for this state repository:
   ```sh
   age-keygen -o state.agekey
   age-keygen -y state.agekey
   ```
   Infra-workflows derives both `state_age_recipient` and the saved-plan master
   key from `state_age_key` at runtime.
4. **Bootstrap secret**: store `INFRA_BOOTSTRAP` as an organization secret
   with visibility `private` (so every private repository in the organization
   onboards without editing org or state-repo settings) or `selected` /
   per-repository for narrower trust domains:
   ```json
   {
     "state_repository": "OWNER/infra-state",
     "state_age_key": "AGE-SECRET-KEY-1...",
     "app_id": "Iv23li...",
     "app_private_key": "-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----"
   }
   ```
   Every consumer repository that receives `INFRA_BOOTSTRAP` shares this state
   repository's trust domain; create a separate state repository and
   `INFRA_BOOTSTRAP` secret for any separate trust domain.

### Personal GitHub accounts: per-repository `state_age_key`

Personal GitHub accounts have no organization secrets, so each consumer
repository holds its own repository-level `INFRA_BOOTSTRAP`. Because
repository secrets are write-only, give each repository its own
`state_age_key` instead of copying one shared identity into every repository:

1. Generate one age identity per consumer repository (`age-keygen`) and store
   it as `state_age_key` in that repository's `INFRA_BOOTSTRAP`, alongside the
   shared `state_repository`, `app_id`, and `app_private_key`.
2. List every repository's public recipient (`age-keygen -y`), plus any
   `recovery_recipient`, in the `<state-repo>` `.sops.yaml` creation rule for
   `config/*.sops.json`.
3. Re-encrypt the existing config files to the updated recipient list:
   ```sh
   for f in config/*.sops.json; do sops updatekeys --yes "$f"; done
   ```
   Repeat steps 2–3 each time a repository joins or leaves.

Each repository then encrypts its own
`state/<repository-id>-<owner>-<repo>.enc.tfstate` to its own derived
`state_age_recipient` and derives its own saved-plan master key; ordinary
consumers still need a distinct `project-age-recipient`. Every identity can
still decrypt `config/*.sops.json`, so all repositories share one trust domain
for provider and reviewer credentials. Replacing a repository's
`state_age_key` later leaves its existing state readable only by the old
identity, the project identity, or `recovery_recipient`.

## 3. Populate `config/` on `main`

Create `.sops.yaml` on `main` targeting the tenant's `state_age_recipient`
(and optional off-host `recovery_recipient` so operators can edit files with
`sops`):

| File | Required | Purpose |
| --- | --- | --- |
| `config/allowed_signers` | Yes | Plain SSH public keys limited to `namespaces="infra-workflows-scope"`. |
| `config/settings.json` | No | Plain JSON: optional [`tailscale`](#tailscale-connectivity), optional [`github_provider`](#github-provider-optional-permissions), optional `recovery_recipient` (`age1...`), optional `workflow_repository` (default `chispa-sideral/infra-workflows`), optional `reviewer` (default `adapter`/`model`, optional `allowed` consumer `(adapter, model)` allowlist, and optional `base_url`/`auth` or per-adapter `adapters` keyless endpoints). |
| `config/providers-preview.sops.json` | No | SOPS-encrypted JSON map of shared provider logins for read-only planning. |
| `config/providers-apply.sops.json` | No | SOPS-encrypted JSON map of shared provider logins for apply. |
| `config/reviewer.sops.json` | When any authorized reviewer adapter uses vendor auth | SOPS-encrypted JSON holding `claude_oauth_token` or `anthropic_api_key` (not both) for `claude`, and/or `openai_api_key` for `codex`. Never decrypted when the selected adapter uses `base_url` with `"auth": "none"`. |
| `config/github-provider.sops.json` | For consumers using `integrations/github` | SOPS-encrypted JSON `{"client_id": "...", "private_key": "..."}` for a separate GitHub App granted `Secrets`, `Environments`, and `Administration` read/write on consumer repos (plus any opt-in permissions enabled via [`github_provider`](#github-provider-optional-permissions) in `config/settings.json`). Never falls back to the bootstrap App. |
| `config/sentry.sops.json` | No | SOPS-encrypted JSON `{"dsn": "https://..."}` for optional failure diagnostics. |

## 4. Provider logins and OIDC

Each phase file (`config/providers-preview.sops.json` and
`config/providers-apply.sops.json`) maps lowercase `namespace/name` provider
addresses from the OpenTofu lockfile to either `env` or `oidc` variables:

```json
{
  "example/dns": {
    "env": {"DNS_API_TOKEN": "<token>"}
  },
  "example/service": {
    "oidc": {
      "SERVICE_CLIENT_ID": "example-client-id",
      "SERVICE_AUDIENCE": "example-audience"
    }
  }
}
```

Keep `integrations/github` out of these files
(`components/workflow/infra_workflow/providers.py` rejects it there). Ordinary
consumers use `config/github-provider.sops.json`.

Each profile holds exactly one nonempty map, `env` or `oidc`, validated when
that provider is selected by a consumer's lockfile. Each value is a nonblank
single-line string of at most 4096 characters. Variable names match
`[A-Z][A-Z0-9_]*`, are not shared between two selected providers, and cannot
be a base process variable such as `PATH` or `HOME`, `ENV`, `SHELLOPTS`,
`CDPATH`, or start with `TF_`, `TOFU_`, `INFRA_`, `ACTIONS_`, `RUNNER_`,
`GITHUB_`, `GIT_`, `LD_`, `DYLD_`, `PYTHON`, `SSH_` or `BASH`. The job that
reads the file fails on a selected profile that breaks these rules.

### GitHub provider optional permissions

By default, `components/workflow/jobs/github-provider` requests only `Secrets`,
`Environments`, and `Administration` (`read` in `plans-preview`, `write` in
`apply`) when minting an `integrations/github` token. Tenants whose consumers manage GitHub Pages
(`github_repository_pages`) can opt in to additional repository permissions in
`config/settings.json`:

```json
{
  "github_provider": {
    "permissions": ["pages"]
  }
}
```

- **Allowed values:** currently `"pages"` only. Any unknown or duplicate value
  fails closed during config validation.
- **Access level:** every enabled optional permission inherits the job's access
  level (`read` in `plans-preview`, `write` in `apply`), never `write` in
  preview.
- **Tenant-wide scope and prerequisites:** opt-in permissions apply to every
  ordinary consumer using `integrations/github` in the tenant, including
  consumers that do not manage Pages. Grant and approve `Pages` (Read & Write)
  on the tenant's `github-provider` App installation before adding `"pages"` to
  `config/settings.json`; otherwise GitHub rejects token minting with HTTP 422.
- **Rollout compatibility:** older workflow releases reject unknown fields in
  `config/settings.json` even when provider login is skipped. Upgrade every
  workflow sharing that `config/settings.json` (including self-managed state
  repositories) before adding `github_provider`.

### GitHub OIDC token files

For a provider that reads a subject token from disk, add both `audience`
and `token_file` alongside `oidc`. The audience follows the value rules
above. Choose a new variable name for `token_file` under the same naming
and uniqueness rules as the map keys. The workflow sets that variable to
an absolute path and replaces its literal `${VARIABLE}` placeholder in
this profile's values only. It does not expand other environment variables.

For Google Workload Identity Federation, replace the placeholders below
with your workload identity pool provider's resource name. This example
uses direct resource access and Google's default allowed audience. The
GitHub token audience includes `https:`, while the Google credential's
audience starts with `//`.

```json
{
  "hashicorp/google": {
    "audience": "https://iam.googleapis.com/projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/POOL/providers/PROVIDER",
    "token_file": "GOOGLE_SUBJECT_TOKEN_FILE",
    "oidc": {
      "GOOGLE_CREDENTIALS": "{\"type\":\"external_account\",\"audience\":\"//iam.googleapis.com/projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/POOL/providers/PROVIDER\",\"subject_token_type\":\"urn:ietf:params:oauth:token-type:jwt\",\"token_url\":\"https://sts.googleapis.com/v1/token\",\"credential_source\":{\"file\":\"${GOOGLE_SUBJECT_TOKEN_FILE}\"}}"
    }
  }
}
```

The workflow requests a fresh token immediately before each `plan` or
`apply`, writes it to a private file (0600) outside the source tree and
removes it when the command exits, including on failure. Only that command
and its children receive the file profile's variables. All providers in
the command share the environment. A separate native `oidc` profile still
enables GitHub token-request variables for the whole OpenTofu process.

The GitHub token expires in minutes and the workflow does not refresh it
during the command. Even within the 20-minute command timeout, a provider
that first exchanges the token late or needs another exchange can fail.
Use native OIDC when the provider needs to request fresh tokens itself.

### Tailscale connectivity

Create a Tailscale federated identity for the GitHub Actions issuer
(`https://token.actions.githubusercontent.com`). Grant writable `auth_keys`
scope for the CI tags. Bind the identity to the tenant caller (repository,
owner ID and the planner/executor environment subjects) and to the protected
`job_workflow_ref` described below. Tailnet policy controls which private
services and exit nodes those tags can reach.

Add the public client ID and authorized tags to `config/settings.json` on
the state repository's protected `main`.

```json
{
  "tailscale": {
    "oauth_client_id": "example-client-id",
    "tags": ["tag:ci"],
    "exit_node": "egress.example.ts.net"
  }
}
```

The optional `audience` defaults to Tailscale's generated
`api.tailscale.com/<oauth_client_id>`. Set it explicitly for a custom audience.
When a consumer opts in, preview and apply each join as an ephemeral node using
GitHub OIDC. No static Tailscale secret is needed. To use fixed egress, configure `exit_node` with
the approved exit node's Tailscale IP or hostname, include any tag required by
tailnet policy to use that exit node in `tags`, and pass
`tailscale-exit-node: true` to `infra.yml`.

The setting makes the tailnet available to every consumer in the tenant but
joins none of them. A consumer opts in by passing `tailscale: true` to
`infra.yml`, or `tailscale-exit-node: true` for exit-node routing. That is the
caller's choice, so do not rely on the join or on exit-node egress as an access
control over consumers.

Check the organization's GitHub OIDC `sub` format before creating the
federated identity: organizations with custom `sub` templates include the
owner ID (for example `repo:OWNER@<owner_id>/*`), and Tailscale does not allow
editing the `Subject` match after creation.

### Cloud OIDC trust policies across major upgrades

Always bind cloud OIDC trust policies to **both** the tenant's caller identity
(`sub` / `repository_owner_id` + environment `machines-planner` or
`machines-executor`) **and** `job_workflow_ref`. Never trust `job_workflow_ref`
alone on a public reusable workflow.

- **Wildcard-capable clouds (AWS IAM, GCP WIF, Tailscale WIF):** match
  `job_workflow_ref` against
  `chispa-sideral/infra-workflows/.github/workflows/infra.yml@refs/tags/v*`
  (with `refs/tags/v*` protected by a tag ruleset). Consumers can upgrade
  `@v1` -> `@v2` without editing cloud OIDC policies.
- **Exact-match systems (standard Azure Entra FIC, GitHub Runner Group
  `selected_workflows`):** bind to `@refs/tags/stable` and have consumers call
  `chispa-sideral/infra-workflows/.github/workflows/infra.yml@stable` so major
  promotions do not require updating every federation rule.

## Change config on a running tenant

Adding a shared provider login, admitting a signer, onboarding a consumer's
recipient or changing `settings.json` is a commit to `config/` or `.sops.yaml`
on the state repository's `main`, pushed with administrator access. The state
App cannot write there.

- **When it takes effect:** each run pins the `main` commit when its trust gate
  starts. Rerun a run that started before the change landed.
- **Which job reads what:** the gates load `config/allowed_signers` and
  `config/settings.json` (and decrypt `config/reviewer.sops.json` only when
  the selected adapter uses vendor credentials rather than a custom `base_url`
  with `"auth": "none"`); `plans-preview` reads
  `config/providers-preview.sops.json`; `apply` reads
  `config/providers-apply.sops.json`. A PR never applies, so a PR run does not
  exercise a new apply login; the first push to the admitted branch does.
- **A new encrypted file** needs only the public recipients in `.sops.yaml`:
  write the JSON, then `sops --encrypt --in-place config/<name>.sops.json`.
- **Editing an existing file or changing the recipient list** needs a private
  identity that is already a recipient. GitHub does not return
  `INFRA_BOOTSTRAP`, so when the only decrypting identity is an off-host
  recovery key, the tenant administrator runs the `sops` step where that key
  is held:
  ```sh
  for f in config/*.sops.json; do sops updatekeys --yes "$f"; done
  ```
  A tenant without a recovery recipient recreates each file from the original
  secret values instead.
- **Removing a recipient:** `sops updatekeys` alone retains the existing data
  encryption key, so rotate the data key (`sops rotate --in-place <file>`)
  when removing a recipient. Earlier commits remain readable by the removed
  identity, so also rotate the credentials in those files when that identity is
  no longer trusted.

## Self-managed `infra/` in `<state-repo>`

Complete the manual bootstrap first. Restrict write access, branch creation and
PR creation in this private repository to tenant administrators. Keep the state
App's push access limited to the orphan `state` branch. Never install the
consumer-shared App from `config/github-provider.sops.json` on this repository.
If its root needs the GitHub provider, pass a repository-exclusive credential
through `secrets.project-inputs` and reference the corresponding sensitive
OpenTofu variable in the provider configuration.

Bind admin OIDC registrations exclusively to the applicable subject,
`repo:OWNER/<state-repo>:environment:machines-planner` or
`repo:OWNER/<state-repo>:environment:machines-executor`, alongside the
`job_workflow_ref` restriction above. Give the planner read-only access.

On `main`, add the `infra/` root and its [signed scope](usage.md#signed-scope).
To adopt a manually created federation registration or credential, declare its
resource and a native OpenTofu `import {}` block pairing the resource address
(`to`) with its provider-specific import ID (`id`). Explicitly authorize adoption
of those resources in the signed `infra/scope.md`. The gates review the import
plan and apply publishes the adopted state to this repository's `state` branch.

Use one job in `.github/workflows/infra.yml`. The state repository can omit
both `read-state` and `project-age-recipient`. Land `config/` changes on
`main` before opening an `infra/` PR that depends on them. The trust gate
reads signers and settings from the protected `main` commit.

```yaml
name: Infrastructure
on:
  pull_request:
    branches: [main]
    paths: ['infra/**', '.github/workflows/**']
  push:
    branches: [main]
    paths: ['infra/**', '.github/workflows/**']
  workflow_dispatch:
jobs:
  infra:
    if: github.event_name == 'pull_request' || github.ref == 'refs/heads/main'
    permissions:
      contents: read
      actions: read
      pull-requests: write
      id-token: write
    uses: chispa-sideral/infra-workflows/.github/workflows/infra.yml@v1
    secrets:
      bootstrap: ${{ secrets.INFRA_BOOTSTRAP }}
      project-inputs: ${{ secrets.INFRA_PROJECT_INPUTS }}
```

## 5. Optional custom runners

By default `infra.yml` runs on GitHub-hosted `ubuntu-24.04`. When a tenant
needs fixed egress IPs (for example, IP-allowlisted Cloudflare API tokens) or
private network connectivity, provision stateless Linux x64 self-hosted runners
and pass `runs-on` from the consumer workflow:

```yaml
with:
  runs-on: '{"group":"infra-workflows-machines","labels":["infra-workflows-machines"]}'
```

No host credential mount is required. Note that GitHub Actions restricts
organization self-hosted runner groups to reusable workflows owned by the same
organization.

## 6. Reviewer adapters

### Ordered reviewers

Both gates use the first selection defined by the signed scope, the tenant
and finally the shared workflow. A selection replaces the whole list.
To set a tenant order in `config/settings.json`, use the following form.

```json
{
  "reviewer": {
    "defaults": ["claude/claude-sonnet-5-6:medium", "codex/gpt-6.3-astra:medium"]
  }
}
```

Use a nonempty list of distinct `adapter/model:effort` strings. Model names
start with a letter or digit and may include dots, underscores and hyphens.
Effort is `low`, `medium` or `high`. Use `reviewer.adapters` for custom endpoints.
An explicit list authorizes its adapter/model pairs. Use `allowed` for
additional pairs a signed scope may select.

To inherit the order above from `SHARED_REVIEWERS` in
[components/workflow/infra_workflow/config.py](../components/workflow/infra_workflow/config.py),
omit `defaults` and the single selection fields (`adapter`, `model`,
`base_url`, `auth`). If `allowed` is present, only matching shared pairs are inherited. An empty intersection
fails closed when the gate needs that default. An inherited entry without a
configured credential or keyless endpoint is skipped. Supply credentials for
every explicit choice. Existing single selections stay single until migrated.

Ordered reviews use pinned Claude Code and Codex CLIs. Each gate advances
on a terminal HTTP 429, 502, 503, 504 or 529 without a decision. A timeout,
an ambiguous failure or an invalid response stops the gate.

### Single reviewer

Configure `reviewer` in `config/settings.json`.

- `claude` (default): uses `anthropics/claude-code-action/base-action` with
  exactly one of `claude_oauth_token` or `anthropic_api_key` in
  `config/reviewer.sops.json`.
- `codex`: uses `openai/codex-action@v1` in `read-only` sandbox and
  `safety-strategy: read-only` (preserving reused custom runners) with
  `openai_api_key` in `config/reviewer.sops.json`.

### Custom HTTPS endpoint with explicit keyless access

Both `claude` and `codex` support an optional HTTPS `base_url` for an
inference service that authorizes runner requests without a client API key.
Configuring `base_url` requires `"auth": "none"` explicitly; omitting `auth`
is rejected so stored credentials in `config/reviewer.sops.json` are never
sent to a custom endpoint.

```json
{
  "reviewer": {
    "adapter": "codex",
    "model": "gpt-5.4",
    "base_url": "https://llm.example.invalid/v1",
    "auth": "none"
  }
}
```

- For `codex`, pass the OpenAI-compatible base URL (for example
  `https://llm.example.invalid/v1`). The gate runs `codex exec` directly in
  `--sandbox read-only --ephemeral` with an isolated `CODEX_HOME/config.toml`
  (`requires_openai_auth = false`), sending no `Authorization` header.
- For `claude`, pass the Anthropic-compatible root URL (for example
  `https://llm.example.invalid`; Claude Code appends `/v1/messages`). The gate
  sets `ANTHROPIC_BASE_URL` and passes a non-secret `"keyless"` placeholder
  for `anthropic_api_key` (`x-api-key: keyless`) while clearing inherited
  `ANTHROPIC_AUTH_TOKEN` and `ANTHROPIC_CUSTOM_HEADERS`.
- In both cases `config/reviewer.sops.json` is not required and is never
  decrypted when the selected adapter is keyless, even if it remains in the
  state repository.

### Consumer reviewer allowlist and per-adapter endpoints

Consumers can select a single reviewer or an ordered list in their
signed `infra/scope.md` frontmatter (see [signed scope](usage.md#signed-scope)).
Without `reviewer.allowed` in `config/settings.json`, only the active default pairs are authorized.

Use `reviewer.allowed` to authorize additional exact `(adapter, model)` pairs,
and `reviewer.adapters` to configure per-adapter HTTPS endpoints and explicit
keyless auth so `claude` and `codex` can be wired simultaneously:

```json
{
  "reviewer": {
    "adapter": "claude",
    "model": "claude-sonnet-5-5",
    "allowed": [
      { "adapter": "codex", "model": "gpt-5.4" },
      { "adapter": "claude", "model": "claude-opus-5-5" }
    ],
    "adapters": {
      "claude": { "base_url": "https://claude.example.invalid", "auth": "none" },
      "codex": { "base_url": "https://codex.example.invalid/v1", "auth": "none" }
    }
  }
}
```

- Top-level `reviewer.base_url` and `reviewer.auth` remain supported as
  shorthand for the default adapter (and apply to all allowed models on that
  adapter); do not set both top-level `base_url`/`auth` and
  `reviewer.adapters.<default_adapter>`.
- An adapter omitted from `reviewer.adapters` (or given `{}`) uses its vendor
  endpoint and requires its credential in `config/reviewer.sops.json`. When a
  tenant mixes keyless and vendor-authenticated adapters, `reviewer.sops.json`
  is decrypted only for runs whose selected adapter uses vendor auth, and only
  that adapter's credential is passed to its step.
- **Rollout compatibility:** older workflow versions reject unknown fields in
  `config/settings.json`. Upgrade all consumers sharing the tenant's
  `config/settings.json` before enabling `defaults`, `allowed` or `adapters`.
- **Retiring an allowed pair:** because pull requests resolve the active
  reviewer from the admitted base branch's signed scope, authorize the
  replacement pair first, merge consumer `infra/scope.md` updates, and only
  then remove the retired pair from `reviewer.allowed`.
