# infra-workflows

Run ordinary OpenTofu for a repository's `infra/` root behind two signed-scope review gates (`trust-gate` and `scope-gate`), with SOPS/age-encrypted state stored in a private Git repository.

Works out of the box on GitHub-hosted runners (`ubuntu-24.04`) across organizations and personal accounts. Optional custom runners (`runs-on`) are supported when you need private network access or fixed egress IPs (note that GitHub Actions restricts organization self-hosted runner groups to reusable workflows owned by the same organization).

**Providers and SOPS are cleanly split by ownership:**
- **Providers:** `infra-workflows` is provider-agnostic. Providers listed in `<state-repo>` `config/providers-{preview,apply}.sops.json` receive shared logins automatically (`infra-state` level); any other provider is skipped without error so consumers can use keyless providers or supply their own logins via `secrets.project-inputs` (consumer repo level). The one exception is `integrations/github`, which mints a per-repo GitHub App token from `<state-repo>` `config/github-provider.sops.json`.
- **SOPS:** `infra-state` SOPS (internal to `infra-workflows`, encrypting `config/*.sops.json` and `state/*.enc.tfstate`) is completely separate from any consumer-repo SOPS (app secrets, `.sops.yaml`, and keys owned by the consumer).

## Quickstart (agent-friendly)

### 1. Create a tenant state repository (once per trust domain)

Create a private repository (for example, `OWNER/infra-state`) with two branches:
- `main` (protected by a ruleset, admin-only, **no bypass** for the state App): holds tenant config under `config/`.
- `state` (orphan branch, fast-forward only): holds encrypted consumer state under `state/`.

1. Generate the state age identity and optional off-host recovery key:
   ```sh
   age-keygen -o state.agekey
   age-keygen -y state.agekey   # state_age_recipient (used in .sops.yaml)
   ```
2. Create a private GitHub App installed **only** on `OWNER/infra-state` with `Contents: Read & Write`. (Optionally create a second read-only App with `Contents: Read` on `OWNER/infra-state` for consumer `read-state` jobs.)
3. Populate `config/` on `OWNER/infra-state` `main`:
   - `config/allowed_signers`: SSH public keys allowed to sign consumer scopes (`<name> namespaces="infra-workflows-scope" ssh-ed25519 ...`).
   - `config/settings.json`:
     ```json
     {
       "recovery_recipient": "age1...",
       "workflow_repository": "chispa-sideral/infra-workflows",
       "reviewer": { "adapter": "claude" }
     }
     ```
     (`recovery_recipient` is optional; `reviewer.adapter` accepts `claude`, `github-models`, or `codex` with optional `model`.)
   - `config/providers-preview.sops.json` and `config/providers-apply.sops.json` (optional; SOPS-encrypted to `state_age_recipient` + optional recovery key).
   - `config/reviewer.sops.json` (required for `claude` or `codex`; not needed for `github-models`).
   - `config/github-provider.sops.json` (optional; only if consumers use the `integrations/github` OpenTofu provider).
   - `config/sentry.sops.json` (optional; `{"dsn": "https://..."}` for failure diagnostics).
4. Store the single bootstrap secret `INFRA_BOOTSTRAP` (org secret scoped to enrolled repos, or repo secret):
   ```json
   {
     "state_repository": "OWNER/infra-state",
     "state_age_key": "AGE-SECRET-KEY-1...",
     "app_id": "Iv23li...",
     "app_private_key": "-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----"
   }
   ```
   See [Operator setup](docs/bootstrap.md) for branch rulesets, OIDC trust policies, and custom runners.

### 2. Onboard a consumer repository

1. Put your OpenTofu root in `infra/` (local backend) and commit `infra/.terraform.lock.hcl` (`tofu -chdir=infra providers lock -platform=linux_amd64`).
2. Create `infra/scope.md` with the repo's IDs (`gh api repos/OWNER/REPO --jq '{repository_id: .id, owner_id: .owner.id}'`) and have an admitted signer sign it (`ssh-keygen -Y sign -f <key> -n infra-workflows-scope infra/scope.md`), committing `infra/scope.md` and `infra/scope.md.sig`.
3. Create the project's age identity:
   ```sh
   umask 077
   age-keygen -o project.agekey
   gh secret set INFRA_STATE_AGE_KEY --repo OWNER/REPO < project.agekey
   gh variable set INFRA_STATE_AGE_RECIPIENT --repo OWNER/REPO --body "$(age-keygen -y project.agekey)"
   rm project.agekey
   ```
4. Add `.github/workflows/release.yml` calling `chispa-sideral/infra-workflows/.github/workflows/infra.yml@v1` (or `@stable`) and `chispa-sideral/infra-workflows/.github/actions/read-state@v1`.

See [Consumer setup](CONSUMERS.md) for the complete copy-paste workflow.

## Documentation

- [Consumer setup](CONSUMERS.md) — full consumer onboarding and workflow template.
- [Operator setup](docs/bootstrap.md) — state repository layout, SOPS config, OIDC (`@refs/tags/v*` / `@stable`), and custom runners.
- [Architecture](docs/architecture.md) and [Usage](docs/usage.md) — gates, bindings, state, and recovery.
- [Credentials and state encryption](docs/machine-custody.md) — trust boundaries for hosted and custom runners.
- [OpenTofu execution](docs/adapters.md) — provider logins, `project-inputs`, verification, and Sentry.
- [Releases and migration](docs/releases.md) — versioning (`@v1` / `@stable`) and upgrading from pre-v1.
- [Documentation index](docs/README.md) — full index and contributor guide.
