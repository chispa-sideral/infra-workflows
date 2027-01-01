# infra-workflows

Run ordinary OpenTofu, Ansible for on-premises Active Directory and stateman for Odoo, for the stacks in a repository's `infra/` directory, one after another, behind two signed-scope review gates (`trust-gate` and `scope-gate`), with SOPS/age-encrypted state stored in a private Git repository. No bootstrap credential is stored in GitHub secrets: each job that needs custody exchanges its GitHub OIDC identity at the operator's [token broker](docs/broker.md) for short-lived tokens and the age identities it may hold.

**Moving from `v1`?** `v2` replaces the stored bootstrap credential with the broker, so callers and tenants change together. Follow [migrating to `v2`](docs/releases.md#v200--brokered-credentials): [tenant administrators](docs/releases.md#migrate-a-tenant) first, then [each consumer repository](docs/releases.md#migrate-a-consumer-repository).

Works out of the box on GitHub-hosted runners (`ubuntu-24.04`) across organizations and personal accounts. For private network access or fixed egress IPs without custom runners, configure optional Tailscale OIDC in `<state-repo>` `config/settings.json` and pass `tailscale: true` to `infra.yml` (or `tailscale-exit-node: true` to join with exit-node routing). Optional custom runners (`runs-on`) remain supported (note that GitHub Actions restricts organization self-hosted runner groups to reusable workflows owned by the same organization).

**Providers, infrastructure and SOPS are cleanly split by ownership:**
- **Providers:** `infra-workflows` is provider-agnostic. Providers listed in `<state-repo>` `config/providers-{preview,apply}.sops.json` receive shared logins automatically (`infra-state` level): one read-only preview login and one privileged apply login per provider for the whole tenant. Any other provider is skipped without error so consumers can use keyless providers or supply their own logins via `secrets.project-inputs` (consumer repo level). Three logins come from the broker instead: a per-repo token of the tenant's Org Provider App for `integrations/github`, a per-job key for each `odoo` stack, and a per-job Cloudflare API token for each stack that [declares its permissions](docs/usage.md#the-cloudflare-permissions-of-a-stack).
- **Infrastructure:** each consumer declares all of its own infrastructure in its own `infra/`, including its service accounts, custom IAM roles and workload federation. Its signed scope and the two gates limit what it may change. The state repository holds tenant credentials, configuration and encrypted state, never a consumer's infrastructure. See [who owns what](docs/intent.md#who-owns-what).
- **SOPS:** `infra-state` SOPS (internal to `infra-workflows`, encrypting `config/*.sops.json` and everything under `state/`) is completely separate from any consumer-repo SOPS (app secrets, `.sops.yaml`, and keys owned by the consumer).

## Quickstart (agent-friendly)

### 1. Create a tenant state repository (once per trust domain)

Create a private repository (for example, `OWNER/infra-state`) with two branches:
- `main` (protected by a ruleset, admin-only, **no bypass** for the State App): holds tenant config under `config/`.
- `state` (orphan branch, fast-forward only): holds encrypted consumer state under `state/`.

1. Generate the off-host recovery key and keep its private half off every host.
   Every age key here must be a classic X25519 key, not a post-quantum one:
   `-pq=false` is needed on age 1.4 or later, and age 1.2 or earlier has no such
   flag, so leave it out there.
   ```sh
   age-keygen -pq=false -o recovery.agekey
   age-keygen -y recovery.agekey   # recovery_recipient (used in .sops.yaml and settings.json)
   ```
2. Create a private GitHub App (the State App) installed **only** on `OWNER/infra-state` with `Contents: Read & Write`. If consumers use the `integrations/github` provider, or a repository [grants tokens to other repositories](docs/usage.md#grants-to-other-repositories), create a second App (the Org Provider App) installed on those repositories and never on `OWNER/infra-state`. The broker operator imports both private keys into Cloud KMS; no copy stays anywhere else.
3. Populate `config/` on `OWNER/infra-state` `main`:
   - `config/allowed_signers`: SSH public keys allowed to sign consumer scopes (`<name> namespaces="infra-workflows-scope" ssh-ed25519 ...`).
   - `config/settings.json`:
     ```json
     {
       "recovery_recipient": "age1...",
       "workflow_repository": "chispa-sideral/infra-workflows",
       "reviewer": { "adapter": "claude" },
       "tailscale": {
         "oauth_client_id": "k...",
         "tags": ["tag:ci"],
         "exit_node": "exit-node.ts.net"
       }
     }
     ```
     (`recovery_recipient` and `tailscale` are optional; `tailscale.audience` and `tailscale.exit_node` are optional; `reviewer.adapter` accepts `claude` or `codex` with optional `model`, optional `allowed` consumer `(adapter, model)` allowlist, and optional HTTPS `base_url` with explicit `"auth": "none"` top-level or per-adapter under `adapters` for keyless custom endpoints.)
     To try another model when quota runs out, replace the single selection with
     [ordered tenant defaults](docs/bootstrap.md#ordered-reviewers) or omit it
     to inherit the shared list. A [signed scope](docs/usage.md#signed-scope)
     can override that order for one consumer.
   - `config/keys.json`: the [key registry](docs/broker.md#tenant-key-registry). It holds the tenant's config identity and one state identity per admitted repository ID, each wrapped by the tenant's Cloud KMS key. A repository that is not listed gets no state or config credential from the broker.
   - `config/providers-preview.sops.json` and `config/providers-apply.sops.json` (optional; SOPS-encrypted to the config identity's recipient + the recovery key).
   - `config/reviewer.sops.json` (SOPS-encrypted reviewer token for `claude` and/or `codex`; optional only when every authorized reviewer adapter sets `base_url` with `"auth": "none"`).
   - `config/sentry.sops.json` (optional; `{"dsn": "https://..."}` for failure diagnostics).
4. Have the broker operator register the tenant (owner ID, state repository, App Client IDs and KMS keys) and set the operator's `INFRA_BROKER` value as an organization variable. It is not a secret: it tells jobs where the broker is, and each workflow release accepts only the values whose digests it lists. A release that lists none runs no managed job; see [publish the broker location](docs/broker.md#publish-the-broker-location). There is no bootstrap secret and no state-reader credential to store.

   `OWNER/infra-state` itself can also carry its own `infra/` root on `main` for tenant-level resources only (omitting `project-age-recipient`, receiving no Org Provider App token, and adopting manually bootstrapped resources with native OpenTofu `import {}` blocks). See [Operator setup](docs/bootstrap.md) for branch rulesets, self-managed state repos, Tailscale OIDC, and custom runners, and [Token broker](docs/broker.md) for deploying and operating the broker.

### 2. Onboard a consumer repository

1. Put your OpenTofu root in `infra/` (local backend) and commit `infra/.terraform.lock.hcl` (`tofu -chdir=infra providers lock -platform=linux_amd64`). For Active Directory, see [the `ansible.microsoft.ad` adapter](docs/adapters.md#the-ansiblemicrosoftad-adapter).
2. Create `infra/scope.md` with the [stacks](docs/usage.md#stacks) to run and the repo's IDs (`gh api repos/OWNER/REPO --jq '{repository_id: .id, owner_id: .owner.id}'`) and have an admitted signer sign it (`ssh-keygen -Y sign -f <key> -n infra-workflows-scope infra/scope.md`), committing `infra/scope.md` and `infra/scope.md.sig`.
3. Have the tenant administrator add the repository's ID to `config/keys.json`, then create the project's age identity (classic X25519, hence `-pq=false`, as in operator setup):
   ```sh
   umask 077
   age-keygen -pq=false -o project.agekey
   gh secret set INFRA_STATE_AGE_KEY --repo OWNER/REPO < project.agekey
   gh variable set INFRA_STATE_AGE_RECIPIENT --repo OWNER/REPO --body "$(age-keygen -y project.agekey)"
   rm project.agekey
   ```
4. Add `.github/workflows/release.yml` calling `chispa-sideral/infra-workflows/.github/workflows/infra.yml@v2` and `chispa-sideral/infra-workflows/.github/actions/read-state@v2`, passing `broker: ${{ vars.INFRA_BROKER }}` to both and granting `id-token: write` to the jobs that call them.

See [Consumer setup](CONSUMERS.md) for the complete copy-paste workflow.

### 3. Access another repository (optional)

A job can read or write another repository, in its own organization or another one the same broker serves, without a personal access token, deploy key or extra GitHub App:

1. The repository to be accessed adds a [`grants`](docs/usage.md#grants-to-other-repositories) entry to its signed `infra/scope.md` naming the calling repository's IDs, ref, event, workflow and runner environment, and the permissions (`contents` or `packages` at `read` or `write`, `workflows` at `write`).
2. Its tenant's Org Provider App is installed on it with `Contents: Read` and the granted permissions.
3. The calling job, with `id-token: write`, uses `chispa-sideral/infra-workflows/.github/actions/github-token@v2` with `broker: ${{ vars.INFRA_BROKER }}` and `repository: OWNER/NAME`, and passes its `token` output to `actions/checkout` or `git`.

The token is for that one repository and lasts at most an hour; the action revokes it when the job ends, as a best effort. See [access to another repository](docs/usage.md#access-to-another-repository).

## Documentation

- [Consumer setup](CONSUMERS.md) — full consumer onboarding and workflow template.
- [Operator setup](docs/bootstrap.md) — state repository layout, SOPS config, OIDC trust policies, and custom runners.
- [Token broker](docs/broker.md) — the service that releases each job's credentials: configuration, deployment, key registry, rotation and break-glass recovery.
- [Architecture](docs/architecture.md) and [Usage](docs/usage.md) — gates, bindings, state, and recovery.
- [Credentials and state encryption](docs/machine-custody.md) — trust boundaries for hosted and custom runners.
- [Stacks and adapters](docs/adapters.md) — what a stack contains and receives, provider logins, `project-inputs`, verification, and Sentry.
- [Releases and migration](docs/releases.md) — versioning (`@v2`), [migrating a tenant](docs/releases.md#migrate-a-tenant) and [a consumer repository](docs/releases.md#migrate-a-consumer-repository) from `v1` static credentials to the broker, and upgrading from pre-v1.
- [Documentation index](docs/README.md) — full index and contributor guide.
