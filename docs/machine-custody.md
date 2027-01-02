# Credentials and state encryption

Projects are trusted within their tenant's state-repository trust domain. The
signed scope and two reviews check source and planned effects before apply.
Projects own their deployment and workload identities and declare them, with
their permissions, in their own `infra/`. The tenant's provider logins that
apply those declarations are shared and privileged: the signed scope and the
gates limit a project, not a login narrowed to it. See
[who owns what](intent.md#who-owns-what).

## Brokered custody

No organization or repository stores a static bootstrap credential. Each job of
`infra.yml` except `report`, which holds no custody, exchanges its GitHub
Actions OIDC token at the operator's [token broker](broker.md), in one bootstrap
per job, and receives only what its verified identity allows:

- a state-repository token: `contents: write` for `apply` on a non-PR event,
  `contents: read` for every other job;
- `config_age_key`, the tenant identity that decrypts `config/*.sops.json`;
- for `plans-preview` and `apply` only, the repository's own `state_age_key`.
  `state_age_recipient` and the saved-plan master key are derived from it in
  memory;
- for `plans-preview` and `apply` of a consumer with a stack that uses
  `integrations/github`, a token of the Org Provider App for that one
  repository;
- for `plans-preview` and `apply`, the logins that an
  [issuer](broker.md#responsibilities-and-boundaries) gives the reviewed stacks for that
  job execution;
- for `apply` only, the [runtime keys](broker.md#runtime-keys) that are due. `apply`
  asks for them itself and holds them in memory until they are encrypted for
  their recipients.

The broker derives the tenant from the token's `repository_owner_id` and
`repository_id`, so a caller cannot name another state repository or signer
list. The State App is installed only on the tenant's private state repository
and the Org Provider App only on consumer repositories; their private keys
exist only in Cloud KMS. The tenant's key registry (`config/keys.json`) admits
each repository to these credentials and holds its age identities wrapped by
the tenant's KMS key.

The `github-provider` step makes the bootstrap call and passes the answer to
the job's later steps as step outputs, which each step receives through its own
`env`. Nothing is written to `GITHUB_ENV`. Every returned token and age
identity is registered for log masking and failure-detail redaction as soon as
it arrives; the state repository's name and the config commit are not secret
and stay readable. The job's last step asks GitHub to revoke the tokens and the
broker to revoke what it issued, as a best effort: a token whose revocation
fails expires within an hour, and an issued login
[as its issuer describes](broker.md#issued-credentials).

The tokens are short-lived. The age identities are not: a job holds its
identities for its own duration, but the same identity is released to later
jobs until the tenant [rotates it](broker.md#rotate-keys).

Non-secret policy (`config/allowed_signers`, `config/settings.json`,
`config/keys.json`) and SOPS-encrypted control-plane secrets
(`providers-preview.sops.json`, `providers-apply.sops.json`,
`reviewer.sops.json`, optional `sentry.sops.json`) live on the protected `main`
branch of `<state-repo>`. The broker serves a job from one commit of `main`;
`trust-gate` pins that commit and binds `state_repository`, `config_commit`,
and `workflow_repository` into the authorization digest verified by
`plans-preview`, `scope-gate`, and `apply`. A later job that the broker serves
from another commit stops and asks for a full re-run.

**Trust boundary:** the broker accepts `/v1/bootstrap` only from a job whose
`job_workflow_ref` is exactly the one workflow ref it is configured with
(`infra.yml@refs/tags/v2` in production, `@refs/tags/v2-rc` on a staging
broker that serves test tenants only), on a GitHub-hosted runner unless the
tenant opted in to self-hosted runners. In the other direction, a job accepts
only a broker location the workflow release lists for its own ref. A workflow a consumer writes itself therefore obtains no
state identity, no config identity and no write token for the state
repository. It can call
`/v1/state-reader` (through `read-state`) for a read-only token on the whole
state repository. That token shows an admitted repository everything stored
there in the clear: `config/allowed_signers`, `config/settings.json`, the key
registry's ciphertexts, the Git history, and the non-sensitive part of every
sibling's state, such as resource addresses and non-sensitive attributes. It
cannot decrypt the SOPS-encrypted config files, nor the sensitive values and
opaque provider data in another project's state. Admit to one state repository
only repositories that may see that much of each other, and keep one state
repository per trust domain, protect `main` on
`<state-repo>` with no bypass for the State App, and protect the `v2` tag of
the workflow repository with a tag ruleset.

**Tokens for another repository.** A workflow a consumer writes itself can
also call `/v1/github-token` (through the `github-token` action) for a token
of another repository. The broker releases one only when that repository's
signed `infra/scope.md`, verified against `config/allowed_signers` of that
repository's own tenant, [grants](usage.md#grants-to-other-repositories) the
calling job by its immutable owner and repository IDs, `ref`, `event_name`,
`workflow_ref` and `runner_environment`. The token is for that one
repository, carries only `contents`, `packages` or `workflows` (`write` only)
at the requested level, and is minted by the target organization's Org Provider
App; the caller's own tenant contributes nothing but its verified identity, and
the key registry is not consulted. A `write` is never released to a run a pull
request controls, and a state repository is never a target. A scope signer
therefore decides who may read or write the repositories of its trust domain from outside it:
keep `config/allowed_signers` as short as the list of people who may make that
decision, and protect the default and admitted branches of a repository that
declares grants, because an older signed scope committed there is honored
again. The token is revoked when the job ends as a best effort and otherwise
expires within an hour; see
[tokens for another repository](broker.md#tokens-for-another-repository).

**One bootstrap per job.** The broker records each job execution's
`check_run_id` and refuses a second bootstrap for it. Code that runs later in
the job, such as an OpenTofu provider or a `local-exec` of the reviewed root,
may be able to request a GitHub OIDC token when a tenant uses a native `oidc`
provider profile, but that token is refused by `/v1/bootstrap` and, where the scope
declares runtime keys, `/v1/runtime-keys` (leases consumed; without them there is
nothing to mint) and by `/v1/state-reader` and `/v1/github-token` (managed job). With it such
code can only end the logins issued to its own job (`/v1/revoke`). A provider profile cannot name the
broker's audience or the federation audience used to reach it. Prefer
[`token_file` profiles](bootstrap.md#github-oidc-token-files): they hand
OpenTofu one token for one audience and never the request capability. Reviewed
source and trusted runners remain assumptions: environment filtering is not an
operating-system boundary between processes of the same user.

**Issued logins.** A target's long-lived login is an issuer's secret: wrapped by
the tenant's KMS key in the broker's configuration, for one issuer, and
unwrapped only inside the broker. A job receives credentials for the stacks of
its own signed scope, and for a provider only in a phase its tenant opted in to or,
in another tenant's account, with that tenant's endorsement. It
can have only those revoked, and each stack's process
receives only its own. For Odoo the password is sent only to the host it was
wrapped for, the action in Odoo refuses every caller but the service account and
never mints for that account, so a job's key cannot be used to mint another.
For Cloudflare the minter token is used only for the account it was wrapped for.
A job's token covers the whole account, reads in a preview and writes in an apply,
never manages API tokens, and works only from the tenant's
[runner addresses](bootstrap.md#runner-addresses).
A [runtime key](broker.md#runtime-keys) is no job credential: it lasts, and whoever
holds an identity among its export's recipients can use it as the user it names.
Issuer modules share the broker's process and are
[not isolated](broker.md#responsibilities-and-boundaries) from each other. What
these logins do not protect against is listed under
[the Odoo issuer](broker.md#the-odoo-issuer) and
[the Cloudflare issuer](broker.md#the-cloudflare-issuer).

**Logins of another tenant.** The broker issues a login of another tenant's issuer
only when a signer in that tenant's own `config/allowed_signers` endorsed the exact
scope the job runs under, by a signature that names the tenant. The endorsement covers
both phases, whatever that tenant's `issued_logins` says for its own repositories. Each tenant's secret stays wrapped by its own KMS key. The
login reaches only the stack whose reviewed source declares an ephemeral, sensitive
variable for it, in that variable, so OpenTofu writes it to no plan or state. That one
process then holds logins of several tenants, and its source decides which one each
resource uses: the scope gate reviews the provider configuration of every change.
Whoever endorses another tenant's repository trusts that tenant's gates, runners and
addresses, and the endorsement stays valid until the signer is removed; see
[logins of another tenant](broker.md#logins-of-another-tenant).

**Several stacks in one job.** Each [stack](adapters.md)'s process receives the
logins of its own providers, its own project inputs and, for `opentofu`, a plan
key derived for that stack alone. Its source copy, decrypted state and plan are
deleted before the next stack starts. The same-user limit above still applies
between stacks of one repository, so put work that must not be able to reach
another stack's credentials in another repository.

An `ansible.microsoft.ad` stack gets its login in the environment of
`ansible-playbook` and its project inputs in a private file (0600), which is
deleted with the stack's other files. The installer of its tool receives
neither. Any task of the reviewed playbook can read them, as any provider of an
OpenTofu root can.

**Reviewers.** Every reviewer, single or ordered, runs as a child process of
the trusted preparation step with an allowlisted environment. No reviewer runs
as a JavaScript action, because the runner gives those the job's OIDC request
variables whatever the step's `env` says. A reviewer process receives its own
inference credential and none of `GH_TOKEN`, the brokered identities, the
state or provider tokens, or the OIDC request variables. When `reviewer`
configures a custom HTTPS `base_url` (top-level or per-adapter under
`reviewer.adapters`), explicit `"auth": "none"` is required so
`config/reviewer.sops.json` is never decrypted when that keyless adapter is
selected and stored credentials (`openai_api_key`, `anthropic_api_key`,
`claude_oauth_token`) never reach a custom endpoint: `claude` receives only
`ANTHROPIC_BASE_URL` and a non-secret `"keyless"` placeholder, and `codex`
runs with an isolated `CODEX_HOME` and no `Authorization` header. When a tenant
uses vendor credentials for one or more adapters, `config/reviewer.sops.json`
is decrypted as one JSON object only after the selected `(adapter, model)`
pair passes tenant allowlist validation, and only the selected adapter's
credential is passed to its process. Ordered reviews validate the full
selection first. The trusted preparation process installs each pinned CLI with
a filtered environment when its reviewer's turn comes, at the version read
from the workflow release before any reviewer runs. It decrypts vendor
credentials only on reaching a vendor attempt. Each CLI runs in a fresh private directory with just its own
authentication, receives the packet on standard input and has shell or file
tools disabled. The report receives reviewer labels and fixed failure
categories. Raw CLI diagnostics stay out of artifacts and logs.

On pull requests, the active reviewer selection is resolved from the verified
signed `infra/scope.md` on the admitted base branch (bound into
`INFRA_AUTHORIZATION_BINDING` across `trust-gate`, `plans-preview`, and
`scope-gate`), preventing historical signed-scope replay downgrades; when
neither `infra/scope.md` nor `infra/scope.md.sig` exists on the admitted base
branch (first-time onboarding, or after scope deletion), PR runs inherit the tenant or shared defaults. Brokered identities and state tokens are excluded from OpenTofu
subprocesses, verification scripts, and artifacts.

Changing `config/` takes two things that the tenant's administrator controls:
administrator access to `<state-repo>`, and, to edit an encrypted file
or its recipient list, a private identity that is already a recipient. That is
the off-host recovery identity or, with the administrator's approval, the config
identity that an operator unwraps with the tenant's KMS key (see
[change config on a running tenant](bootstrap.md#change-config-on-a-running-tenant)).
Neither is stored in infra-workflows. An agent that
[operates a state repository from the infra-workflows project](intent.md#tenant-state-repositories-operated-from-this-project)
acts with the administrator's access and receives such an identity only for
the operation that needs it.

## State encryption

Git stores state on the orphan `state` branch: the `opentofu` stack with ID
`default` in `state/<repository-id>-<owner>-<repo>.enc.tfstate`, any other in
`state/<repository-id>/<stack-id>.enc.tfstate`. OpenTofu's JSON view supplies sensitivity marks; SOPS encrypts
sensitive values and opaque provider state with age and authenticates the
digest of the readable portion.

An `odoo` stack keeps its [recovery journal](adapters.md#the-recovery-journal) in
`state/<repository-id>/<stack-id>.sops.json`, encrypted whole: the state branch
shows the stack's ID and nothing of its content.

Each state file is encrypted to:
- the repository's own `state_age_recipient` (derived from its `state_age_key`),
- the project's `project-age-recipient` (optional for a [self-managed state repository](bootstrap.md#self-managed-infra-in-state-repo)), and
- the tenant's optional `recovery_recipient` from `config/settings.json`.

Any one of the configured identities can decrypt the state file. Consumer
release jobs obtain a read-only state-repository token from the broker and
decrypt with their own project age identity (`INFRA_STATE_AGE_KEY`), which
cannot decrypt `config/` files or sibling consumers' states.

Every repository has its own `state_age_key`, so the identity one repository's
planner and executor receive cannot decrypt a sibling repository's state file
or derive its saved-plan keys. `config/*.sops.json` is encrypted to the
tenant's separate config identity and the optional `recovery_recipient`, not to
any state identity. The recovery identity stays off every host and is the way
to read tenant data [without the broker](broker.md#break-glass-recovery).

When a repository's state identity is lost, or replaced without
`previous_age_key`, an administrator moves its snapshot to new recipients with
`python -m infra_workflow.reencrypt`. It runs offline with any identity that
still decrypts the snapshot and keeps the format: an `.enc.tfstate` with the
same set of encrypted values, a `.sops.json` encrypted whole. See
[re-encrypt a state snapshot](broker.md#re-encrypt-a-state-snapshot)
for the exact command.

**Saved plans.** OpenTofu encrypts its own plan with a key derived from the
state identity, the run, the source commit and the stack. A tool without plan
encryption has its plan encrypted whole with SOPS for the repository's
`state_age_recipient` alone. `ansible.microsoft.ad` has no plan: what is
encrypted and approved in its place is the redacted preview record, which binds
the approval to the reviewed source but does not fix what apply will do. Anyone can encrypt to a public recipient, so what
authorizes a plan is its digest: the scope gate approves the digest of the
review document, which names each stack's plan by digest, and `apply` checks
all of them before the first stack runs.

This SOPS layer is strictly internal to `infra-workflows` (`<state-repo>`
`config/*.sops.json`, everything under `state/`, and
`outputs/<repository-id>/*.sops.json`). When a consumer's signed scope declares
`exports`, `apply` also writes each OpenTofu output or runtime key it names to
`outputs/<repository-id>/<name>.sops.json` on the `state` branch encrypted with SOPS binary mode to the configured age
recipients (defaulting to the state recipients above, or explicit recipients
plus the tenant's optional `recovery_recipient`), without requiring CI to hold
any recipient's private key. Any SOPS setup inside a consumer repository (app
secrets, `.sops.yaml`, host-delivery keys) is completely independent and owned
by the consumer; see [project credentials](consumers/credentials.md).
