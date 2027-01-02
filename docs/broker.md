# Token broker

The broker is a small Cloud Run service
([`components/broker`](../components/broker/infra_broker/service.py)) that an
operator runs once for every tenant it serves. It is its own component: it
shares no code with the workflow, and its image contains the service, its
locked dependencies and the OpenSSH client it verifies scope signatures with.
A job proves who it is with its GitHub Actions OIDC token and receives the
short-lived credentials it is entitled to. No tenant, organization or
repository stores a static bootstrap credential.

The broker itself holds no secret:

- GitHub App private keys are imported into Cloud KMS and never leave it. The
  broker asks KMS to sign each App JWT.
- Age identities are stored wrapped by a per-tenant KMS key in the tenant's own
  state repository, in [`config/keys.json`](#tenant-key-registry).
- One private Cloud Storage bucket records which job executions have already
  bootstrapped. There is no database.
- The secret of an [issuer](#responsibilities-and-boundaries), such as a service
  account's password, is in the broker's configuration, wrapped by the tenant's
  KMS key.

One kind of credential outlasts the job: a [runtime key](#runtime-keys), which a
signed scope declares for the project's application.

## Responsibilities and boundaries

The broker has a core and issuer modules. The core decides who a job is and
what it is entitled to. It knows no target system such as Odoo by name. An
issuer module knows one target system and nothing about jobs beyond an ID.

| The core owns | An issuer module owns |
| --- | --- |
| Job identity, tenant admission and the one-time lease | Nothing in the signed scope |
| State tokens, age identities and GitHub App tokens | Its tenant settings |
| Verifying the signed scope at the job's commit, and [other tenants' endorsements](#logins-of-another-tenant) of it | Issuing and revoking through its target's API |
| Each tenant's opt-in, unwrapping secrets, calling issuers and returning credentials | |
| Who may ask for a [runtime key](#runtime-keys), once per job | Minting a runtime key that its own revocation and cleanup leave alone |

A module receives its own settings and unwrapped secret and the job execution ID,
and by its kind:

- **For the stacks of one adapter,** as Odoo's: those stacks, as the scope has them.
- **For the login of one OpenTofu provider,** as Cloudflare's: whether the job may
  write (`apply` only) and the [addresses](bootstrap.md#runner-addresses) the calling
  tenant's jobs come from. Its one login serves every stack of the job.

For a runtime key it receives the users to mint for. It receives no token, repository
name or state identity. No module adds a field to the signed scope, which is
[closed](intent.md#the-signed-scope-is-closed): what an issuer needs to know is in its
tenant settings.

The broker never runs consumer code or adapters, reviews or approves changes,
stores a credential it issued, or acts as a general secret store.

**When to add an issuer.** Only when the target can issue a credential for one
job that expires or can be revoked. A target that accepts GitHub OIDC uses a
[token-file profile](bootstrap.md#github-oidc-token-files) instead, and a static
login stays in the tenant's `providers-*.sops.json`.

**How to add one.** No core file changes:

1. Write one module in
   [`infra_broker/issuers/`](../components/broker/infra_broker/issuers/__init__.py)
   with the functions its package describes: `valid_settings`, `revoke`, and
   either `issue` for the stacks of an adapter or `issue_login` and `PROVIDER`
   for the login of a provider. `revoke` must be repeatable and must
   find everything issued to a job from the job execution ID alone, because the
   broker remembers nothing it issued. Each secret value that `issue` returns has
   at least 8 characters, surrounding spaces not counted, and a name that
   contains `key`, `token`, `password`, `secret` or `private` and does not end in
   `_id`, because the workflow masks only such values in the job log.
2. Register it in `ISSUERS`, under the adapter it serves or, for a provider's
   login, under its own name.
3. Give the workflow the variables the tool reads, registered in
   [`issued.py`](../components/workflow/infra_workflow/issued.py).
4. Add the module's own tests and a section like
   [the Odoo issuer](#the-odoo-issuer) here.

A test fails when a core file names a registered issuer or imports anything but
the registry. The one exception is `legacy_scope.py`, which holds the fields that
schemas 1 to 3 have for `odoo` stacks and goes with those schemas.

**Isolation.** Modules run in the broker's process, so this is a boundary in the
code and not a security boundary: a module's code could read what the core can.
A target that needs isolation gets its own service behind the same interface.

**Versions.** The `/v1` in the broker's paths is the version of its HTTP API. It
is separate from the workflow's release version: `v2` workflows call `/v1`
paths, and an added endpoint or optional field changes neither.

## Endpoints

Callers of the `POST` endpoints send `Authorization: Bearer <Google ID token>`,
which Cloud Run checks
before the container starts, and the raw GitHub OIDC token in
`X-GitHub-OIDC-Token`, which the broker verifies itself: `RS256` signature
against GitHub's published keys, issuer, the broker's own audience, and the
`exp`, `nbf` and `iat` times. The tenant is selected by the verified
`repository_owner_id` and `repository_id` claims only.

| Endpoint | Caller | Also required | Returns |
| --- | --- | --- | --- |
| `POST /v1/bootstrap` | A job of `infra.yml` | `job_workflow_ref` exactly the configured `workflow_ref`; `runner_environment` `github-hosted` unless the tenant opts in to self-hosted runners; `event_name` `push`, `workflow_dispatch`, `schedule` or `pull_request`; no environment, `machines-planner` or `machines-executor`; an unused `check_run_id` | `state_repository`, `config_commit`, `state_token`, `config_age_key`, and for the planner and executor `state_age_key`; [issued credentials](#issued-credentials) when asked |
| `POST /v1/state-reader` | [`read-state`](../.github/actions/read-state/action.yml) in a consumer's own job | The job is not one of `infra.yml` | `state_repository` and a `state_token` with `contents: read`; no age identity |
| `POST /v1/github-token` | [`github-token`](../.github/actions/github-token/action.yml) in a consumer's own job | The job is not one of `infra.yml`; the target repository's signed scope [grants](#tokens-for-another-repository) this job the requested permissions | `token`, an installation token for the one target repository with exactly the requested permissions |
| `POST /v1/revoke` | The cleanup step of `plans-preview` and `apply` | Everything `/v1/bootstrap` requires of the job except an unused `check_run_id`, and environment `machines-planner` or `machines-executor`; it may be called again | `revoked`, the issuers that ended what they had [issued](#issued-credentials) to this job execution, those of [another tenant](#logins-of-another-tenant) as `<owner_id>/<issuer>` |
| `POST /v1/runtime-keys` | `apply`, before it runs a stack | Everything `/v1/bootstrap` requires of the job, environment `machines-executor`, and the first such request of this `check_run_id` | `runtime_keys`, a [lasting key](#runtime-keys) for each name asked for |

`/v1/bootstrap`, `/v1/runtime-keys` and `/v1/state-reader` release nothing unless the tenant's
[key registry](#tenant-key-registry) lists the calling repository.
`/v1/github-token` does not consult the registry: its authority is the target
repository's signed grant.

What `/v1/bootstrap` releases depends on the job's verified environment:

| Job | State token | `config_age_key` | `state_age_key` | GitHub provider token |
| --- | --- | --- | --- | --- |
| `trust-gate`, `scope-gate`, `failure-diagnostics` (no environment) | `contents: read` | yes | no | no |
| `plans-preview` (`machines-planner`) | `contents: read` | yes | yes | read, when asked |
| `apply` (`machines-executor`, never a pull request) | `contents: write` | yes | yes | write, when asked |

The request body holds at most these fields, all about the job's reviewed source:

- `"github_provider": true|false`: a stack uses `integrations/github`.
- `"issue": true|false`: an [issuer](#responsibilities-and-boundaries) serves the
  adapter of a stack.
- `"logins": [...]`: the providers whose login the stacks need issued, as
  `<namespace>/<name>` for the calling tenant and `<owner_id>/<namespace>/<name>` for
  [another one](#logins-of-another-tenant).

The workflow leaves the last two out when it needs neither, so such jobs also work
with an older broker. None can widen anything: a login that the tenant did not opt
in to for the job's phase is refused. The GitHub provider token is for
the calling repository alone, never for the state repository, and carries
`Secrets`, `Environments` and `Administration`, plus the
[optional permissions](bootstrap.md#github-provider-optional-permissions) the
tenant lists in `config/settings.json`. `actions` is `read` in `apply` too. A
malformed `github_provider` block, or an unknown or duplicate permission in it,
is refused as `settings`.

Each job execution bootstraps once. Before signing or unwrapping anything the
broker creates the zero-byte object `leases/<owner_id>/<check_run_id>` with
`ifGenerationMatch=0`; a second request for the same job execution, from
anywhere, gets `409`. A lease is never released, so a bootstrap that fails
after taking it needs the workflow run re-run. Two more objects can stand beside
it, each created once in the same way: `<check_run_id>-runtime-keys` for
[runtime keys](#runtime-keys), and `<check_run_id>-tenants`, which records the
[other tenants](#logins-of-another-tenant) where the job may hold a credential.

### Health check

`GET /health` answers `200` with `Content-Type: application/json`,
`Cache-Control: no-store` and the body `{"status":"ok"}`, for post-deploy
checks and monitoring. Any other method on it answers `404`. The broker writes no
log line of its own for a `200`; Cloud Run still records its request log.

The broker asks for no `X-GitHub-OIDC-Token` here, but Cloud Run still requires
a Google ID token from a principal holding `run.routes.invoke`
(`--no-allow-unauthenticated`); never grant `allUsers` to expose it. The service's
`roles/run.invoker` list is not the whole set: roles inherited from the project,
folder or organization can carry that permission too, so review those grants. The
check is shallow: it calls neither KMS,
Cloud Storage, GitHub nor its key endpoint, so `200` says only that the process
is serving, which it does after `BROKER_CONFIG` passes validation. It does not
say that a bootstrap would succeed.

Do not configure a Cloud Run liveness probe on it. The broker has 8 worker
threads, and each request blocks its thread on upstream calls. When all are
busy a probe waits behind them, and a failed probe makes Cloud Run kill the
instance (`SIGKILL`). A bootstrap killed after taking its lease cannot be
retried: the workflow run has to be re-run.

Refusals answer `{"error": "<category>"}` from a fixed list. The service logs
the path, status, category and the verified owner, repository and check-run
IDs, and never a token, key, request body or exception text.

## Tokens for another repository

`/v1/github-token` gives a job a short-lived token for a repository other than
its own, in the same organization or another one the broker serves, when that
repository says so. The target repository owns the decision: it lists its
inbound grants in the `grants` field of its own signed
[`infra/scope.md`](usage.md#grants-to-other-repositories), and nothing about
the target is configured in any state repository or in the broker.

The request body is exactly
`{"repository": "OWNER/NAME", "permissions": {"contents": "read"}}`. The
caller names no ID, commit, branch or path. The broker:

1. Verifies the job's GitHub OIDC token as for the other endpoints, and
   refuses a token minted inside a managed `infra.yml` job.
2. Refuses any requested `write` when the job's `event_name` is `pull_request`
   or `pull_request_target`, or its `ref` starts with `refs/pull/`, whatever
   the target grants.
3. Finds the target's organization among its tenants by the owner name of
   their state repositories, and asks GitHub, through that organization's Org
   Provider App, for the target's numeric repository ID. The installation must
   belong to that tenant's owner ID. The IDs then select the tenant entry as
   they do for a calling job: an `OWNER_ID/REPOSITORY_ID` entry before the
   owner's. That entry's Provider App and state repository are the ones used
   from here on.
4. Refuses a target that is a state repository: by its configured name, and by
   the numeric ID GitHub reports for each state repository of that owner, so a
   renamed state repository is refused too.
5. Reads the signed scope from the target's
   [admitted branch](#the-admitted-branch-of-a-target), with the checks the
   workflow applies to a scope it reads through the API: one resolved commit,
   untruncated trees, ordinary files of at most 16384 bytes, and bytes that
   hash to the object ID the tree names.
6. Verifies the signature over the exact bytes against `config/allowed_signers`
   on `main` of the **target's** state repository, with `ssh-keygen` and the
   `infra-workflows-scope` namespace, before parsing anything. The broker
   applies the workflow's rules for a valid scope document, and a document that
   breaks them grants nothing. The workflow's
   [limit on prose](usage.md#signed-scope) is not one of them: it stops that
   repository's own run, not its grants. `repository`, `repository_id`,
   `owner_id` and `ref` must name the target and the branch it was read from.
7. Requires one grant that names the job exactly: `caller_owner_id` and
   `caller_repository_id` equal to the token's `repository_owner_id` and
   `repository_id`, the token's `ref` in `refs`, `event_name` in `events`,
   `workflow_ref` in `workflows`, the same `runner_environment`, and every
   requested permission covered (`read` by `read` or `write`, `write` only by
   `write`). Grants are not added together.
8. Mints the token from the target organization's Org Provider App for
   `repository_ids: [<target ID>]` with exactly the requested permissions, and
   accepts GitHub's answer only when it names that one repository and those
   permissions (plus the `metadata: read` GitHub always adds).

A grant can release `contents` and `packages`, each at `read` or `write`, and
`workflows` at `write`, the only level GitHub has for it. It releases nothing
else: never `administration` or `secrets`, and no organization-level
permission. A request for `workflows: read` is refused as `body`. Accepting
`packages` in a grant is not a statement that an installation token works
against the container registry; cross-organization package access is untested.

The caller's own organization contributes nothing but its verified identity:
its Apps, registry and signers are never used for another organization's
repository. A job may ask for several targets, so there is no lease.

### The admitted branch of a target

A job of `infra.yml` takes the admitted branch from the signed scope of the
commit it runs. The broker has no such commit and takes no branch from the
caller, so it starts at the target's default branch:

1. The verified scope at the head of the default branch names the admitted
   branch in its signed `ref`.
2. When that is the default branch, its `grants` apply.
3. Otherwise the broker reads the scope at the head of the named branch and
   verifies it the same way. It must name that same branch in its own signed
   `ref`, and its `grants` apply; the default branch's document contributes
   only the branch name.

A repository whose default branch carries no verified signed scope has no
grants. The two reads are separate, so a request made while a branch changes
may see either state.

Every signed document stays valid for as long as its signer is listed, and a
signature does not say which document is newest. Whoever can commit to the
default branch or to the admitted branch can restore an older signed scope
with the grants it declared. Protect both branches. To withdraw a grant, sign
and merge a scope without it on the admitted branch; to withdraw everything a
signer ever signed, remove the signer from `config/allowed_signers`.

### Refusals and token lifetime

Every refusal names its category, whether it depends on the request or the
caller (`body`, `claims`, `tenant`, `workflow`, `pull_request`) or is a fact
about the target. [Usage](usage.md#access-to-another-repository) lists the
categories and what fixes each. The answer holds the fixed category alone, never
a file's content or GitHub's own text.

This tells a job more than whether it was granted. The grant is checked last,
so any job of a tenant can learn, for a repository it names, whether the broker
serves its owner, whether an App can read it, whether it is a state repository
and whether it has a valid signed scope. That is accepted so that a refusal can
be acted on; it releases nothing.

GitHub's status alone separates the two App refusals. The broker looks up the
installation by the repository's name first, so a `422` to the token request
that follows means a permission the installation does not have
(`app_permission`); a `404` to either, or a `403` to the token request, means a
missing or suspended installation (`installation`).

The service log carries the category as `error`, with the requested permissions
and, once GitHub has confirmed the target, its `target_owner_id` and
`target_repository_id`. A GitHub or Cloud KMS call that fails answers `502`.

The returned token lives for up to one hour. The action revokes it when the
job ends, as a best effort: a runner that is lost or killed, or a failed
revocation, leaves it valid until it expires. To read the target the broker
also mints `contents: read` tokens for the target and for its organization's
state repositories. They never leave the broker, are not revoked, and expire
within the hour.

## Issued credentials

An [issuer](#responsibilities-and-boundaries) gives a job logins that exist for that
job alone: one for each stack of the adapter it serves, or one for all stacks that
use its provider. `plans-preview` and `apply` each receive their own, and the job's
cleanup step has them revoked. The permanent login that issues them never leaves the
broker.

**Issue.** This happens inside `/v1/bootstrap`, so it takes the same one-time
lease, and code that runs later in the job cannot obtain more. The broker:

1. Takes the commit from the token's verified `sha`. For a `pull_request` that
   is GitHub's test merge commit, which must have exactly two parents; the
   second is the pull request's head, whose source the workflow runs.
2. Reads `infra/scope.md` and its signature at that commit, with a
   `contents: read` token of the Org Provider App, or of the State App when the
   repository is the state repository itself.
3. Verifies the signature against the tenant's `config/allowed_signers` and
   applies the workflow's rules for a scope document. `repository`,
   `repository_id`, `owner_id` and `ref` must be the job's own; for a
   `pull_request`, `ref` is the base branch.
4. For each provider login asked for, requires:
   - a signed `opentofu` stack that may use the provider: one without a `providers`
     list, or with the provider in it. Whether the lockfile has it, only the
     reviewed source says, which the broker does not read;
   - the provider in [`issued_logins`](bootstrap.md#issued-provider-logins) of the
     tenant's `config/settings.json`, for the phase that the verified environment
     proves. A login of another tenant needs
     [that tenant's endorsement](#logins-of-another-tenant) instead, and neither
     tenant's `issued_logins`.
5. Unwraps the secret of every issuer involved, and only then asks the first one. The
   request names no stack, user, host, phase, permission or commit.

The answer gains `issued`, an object of credentials by stack ID or by the login's
name as it was asked for, and `source_sha`, the commit it read. The workflow refuses
an answer for another commit, or with other names than the reviewed source needs. If
any credential cannot be issued, the whole bootstrap fails, and the broker revokes
what it had already issued to the job, as a best effort. The workflow never falls
back to a shared login.

**Revoke.** The job's last step calls `/v1/revoke` with the body `{}`. Every
issuer of the tenant is asked to end what it issued to the verified
`check_run_id`, and so is each issuer of another tenant that the bootstrap
recorded. A job can therefore end only its own credentials, and one issuer's
failure does not keep another from being asked. The step runs whenever the reviewed
stacks need something issued, also after a failed or cancelled bootstrap,
because the broker may have issued something whose answer never arrived. The
step fails, with an error in the job log, unless every issuer the stacks need
answered. That does not change the job's result, so it raises no failure
diagnostic: an unrevoked credential shows only in that log.

A lost runner, an unreachable broker or target, or a bootstrap that is cancelled
and finishes issuing after the cleanup leaves credentials behind until they
expire.

**Refusals.** Besides the categories of any bootstrap: `issuer_settings` means
the tenant has no settings for an issuer the job needs, or not all of them,
`issued_logins` that the tenant did not opt in to this provider for this phase,
`provider` that it has no Org
Provider App, `scope`, `context`, `signature` and `invalid_grants` that the
signed scope is not one this job can use, `settings` that a tenant's
`config/settings.json` is malformed, and `key` that the wrapped secret is
not for this tenant, issuer or target. [Another tenant](#logins-of-another-tenant)
and each issuer add their own.

### Logins of another tenant

A job can also receive a provider login of another tenant of the same broker, for
example a token for its Cloudflare account, when its root
[declares a variable for it](usage.md#another-tenants-cloudflare-account). That tenant
has to endorse the scope and to have the provider's issuer in the broker's configuration.

The calling tenant stays responsible for the run: its signers, gates, state,
repository and `request_ip` apply. The other tenant contributes its issuer
alone. For each such tenant, the broker:

1. Takes the entry under that bare owner ID in its configuration. An
   `OWNER_ID/REPOSITORY_ID` entry never serves here.
2. Reads `config/allowed_signers` on the protected `main` of that tenant's state
   repository, with that tenant's State App.
3. Requires `infra/scope.md.<owner_id>.sig` in the job's commit, where `<owner_id>` is
   the other tenant's: a signature by one of those signers, in the
   `infra-workflows-scope` namespace, over the line
   `infra-workflows endorsement <owner_id>` and then the exact bytes of the
   `infra/scope.md` the job runs under.
4. Requires the provider's issuer under that entry's `issuers`.
5. Unwraps the issuer's secret with that tenant's own `kms_key` and owner ID.
6. Before anything is issued, records the tenant and its issuers in
   `leases/<calling owner_id>/<check_run_id>-tenants`. This is a second object
   beside the job's lease, because adding to the lease itself would need a
   permission to delete leases. `/v1/revoke` reads only this record, so a deleted
   branch or a removed signer does not keep a job from cleaning up, and a job
   without a record causes no request to another tenant.

That tenant's `issued_logins` has no say here. It chooses between the issued and the
shared login for the tenant's own repositories, and another tenant's job can never
receive the shared one. The verified environment alone decides whether the token
reads, in a preview, or also writes, in an apply.

The signed line is there because no field of a scope names another tenant. Without
it, a signer admitted by both tenants would open the other one with every scope
signed for the first, and a copy of `infra/scope.md.sig` would pass as the
endorsement.

**What an endorsement means:**

- **It opens the whole account** to that repository, to read in a preview and to write
  in an apply, also where the endorsing tenant's own repositories use the shared
  login. What the repository then does there is limited by the scope's
  prose and the calling tenant's gates, so read the prose before signing.
- It covers the whole scope: which repository and branch may act, and every stack
  and limit in the document. Any change to the file needs a new endorsement.
- **It has no expiry and can be replayed.** A scope endorsed once stays valid while
  its signer is listed, so whoever can push a branch of the calling repository
  can propose an older one again. A pull request gets a `preview` login that
  way, and `apply` needs the admitted branch and its gates.
- **It is withdrawn by removing the signer** from the endorsing tenant's
  `config/allowed_signers`, which withdraws everything that key ever signed. Use
  a dedicated signing key per cross-tenant relation when one must be
  withdrawable without the others. Removing a phase from `issued_logins` withdraws
  nothing from another tenant. To close the account to every other tenant at once,
  have the broker's operator remove the issuer from the tenant's entry, while no job
  that holds one of its tokens is running; the tenant's own jobs then get no issued
  login either.
- **The endorsing tenant trusts the caller's addresses and runners.** A token is
  limited to the `request_ip` of the **calling** tenant, which the other one cannot
  see or change from its side, and the calling tenant's runners hold it.

Refusals: `target` means the broker serves no tenant under that owner ID,
`target_signature` that the commit holds no endorsement of exactly this scope by a
signer that tenant admits, `target_signers` that its `config/allowed_signers` is
missing or invalid, `state_app` that its State App cannot read its state repository,
and `issuer_settings` that it has no settings for the issuer.

### Runtime keys

A signed scope of schemas 1 to 3 can declare [runtime keys](usage.md#runtime-keys) on
a stack whose adapter has an issuer. They are the one exception to credentials that end with
the job: a runtime key belongs to the project's application and has no expiry
date. The broker mints it and, as with every credential, keeps no copy.

`/v1/runtime-keys` takes the body `{"names": [...]}`. The broker reads the signed
scope at the job's verified commit as it does to
[issue a job's credentials](#issued-credentials), refuses a name that scope does
not declare, and mints a key for the user the scope gives. The answer holds the
keys by name and `source_sha`. The request cannot name a user.

- **Only `apply`** receives one: the endpoint requires the environment
  `machines-executor`, which never admits a pull request, and the branch the
  signed scope admits.
- **Once per job.** Whether a key is due shows only on the `state` branch, so
  `apply` asks after its bootstrap. The request takes a lease of its own,
  `leases/<owner_id>/<check_run_id>-runtime-keys`. `apply` makes it before any
  stack runs, with an empty list when no key is due, so code of a stack that can
  request the job's OIDC token finds it used up.
- **`/v1/revoke` leaves runtime keys alone,** and so must whatever else an issuer
  uses to clean up after a job.

### The Odoo issuer

It serves stacks with adapter `odoo` and issues Odoo 18 API keys. The broker
logs in to the tenant's Odoo with a service account and runs one server action
there, which the tenant [deploys once](bootstrap.md#odoo-job-keys).

- **Whose key:** the tenant's `job_user`, for each stack its own key. A tenant that
  sets none has each stack run as the [`odoo_user`](usage.md#the-odoo-user-of-a-stack)
  that a scope of schemas 1 to 3 names, and a stack without either is refused as
  `issuer_settings`. All keys of a job are minted in one Odoo transaction: one ID
  that cannot be used leaves none behind.
- **Credentials:** `url`, `database`, `login` and `api_key`.
- **Name and lifetime:** a key is named after the `check_run_id` and expires
  after 50 minutes. Revoking deletes every key with that name.
- **Runtime keys:** the same action mints them, with no expiry date and the name
  `infra-workflows runtime <check_run_id>`. A job's own keys are named
  `infra-workflows job <check_run_id>`, and revoking and the cron below select
  by that prefix alone. As for `odoo_user`, any active user except the service
  account can have one.
- **Keys left behind:** Odoo keeps accepting an expired or deleted key it has
  cached. A cron in Odoo runs every 5 minutes to delete expired keys and clear
  that cache, so a key left behind stops working within an hour only while the
  cron runs on time. If the cron is disabled or fails, such a key can work until
  Odoo next clears that cache or restarts.
- **One more call:** after a revoke, and after the cron for an expired key, each
  Odoo worker that has used the key may accept it for one more call. On a request
  whose host name does not select the database, Odoo checks the key before it
  learns that the cache was cleared. The key is refused at once only where every
  host name that reaches the workers selects this one database.
- **Refusals:** `odoo_login` means Odoo refused the service account. `odoo`
  means the action failed or answered something else, for example because the
  user does not exist, is archived or is the service account itself.
  Odoo's own error text is never logged or returned; read it in Odoo's log.

What a key allows:

- The consumer's reviewed resource definitions run beside the live key. Minting
  keeps the permanent login from leaking; it does not contain harmful code that
  passes review.
- A preview's key can write, because Odoo keys have no read-only scope. The
  source review runs first and the workflow's
  [connection](adapters.md#preview-and-apply) refuses writes during a preview, but
  Odoo does not enforce it.
- Every `odoo` stack of the tenant has the rights of `job_user`. Where the tenant sets
  none, and for runtime keys, whoever may sign a scope chooses the user, an
  administrator included, and an older signed scope can be proposed again while its
  signer is listed.
- A runtime key works until someone deletes it in Odoo, also after the scope that
  declared it is gone.
- A user ID is valid for one database only. The same number can be another user
  in another database, or in a database restored from elsewhere.

### The Cloudflare issuer

It issues the login of the OpenTofu provider `cloudflare/cloudflare`: one account-owned
API token per job in the tenant's one Cloudflare account, for
[all stacks of the job](usage.md#the-cloudflare-login-of-a-stack) that use the
provider. It does so in the phases the tenant
[opted in to](bootstrap.md#issued-provider-logins); in any other the shared
[provider login](bootstrap.md#4-provider-logins-and-oidc) applies. The tenant
[sets it up once](bootstrap.md#cloudflare-job-tokens).

- **Permissions in `preview`:** every permission group in the account's own list, for
  the account or for zones, whose name ends in ` Read`.
- **Permissions in `apply`:** every group in that list, except those that manage API
  tokens: with one a job could give itself a token that lasts. Cloudflare is also
  said to refuse it, with error `1001`, which [staging](#staging) has to confirm.
- **Named groups instead:** `permissions` in the issuer's
  [settings](#configuration) replaces either phase's default, for an account where
  Cloudflare refuses the full set or a tenant that wants less. The same two limits
  hold, and a name that is unknown, ambiguous or that Cloudflare says the minter
  cannot grant is refused.
- **Resources:** account groups apply to the tenant's account, zone groups to every
  zone of that account, also those added later. Cloudflare can refuse a token for a
  single zone when the minter has no permission on it.
- **Addresses:** every token works only from the calling tenant's
  [`request_ip`](bootstrap.md#runner-addresses). Without that setting nothing is
  issued.
- **Checked before use:** Cloudflare's guide names the address condition
  `request.ip`, its API schema `request_ip`. The broker sends `request.ip` and
  hands out a token only when Cloudflare's answer repeats the same addresses, in
  either spelling, and the expiry. It deletes any other token and refuses with
  `cloudflare_restriction`. Which spelling the live API accepts is not confirmed
  yet, and a repeated condition does not prove that Cloudflare enforces it:
  [staging](#staging) has to show both.
- **Credentials:** `api_token` alone.
- **Name and lifetime:** `infra-workflows job <check_run_id> <phase>`, expiring
  after `ttl_minutes` (50 unless set). Revoking lists the account's tokens and
  deletes every one whose name starts with the job's ID. A token left behind
  works until it expires.
- **Pruning:** each revoke also deletes up to 10 tokens that expired at least a
  minute ago, as `prune_expired` says. It never touches a token without an expiry
  date, and a failure to prune does not fail the revoke.
- **Refusals:** `request_ip` means the calling tenant declares no addresses.
  `cloudflare_permission` means a named permission group could not be resolved, or
  the account has none for this phase.
  `cloudflare_login` means Cloudflare refused the minter token: it is wrong, has
  expired, lacks a permission or is used from an address it does not admit.
  `cloudflare` means anything else Cloudflare refused or answered. Its own
  text is never logged or returned.

What a token allows:

- The consumer's reviewed OpenTofu source and its providers run beside the live
  token. It covers the tenant's whole account, like the shared login it replaces,
  and the scope's prose and the gates are what limits a consumer within it.
- **A preview's token reads everything** the account lets a token read, in every pull
  request run that passes the trust gate, stored data included.
- **Some write groups give access that outlasts the job** by other means, such as
  adding an account member, creating an Access service token or deploying a Worker.
  Only API token management is left out by itself. The scope gate requires the
  scope to cover new privileges, and `permissions.apply` leaves groups out for good.

## Configuration

`BROKER_CONFIG` is one JSON value, set on the service. It contains identifiers
and no secret in the clear, and the service does not start when it is invalid.

```json
{
  "audience": "BROKER_AUDIENCE",
  "workflow_ref": "OWNER/infra-workflows/.github/workflows/infra.yml@refs/tags/v2",
  "lease_bucket": "LEASE_BUCKET",
  "tenants": {
    "REPOSITORY_OWNER_ID": {
      "state_repository": "OWNER/infra-state",
      "kms_key": "projects/PROJECT/locations/LOCATION/keyRings/RING/cryptoKeys/TENANT_KEY",
      "state_app": {
        "client_id": "STATE_APP_CLIENT_ID",
        "kms_key_version": "projects/PROJECT/locations/LOCATION/keyRings/RING/cryptoKeys/STATE_APP_KEY/cryptoKeyVersions/1"
      },
      "provider_app": {
        "client_id": "PROVIDER_APP_CLIENT_ID",
        "kms_key_version": "projects/PROJECT/locations/LOCATION/keyRings/RING/cryptoKeys/PROVIDER_APP_KEY/cryptoKeyVersions/1"
      },
      "self_hosted_runners": false,
      "issuers": {
        "odoo": {
          "secret": "BASE64_KMS_CIPHERTEXT",
          "url": "https://ODOO_HOST",
          "database": "ODOO_DATABASE",
          "login": "SERVICE_ACCOUNT_LOGIN",
          "action_id": 123,
          "job_user": 34
        },
        "cloudflare": {
          "secret": "BASE64_KMS_CIPHERTEXT",
          "account_id": "CLOUDFLARE_ACCOUNT_ID",
          "ttl_minutes": 50,
          "prune_expired": "own"
        }
      }
    }
  }
}
```

| Field | Meaning |
| --- | --- |
| `audience` | The `aud` a job requests for the broker. Use a value no other relying party accepts. |
| `workflow_ref` | The one workflow ref that may bootstrap: exactly `<owner>/<repo>/.github/workflows/infra.yml@refs/tags/<tag>`. A single tag, never a pattern or a list. Production uses `@refs/tags/v2`; a [staging broker](#staging) uses `@refs/tags/v2-rc`. |
| `lease_bucket` | The private bucket for leases. |
| `tenants` | Keyed by GitHub owner ID. A key `OWNER_ID/REPOSITORY_ID` overrides the owner's entry for that one repository, for an owner with several state repositories. [Logins of another tenant](#logins-of-another-tenant) use the owner's entry only. |
| `state_repository` | The tenant's state repository. |
| `kms_key` | The tenant's symmetric `ENCRYPT_DECRYPT` key that wraps its age identities. |
| `state_app` | The State App: installed only on the state repository, `Contents: Read & Write`. |
| `provider_app` | Optional. The Org Provider App: installed on consumer repositories and on repositories that [grant tokens](#tokens-for-another-repository), never on the state repository. |
| `self_hosted_runners` | Optional, default `false`. See [custom runners](bootstrap.md#5-optional-custom-runners). |
| `issuers` | Optional. The tenant's [issuers](#issued-credentials) by name. Each has its [wrapped `secret`](#wrap-an-issuers-secret); its module validates the other settings when the service starts. |
| `issuers.odoo` | `url` is an `https` origin without a path, `login` the service account's, and `action_id` the record ID of the deployed server action. `job_user` is the numeric ID of the Odoo user that `odoo` stacks run as: required for scopes of schema 4, and it wins over the `odoo_user` of an earlier one. |
| `issuers.cloudflare` | `account_id` is the one Cloudflare account tokens are created in. `ttl_minutes` is optional, from 45, the longest managed job, to 60; default 50. `prune_expired` is optional: `"own"` (default) deletes expired tokens of this issuer, `"all"` or `true` any expired token, `"none"` or `false` none. `permissions` is optional: permission groups by phase (`preview`, `apply`) and level (`account`, `zone`), such as `{"apply": {"zone": ["DNS Read", "DNS Write"]}}`, in place of that phase's default. Names are the API's own, at most 256 in a list; those of `preview` end in ` Read`, and none manages API tokens. |

`prune_expired: "all"` deletes tokens that other people and systems created in the
account, once they have expired. Their owners then can no longer look up what
such a token was allowed, or renew it. Set it only for an account where nobody
needs expired tokens.

Change an issuer's target, such as `url`, `database` or `account_id`, only while no run of the
tenant is in progress, its cleanup included: a running job could otherwise not
revoke what it was issued, and a user ID could name someone else. The same goes for
`job_user`: a saved plan does not say who made it, so an apply would run under another
user than its preview.

**Before setting `job_user`,** look at the `odoo_user` of every scope of the tenant. The
setting moves all of its `odoo` stacks to one user at once, whatever their signed
scopes say. Where they name different users, a stack could gain or lose rights
without a new signature: settle on one user with each consumer first.

### Wrap an issuer's secret

The plaintext is a JSON object with `"purpose": "issuer"`, the `adapter` and what
the module needs, encrypted like an age identity with the tenant's `kms_key` and
the additional authenticated data `<owner_id>:<state_repository>`. The broker
refuses a secret that names another purpose or adapter.

For Odoo it holds the service account's password and the `url` it may be sent
to. The password never goes to a host it was not wrapped for: after changing
`url`, wrap it again.

```sh
printf '%s' "OWNER_ID:OWNER/infra-state" > aad
read -rs ODOO_PASSWORD
printf '%s' "$ODOO_PASSWORD" \
  | jq -Rsc '{purpose: "issuer", adapter: "odoo", url: "https://ODOO_HOST", password: .}' \
  | gcloud kms encrypt --key TENANT_KEY --keyring RING --location LOCATION \
      --additional-authenticated-data-file aad \
      --plaintext-file - --ciphertext-file - | base64 -w0
unset ODOO_PASSWORD
```

For Cloudflare it holds the [minter token](bootstrap.md#cloudflare-job-tokens) and
the `account_id` it is for. The broker refuses it for another account.

```sh
read -rs CLOUDFLARE_MINTER_TOKEN
printf '%s' "$CLOUDFLARE_MINTER_TOKEN" \
  | jq -Rsc '{purpose: "issuer", adapter: "cloudflare", account_id: "CLOUDFLARE_ACCOUNT_ID", api_token: .}' \
  | gcloud kms encrypt --key TENANT_KEY --keyring RING --location LOCATION \
      --additional-authenticated-data-file aad \
      --plaintext-file - --ciphertext-file - | base64 -w0
unset CLOUDFLARE_MINTER_TOKEN
```

## Tenant key registry

`config/keys.json` on the state repository's protected `main` branch is both
the admission list and the store of wrapped age identities:

```json
{
  "config": "BASE64_KMS_CIPHERTEXT",
  "repositories": {
    "REPOSITORY_ID": "BASE64_KMS_CIPHERTEXT"
  }
}
```

Each ciphertext is a small JSON document encrypted with the tenant's `kms_key`
and the additional authenticated data `<owner_id>:<state_repository>`:

| Entry | Plaintext |
| --- | --- |
| `config` | `{"purpose": "config", "age_key": "AGE-SECRET-KEY-1..."}` |
| `repositories.<id>` | `{"purpose": "state", "repository_id": "<id>", "age_key": "AGE-SECRET-KEY-1..."}`, optionally with `"previous_age_key"` during a [rotation](#rotate-keys) |

Being listed under `repositories` is what admits a repository: it is enough
for `/v1/state-reader` and for the jobs that receive only the config identity.
When a job is due an identity, the broker unwraps the entry and refuses a
plaintext that names another purpose or repository, so an entry copied into
another slot never releases the identity it wraps. Wrap an entry where the
plaintext identity is generated, without writing the identity to disk.

Every identity and recipient, including the recovery key, must be classic
X25519. age 1.4 and later generate post-quantum keys unless given `-pq=false`
(age 1.2 and earlier has no such flag; leave it out there). The broker refuses a
post-quantum identity with `post_quantum_key_needs_classic`:

```sh
printf '%s' "OWNER_ID:OWNER/infra-state" > aad
age-keygen -pq=false | grep AGE-SECRET-KEY \
  | jq -Rc '{purpose: "state", repository_id: "REPOSITORY_ID", age_key: .}' \
  | gcloud kms encrypt --key TENANT_KEY --keyring RING --location LOCATION \
      --additional-authenticated-data-file aad \
      --plaintext-file - --ciphertext-file - | base64 -w0
```

The additional authenticated data is the exact bytes of
`<owner_id>:<state_repository>` with no trailing newline.

To learn the public recipient, generate the identity into a variable first and
run `age-keygen -y` on it before wrapping. The config identity's recipient goes
into the state repository's `.sops.yaml`; a repository's state recipient is
derived by the workflow and needs no configuration.

The broker reads the registry and `config/settings.json` from one commit of
`main`, resolved once per request, and returns that commit as `config_commit`.
The trust gate pins it, and a later job of the same run that is served another
commit fails with "tenant configuration changed since the trust gate; re-run
all jobs".

## Deploy

Deploying and repairing the broker uses the operator's own Google Cloud access.
Do not make it depend on an `infra.yml` run: that run needs the broker. The
operator's deployment configuration, with its project and account identifiers,
lives in the operator's private repository; this public repository holds only
the service, its image build and this contract.

1. **Project and APIs.** In the broker's project enable `run.googleapis.com`,
   `cloudkms.googleapis.com`, `storage.googleapis.com`,
   `iamcredentials.googleapis.com` and `sts.googleapis.com`.
2. **KMS.** Create one key ring. For each tenant create a symmetric
   `ENCRYPT_DECRYPT` key. For each GitHub App create an `ASYMMETRIC_SIGN` key
   with algorithm `RSA_SIGN_PKCS1_2048_SHA256` and
   [import](https://cloud.google.com/kms/docs/key-import) a private key
   generated for this purpose in the App's settings. GitHub downloads the key
   as PKCS#1 PEM; KMS imports PKCS#8 DER:
   ```sh
   openssl pkcs8 -topk8 -nocrypt -inform PEM -outform DER -in app.private-key.pem -out app.pkcs8.der
   ```
   Delete both files after the import. An App can have several private keys:
   delete its other keys in its GitHub settings once nothing uses them, so KMS
   holds the only one. A tenant that is migrating from `v1` keeps the key `v1`
   uses until its last caller has moved.
3. **Lease bucket.** Create a private bucket with uniform bucket-level access,
   public access prevention and a lifecycle rule that deletes objects one day
   after creation. GitHub's tokens expire within minutes, so a deleted lease
   cannot be replayed.
4. **Two service accounts.**
   - The *runtime* account runs the service. Grant it `roles/cloudkms.signer` on
     the App keys, `roles/cloudkms.cryptoKeyDecrypter` on the tenant keys, and
     on the lease bucket both `roles/storage.objectCreator` and
     `roles/storage.objectViewer`. With create permission alone, Cloud Storage
     answers a second request for an existing lease with `403` instead of
     `412`, and the broker reports an upstream failure (`502`) where it should
     report the replay (`409`). It needs nothing else.
   - The *invoker* account holds `roles/run.invoker` on the service and nothing
     else. Keeping it separate means a federated caller that may impersonate it
     can call the service and cannot reach KMS or the bucket.
5. **Workload identity federation for callers.** Create a pool used only for
   callers of the broker and, in it, a GitHub OIDC provider for issuer
   `https://token.actions.githubusercontent.com`. Do not pass
   `--allowed-audiences`: the workflow requests Google's default audience,
   `https://iam.googleapis.com/` followed by the provider's resource name. Use
   the attribute mapping
   `google.subject=assertion.repository_id,attribute.repository_owner_id=assertion.repository_owner_id`
   (a subject is limited to 127 bytes, which a repository ID always fits) and
   an attribute condition that admits only the tenants' owner IDs, such as
   `assertion.repository_owner_id in ['OWNER_ID']`. Grant
   `roles/iam.serviceAccountOpenIdTokenCreator` on the invoker account to
   `principalSet://iam.googleapis.com/projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/POOL/attribute.repository_owner_id/OWNER_ID`
   for each tenant owner ID, and to no wider set. Requests from any other owner
   are rejected at Google's edge before the container starts.

   If the operator deploys the broker from a pipeline, give that deployer its
   own pool and identity. The callers' pool must never be able to act as the
   deployer, and the deployer needs no access to the tenants' KMS keys.
6. **Image.** Each `broker-vMAJOR.MINOR.PATCH` tag of this repository
   publishes `ghcr.io/chispa-sideral/infra-workflows-broker` with a build
   provenance attestation, using only the workflow's own token
   ([`broker-image.yml`](../.github/workflows/broker-image.yml)). A release
   candidate is tagged `broker-vMAJOR.MINOR.PATCH-rc.N` and published as image
   tag `MAJOR.MINOR.PATCH-rc.N`, so trying a candidate on staging does not use
   up the final version's tag. No other tag name publishes. Deploy the digest
   that run reports, never a tag, after verifying it:
   ```sh
   gh attestation verify oci://ghcr.io/chispa-sideral/infra-workflows-broker@sha256:DIGEST \
     --repo chispa-sideral/infra-workflows
   ```
   The first publish creates the package as private. Make it public once in
   the package's settings and confirm that an anonymous `docker pull` by digest
   works before relying on it. Cloud Run deploys a public GitHub Container
   Registry image directly, so give it the `ghcr.io/...@sha256:DIGEST`
   reference. Pulling through an Artifact Registry remote repository for
   `ghcr.io`, or copying the image there by digest, is optional; it can
   improve deployment availability. To build the image yourself instead:
   `docker build components/broker`.
7. **Service.** Create the Cloud Run service with these settings:

   | Setting | Value |
   | --- | --- |
   | Authentication | Required (`--no-allow-unauthenticated`); the IAM policy lists exactly two `roles/run.invoker` members, the invoker account and the [Cloud Monitoring service agent](#monitor-the-service), and never `allUsers` |
   | Service account | The runtime account |
   | Image | The published image by digest |
   | Environment | `BROKER_CONFIG` set to the [configuration](#configuration) JSON |
   | Minimum instances | `0` |
   | Maximum instances | `3` to `5`. Correctness does not depend on anything an instance holds (leases are in the bucket; an instance only caches GitHub's keys and its own access token), so several instances are safe, and they absorb bursts beyond one instance's concurrency |
   | Concurrency | `8` per instance, matching the service's worker threads |
   | Request timeout | `60` seconds |
   | Ingress | All; callers are GitHub-hosted runners |
   | Liveness probe | None; see [health check](#health-check) |

   Check the result with `gcloud run services get-iam-policy`.

### Give the broker a fixed address

By default Cloud Run calls out from changing addresses. An issuer's secret that
its target limits to known addresses, such as an IP-restricted
[Cloudflare minter token](bootstrap.md#cloudflare-job-tokens), needs a broker with
a fixed one. This is the address of the **broker**. The addresses a job's own
token is limited to are the [runners'](bootstrap.md#runner-addresses).

Deploy this, and check that bootstraps still work, before restricting any secret:

1. **A subnet for the broker alone,** in the service's region, with Private Google
   Access on. The broker's calls to Cloud KMS and Cloud Storage then stay on
   Google's network.
2. **Direct VPC egress** from the service to that subnet with
   `--vpc-egress=all-traffic`. With `private-ranges-only`, calls to public APIs
   would still leave from changing addresses.
3. **Cloud NAT** with a reserved static external address, and its source limited
   to that subnet (`LIST_OF_SUBNETWORKS`). A NAT for all subnets would give
   every other workload in the network the address your secrets trust.

```sh
gcloud compute networks subnets create BROKER_SUBNET --network NETWORK --region REGION \
  --range PRIVATE_RANGE --enable-private-ip-google-access
gcloud compute addresses create BROKER_EGRESS --region REGION
gcloud compute routers create BROKER_ROUTER --network NETWORK --region REGION
gcloud compute routers nats create BROKER_NAT --router BROKER_ROUTER --region REGION \
  --nat-custom-subnet-ip-ranges BROKER_SUBNET --nat-external-ip-pool BROKER_EGRESS
gcloud run services update BROKER_SERVICE --region REGION \
  --network NETWORK --subnet BROKER_SUBNET --vpc-egress all-traffic
```

If the NAT or the route fails, every bootstrap fails, because the broker then
reaches neither GitHub nor an issuer's target.

### Monitor the service

- **Uptime check.** Create a Cloud Monitoring HTTPS uptime check for
  `GET /health` with Service Agent Authentication. Its requests carry an ID
  token of
  `service-PROJECT_NUMBER@gcp-sa-monitoring-notification.iam.gserviceaccount.com`,
  where `PROJECT_NUMBER` is the monitoring project's. Grant that agent
  `roles/run.invoker` on the broker service only. IAM does not limit it to
  `/health`; the `POST` endpoints still require a valid GitHub OIDC token.
  Each check can start an instance, but the minimum stays `0`.
- **5xx alerting.** Create a log-based alert on the service's request logs for
  `httpRequest.status>=500`. It covers upstream failures (`502`) and internal
  errors (`500`), and errors Cloud Run answers itself.

### Publish the broker location

A caller passes the broker's location to `infra.yml`, `read-state` and
`github-token`, but must not be able to choose it: a broker decides which state repository and scope
signers a job uses. The workflow release therefore pins the SHA-256 of the
exact location value and refuses any other before requesting a token. This
also keeps the operator's cloud identifiers out of this public repository.

1. Fix the service URL first, because the digest covers it. Cloud Run's
   deterministic URL, `https://SERVICE-PROJECT_NUMBER.REGION.run.app`, is known
   before the first deployment and does not change with revisions.
2. Compose the value as one line of JSON. `workload_identity_provider` uses the
   numeric project number, not the project ID:
   ```json
   {"url":"https://BROKER_HOST","audience":"BROKER_AUDIENCE","workload_identity_provider":"projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/POOL/providers/PROVIDER","service_account":"INVOKER_SERVICE_ACCOUNT_EMAIL","nonce":"AT_LEAST_32_RANDOM_CHARACTERS"}
   ```
   `nonce` makes the digest useless for guessing the other fields.
3. Store it as the `INFRA_BROKER` variable of each tenant organization, or of
   each repository on a personal account. It is not a secret.
4. Add its digest to `TRUSTED_BROKERS` in
   [`broker_client.py`](../components/workflow/infra_workflow/broker_client.py)
   under the workflow ref that may use it, and to `TRUSTED_BROKERS` in the
   `github-token` action's
   [`lib.mjs`](../.github/actions/github-token/lib.mjs), and release:
   ```sh
   printf '%s' "$INFRA_BROKER" | sha256sum
   ```
   The action has no dependencies and cannot read the Python list, so it holds
   a copy; `just check` fails unless the two lists name the same digests.
   The digest covers the exact bytes, so a changed space or a trailing newline
   in the variable is a different value. Keep the previous digest listed while
   callers move to a new location.

`TRUSTED_BROKERS` is keyed by workflow ref: `refs/tags/v2-rc` lists the staging
broker and `refs/tags/v2` the production one. A managed job accepts only a
broker listed for the exact ref its workflow was called at, so a production
run cannot be pointed at the staging broker, nor a staging run at the
production one, and a ref that is not listed trusts none. `read-state` and
`github-token` run in a consumer's own job at any ref and accept every listed
broker. Until a digest
is committed under a ref, managed jobs at that ref fail at bootstrap.

### Staging

Prove a release on a staging broker before production trusts it.

- **A separate deployment.** The staging broker has its own service, location,
  audience, runtime and invoker accounts, lease bucket and KMS keys. Its
  `workflow_ref` is `...infra.yml@refs/tags/v2-rc`.
- **Test tenants only.** Its configuration lists only test tenants, each with
  its own state repository, Apps and age identities. It never holds a
  production tenant entry and its runtime account has no access to production
  KMS keys: a staging broker that could sign for or unwrap production keys
  would release them to any admitted `v2-rc` job. Whoever deploys one
  environment has no access to the other.
- **Protected tags.** `v2-rc` and `v2` are both covered by tag rulesets, as is
  the `broker-v*` namespace. Production provider and Tailscale trust stays
  bound to exactly `infra.yml@refs/tags/v2`, so a job called at `v2-rc` gets no
  production cloud credential whatever a broker releases.

With the staging digest committed under `refs/tags/v2-rc` and `v2-rc` pointing
at the candidate, run a test tenant's repository through it and confirm what
the tests cannot:

- a managed run completes, so GitHub's token carries `check_run_id` in a form
  the broker accepts;
- **Re-run all jobs** bootstraps again, so a re-run job gets a new
  `check_run_id`, and a deliberate second bootstrap of one job is answered
  `409`, which also confirms the bucket roles;
- a job that calls `read-state` directly from the test repository's own
  workflow gets its read token, so an ordinary job's token passes
  `/v1/state-reader`;
- a job that calls `github-token` for a test repository whose signed scope
  grants it checks that repository out, a job the scope does not name is
  answered `403 not_granted`, and the token no longer works after the job, so
  the token's `ref`, `event_name`, `workflow_ref` and `runner_environment` arrive
  in the form the grant is matched against and the `node24` post step revokes;
- for a tenant with an `odoo` issuer and a test repository with an `odoo` stack: the
  broker reaches Odoo over public HTTPS from Cloud Run, a pull request run and a
  push run each get a key for the signed user, so the token's `sha` and
  `base_ref` arrive in the form the broker reads, and Odoo refuses each key
  after its job. A runtime key the scope declares arrives in its export file, still
  works after the job and the next cron run, and is not minted again by the next
  push run. The apply publishes the stack's `.sops.json` journal on the
  `state` branch, and the next preview reports no changes;
- for a tenant with a `cloudflare` issuer that
  [opted in](bootstrap.md#issued-provider-logins) to both phases, and a test repository
  with an `opentofu` stack that uses the provider: a pull request run and a push run
  each get a token, which shows that Cloudflare repeats the address condition the
  broker sends, and that it **accepts every Read group in one token and every Read and
  Write group in the other**. If it refuses a set (the bootstrap fails with
  `cloudflare`), find the groups it does not accept with the minter token, and list the
  others in `permissions` before production opts in. **Then show that the condition is
  enforced:** let the test stack read something with its token from an address in
  `request_ip`, which must work, and from one outside it, which Cloudflare must
  refuse. For the second, set the tenant's `request_ip` to an address the runner
  does not have. Without this, a token is only known to say that it is
  restricted. In Cloudflare, also check that the preview's token has read groups
  only and that no `infra-workflows job` token is left after the run;
- whether Cloudflare answers **error `1001`** when the minter token creates a token
  with `Account API Tokens Write`. Ask its API directly, from the address the minter is
  limited to, and delete the token if one is created. The broker never issues that
  group either way; the error confirms that a tenant whose stacks manage
  `cloudflare_account_token` needs an apply login
  [made in the dashboard](bootstrap.md#cloudflare-job-tokens);
- for a root with an alias for [another test tenant](#logins-of-another-tenant): a run
  with the endorsement gets a token in that tenant's account and leaves none behind,
  one without it is answered `403 target_signature`, and the saved plan applies in
  `apply` with that job's own token.

Then commit the production digest under `refs/tags/v2` and move `v2`.

## Onboard a tenant or repository

- **Tenant:** create its Apps and state repository as in
  [operator setup](bootstrap.md), import the App keys, create its KMS key, add
  its entry to `BROKER_CONFIG`, add its owner ID to both the federation
  provider's attribute condition and the grant on the invoker account, and
  commit `config/keys.json` with the wrapped config identity.
- **Tenant that only lets others act on it:** an owner whose issuer serves
  [jobs of another tenant](#logins-of-another-tenant), and whose own
  repositories run nothing, needs less: an entry under its owner ID with
  `state_repository`, `state_app`, `kms_key` and `issuers`, and on `main` of that state
  repository `config/allowed_signers`. It needs no `config/settings.json`, no
  `config/keys.json`, no Org Provider App and no federation grant.
- **Repository:** the tenant administrator adds the repository's ID with a
  newly wrapped state identity under `repositories` in `config/keys.json`. This
  applies to the state repository itself when it carries its own `infra/`.
  Removing the entry removes the repository's access to `/v1/bootstrap` and
  `/v1/state-reader`. It does not withdraw a
  [grant](#tokens-for-another-repository) the repository declared or was
  given: those live in signed scopes and are withdrawn there.
- **A repository that grants tokens:** install the tenant's Org Provider App
  on it, with `Contents: Read` (the broker reads the scope with it) and every
  permission a grant releases, approved on the installation. The calling
  repository's organization must be a tenant of the same broker.

## Rotate keys

- **A repository's state identity:** wrap a new identity with the old one as
  `previous_age_key` and commit the entry. Wrap the same new identity once
  more without it and keep that ciphertext: an entry cannot be edited, only
  replaced. Jobs then decrypt with either and
  encrypt only to the new one. The next `apply` of that repository republishes
  its state, and its exports that use the default recipients, for the new
  recipient. For a [runtime key](usage.md#runtime-keys) among those it mints a new
  one. Then commit the kept ciphertext, the entry without
  `previous_age_key`. Let
  running workflow runs finish first: a saved plan is encrypted with a key
  derived from the current identity.
- **The config identity:** with an identity that can already decrypt (normally
  the off-host recovery identity), add the new recipient to `.sops.yaml`,
  remove the old one, and for each `config/*.sops.json` run `sops updatekeys`
  and `sops rotate --in-place`. Commit those files and the newly wrapped
  `config` entry of `config/keys.json` together, then rotate the credentials
  the files contain if the old identity is no longer trusted.
- **An issuer's secret:** change it at the target, [wrap](#wrap-an-issuers-secret)
  the new one, replace `secret` in `BROKER_CONFIG` and redeploy. In between,
  jobs with a stack of that issuer fail at bootstrap, and a running job's
  credentials are left to their expiry.
- **A GitHub App key:** generate a new private key for the App, import it as a
  new KMS key version, point `kms_key_version` at it, redeploy, then delete the
  old key at GitHub and destroy the old KMS key version.

## Break-glass recovery

A tenant that sets `recovery_recipient` can recover its data without the
broker. The setting is optional in `config/settings.json`, so check it before
relying on this section: a tenant without it depends on Cloud KMS and on each
project's own identity, and a self-managed state repository that passes no
`project-age-recipient` then has no other identity at all.

- **The broker is unavailable.** Managed jobs fail at bootstrap, and
  `read-state` and `github-token` fail; nothing is applied. Redeploy with the operator's Google Cloud access
  from this repository and the retained `BROKER_CONFIG`. The state repository,
  its administrator access and its `config/` do not depend on the broker.
- **Read tenant data without the broker or KMS.** `recovery_recipient` in
  `config/settings.json` makes every state snapshot published from then on
  readable by that off-host identity, which neither the broker nor KMS ever
  holds. Config files are encrypted by the administrator, not the workflow, so
  what counts is the recipient list inside each file: list the recovery
  recipient in `.sops.yaml` so new files include it, and run
  `sops updatekeys` on each `config/*.sops.json` that existed before it was
  listed. With
  administrator access to the state repository and the recovery identity,
  `sops decrypt` reads a config file, and the state codec reads a snapshot:
  ```sh
  git -C STATE_REPOSITORY_CLONE fetch origin state
  git -C STATE_REPOSITORY_CLONE show origin/state:state/SNAPSHOT.enc.tfstate > snapshot.enc.tfstate
  umask 077
  PYTHONPATH=INFRA_WORKFLOWS_CHECKOUT/components/workflow RECOVERY_IDENTITY_FILE=recovery.agekey \
    uv run --with PyYAML==6.0.3 --with simplejson==3.20.2 python -c '
  import os, pathlib, shutil, sys
  from infra_workflow import state_codec
  identity = pathlib.Path(os.environ["RECOVERY_IDENTITY_FILE"]).read_text()
  snapshot = pathlib.Path(sys.argv[1]).read_bytes()
  sys.stdout.buffer.write(state_codec.decrypt_state(shutil.which("sops"), snapshot, identity))
  ' snapshot.enc.tfstate > terraform.tfstate
  ```
  Set `recovery_recipient` before moving a tenant to the broker, and confirm
  it is listed among the recipients of each snapshot and config file before
  retiring any older key.
- **A KMS key is lost.** Cloud KMS destroys a key version only after its
  scheduled-destruction period, during which it can be restored. After a real
  loss: for an App, generate and import a new private key; for the config
  identity, follow [rotate keys](#rotate-keys) with the recovery identity; for a
  state identity, wrap a new one as in the
  [key registry](#tenant-key-registry), without `previous_age_key`, and
  [re-encrypt the snapshot](#re-encrypt-a-state-snapshot) for it.

### Re-encrypt a state snapshot

Jobs move a snapshot to a new state identity themselves while the old one is
still available ([rotate keys](#rotate-keys)). When it is not, an administrator
holding another identity that decrypts the snapshot, normally the recovery
identity, does it offline. Let running workflow runs finish, fetch the current
snapshot as above and hold the new state identity in `NEW_IDENTITY`. Then, in
Bash with `age`, `sops` and `uv` on `PATH` (the command itself uses no network;
`uv` downloads the three Python packages unless they are cached):

```sh
PYTHONPATH=INFRA_WORKFLOWS_CHECKOUT/components/workflow \
  uv run --with PyYAML==6.0.3 --with simplejson==3.20.2 --with cryptography==46.0.5 \
  python -m infra_workflow.reencrypt snapshot.enc.tfstate \
  --identity recovery.agekey \
  --recipient "$(age-keygen -y <(printf '%s\n' "$NEW_IDENTITY"))" \
  --recipient RECOVERY_RECIPIENT \
  --recipient PROJECT_AGE_RECIPIENT \
  --verify-identity <(printf '%s\n' "$NEW_IDENTITY") \
  --output reencrypted.enc.tfstate
```

The same command takes a stack's `.sops.json` snapshot, such as the
[recovery journal](adapters.md#the-recovery-journal) of an `odoo` stack.


- **Recipients:** give one to three, the same ones the workflow uses: the new
  state recipient, `recovery_recipient` when the tenant sets it, and the
  project's `project-age-recipient` when it passes one. The result is encrypted
  to exactly these; nothing carries over from the old snapshot.
- **Result:** the same format, with the same values of an `.enc.tfstate` encrypted
  and a `.sops.json` encrypted whole.
  `--verify-identity` is optional and makes the command decrypt the result with
  that identity and compare it before writing. The output file has mode `0600`
  and is replaced only on success. Decrypted state is neither printed nor
  written to disk.
- **Publish it:** on top of the `state` commit the snapshot was read from,
  commit the file at the snapshot's existing path (each
  [stack that keeps state](machine-custody.md#state-encryption) has its own) and push without force, with
  administrator access. If the push is rejected, the branch has moved: fetch
  the snapshot and re-encrypt again, so that newer state is not overwritten.
  Commit the new registry entry on `main`, then start a new run: plans made
  from the old snapshot are refused. The next `apply` re-encrypts exports that
  use the default recipients, and mints a new key for a
  [runtime key](usage.md#runtime-keys) among them.
- **Old commits** on the `state` branch stay readable by the old identity. If it
  may be exposed, also rotate the credentials the state contains.
