# Releases and migration

## Unreleased — an endorsement alone opens another tenant's Cloudflare account

This changes the broker alone: it takes effect when the operator deploys the next
`broker-v*` release, and callers and `v2` change nothing.

- **Logins of another tenant:** a repository whose scope another tenant
  [endorsed](broker.md#logins-of-another-tenant) gets a token in that tenant's account
  in `preview` and in `apply`, whatever that tenant's `issued_logins` says. The
  tenant can so keep `"apply": []`, and with it a shared login that manages
  `cloudflare_account_token` resources, for its own repositories. The endorsement and
  the tenant's `issuers.cloudflare` at the broker are both still required.
- **A tenant's own repositories** get an issued login only in the phases
  `issued_logins` lists, as before.

**Before the operator deploys it,** each tenant with `issuers.cloudflare` reviews the
endorsements it has signed. Each one then opens the account for writing in `apply`, also
where the missing `apply` opt-in refused that until now, and removing a phase from
`issued_logins` no longer closes the account to other tenants. To withdraw an
endorsement, remove its signer from `config/allowed_signers`; to close the account to
every other tenant, have the operator remove the issuer.

## v2.5.0 and broker-v0.6.0 (2027-01-02) — closed scope (schema 4) and tenant-wide issued Cloudflare logins

A repository with a signed scope of schemas 1 to 3 changes nothing, with two
exceptions to look for before `v2` moves:

- a stack with `cloudflare` or `tenant` in the scope: both fields are gone;
- an OpenTofu root with a variable of its own named `cloudflare_api_token_` and a
  number: that name [now means another tenant's login](usage.md#another-tenants-cloudflare-account).
  Rename it, also in `project-inputs`.

A tenant whose `config/settings.json` repeats a name in one object fails every job until
it is corrected; the broker refuses such a file already. Schema 4, `issued_logins`, and
`job_user` require `broker-v0.6.0` and this `v2` release; follow
[the order](#move-to-schema-4).

- **Schema 4:** the frontmatter of `infra/scope.md` is
  [closed](intent.md#the-signed-scope-is-closed) to the fields the core owns. It has no
  `environment`, `infrastructure_path`, `reviewer`, `reviewers`, and no `odoo_user` or
  `runtime_keys` on a stack. Schemas 1 to 3 are accepted as before; a later release drops
  them.
- **Removed from every schema:** `cloudflare` and `tenant` on a stack, which `v2.4.0`
  and `broker-v0.5.0` introduced. A scope that has either is refused as a whole.
- **Issued Cloudflare logins for the whole tenant:** a tenant
  [opts in by phase](bootstrap.md#issued-provider-logins) with `issued_logins` in
  `config/settings.json`. Each job then gets one token for the account and all its zones,
  read-only in `plans-preview`, and the shared login for that phase is ignored. Consumers
  declare nothing.
- **Several tenants in one root:** a provider alias fed by the variable
  `cloudflare_api_token_<owner_id>` acts on
  [another tenant's account](usage.md#another-tenants-cloudflare-account), once that
  tenant has opted in and endorsed the scope. The endorsement in
  `infra/scope.md.<owner_id>.sig` is now always required and signs that owner ID
  too: a signature of the plain scope no longer counts.
- **Provider configuration in reviews:** the scope gate sees `provider_config_key`, such
  as `cloudflare.partner`, on each planned change of an `opentofu` stack.
- **Odoo user of the tenant:** `issuers.odoo.job_user` in the broker's configuration says
  whom `odoo` stacks run as. **Once set, it wins over the `odoo_user` in every scope of
  the tenant**, so [check them first](broker.md#configuration).

### Move to schema 4

1. **The operator deploys `broker-v0.6.0`** to staging, confirms there
   [what the tests cannot](broker.md#staging), and deploys it to production. It serves
   the earlier `v2` release too, except for stacks with `cloudflare` or `tenant`.
2. **`v2` moves to this release,** and callers on `@v1` or `@stable` move to `@v2`.
3. **The operator sets `job_user`** for each tenant with `odoo` stacks, while the tenant
   has no run in progress, after
   [checking the users its scopes name](broker.md#configuration).
4. **Each repository** [moves its scope](usage.md#move-a-scope-to-schema-4) and signs it
   again, when convenient. A scope with a `reviewer` of its own takes the tenant's
   from the merge on. One with `runtime_keys` stays on schema 3 for now.

### Switch a tenant to issued Cloudflare logins

After steps 1 and 2 above, the tenant administrator follows
[Cloudflare job tokens](bootstrap.md#cloudflare-job-tokens): first `preview`, then
`apply`. To go back, remove the phase from `issued_logins`, which needs the shared login
to be still in the provider file.

## v2.4.0 and broker-v0.5.0 (2027-01-01) — issued Cloudflare tokens, tenant-wide login validation, and reviewer HTTP 500 fallback

No caller changes anything, and a tenant that does not opt in to issued
Cloudflare tokens keeps its current Cloudflare login. A tenant whose shared
login is locked to one repository must change it before `v2` moves to this
release. Cloudflare token issuance requires `broker-v0.5.0` and this `v2`
release; follow [the rollout order](#switch-a-tenant-to-issued-cloudflare-tokens).

- **Issued Cloudflare tokens:** an `opentofu` stack can
  declare its Cloudflare permissions in the field `cloudflare` of the signed scope,
  which [`v2.5.0`](#v250-and-broker-v060-2027-01-02--closed-scope-schema-4-and-tenant-wide-issued-cloudflare-logins)
  removes. Each job then gets an API token with just those, which
  expires within the hour, works only from the tenant's addresses and is deleted
  when the job ends. It replaces the static `cloudflare/cloudflare` login for that
  stack.
- **Stacks of another tenant:** such a stack can name another tenant of the same
  broker in `tenant`, a field `v2.5.0` removes too, when a signer of that tenant signed the scope too.
- **New tenant setting:** [`request_ip`](bootstrap.md#runner-addresses) in
  `config/settings.json`, required to issue Cloudflare tokens and otherwise unused.
- **Broker (`broker-v0.5.0`):** new optional [`issuers.cloudflare`](broker.md#configuration)
  settings. `/v1/revoke` now reads one more object from the lease bucket in every
  job that has an issued login, `odoo` stacks included. The roles the
  [deployment](broker.md#deploy) lists already allow it.
- **Shared logins that name one repository are refused:** a provider profile, or
  `tailscale.audience` in `config/settings.json`, that
  [names one repository](bootstrap.md#a-login-names-no-single-repository) — the
  GitHub OIDC subject `repo:OWNER/REPO`, or `https://github.com/OWNER/REPO` as an
  audience — is refused (the state repository and the workflow repository stay
  allowed). Every job whose stacks select that profile, and every job that joins
  the tailnet with that audience, fails. Before `v2` moves, the tenant
  administrator checks both provider files and `tailscale.audience` for those
  two forms and gives each login an audience or subject that the whole tenant
  shares. An apply login is first exercised by a push to the admitted branch, so
  a PR run does not show that it is clean.
- **Reviewer fallback on HTTP 500 and diagnostics:** an HTTP `500` from a
  reviewer's provider now counts as a temporary outage, so an
  [ordered list](usage.md) advances to its next reviewer. A reviewer error that
  stops a gate names its class, such as `HTTP 401` or
  `transport/connection error`, and never the provider's response.
- **Ownership and tenant-wide credential docs:** clarified
  [what the tenant side owns versus each consumer](intent.md) and documented
  tenant-wide [provider logins and first-login bootstrap](bootstrap.md#4-provider-logins-and-oidc).

### Switch a tenant to issued Cloudflare tokens

Both the broker and the workflow refuse a whole scope that holds a field they do
not know, and the workflow a setting it does not know. Follow this order:

1. **The operator deploys `broker-v0.5.0`** to staging and confirms there
   [what the tests cannot](broker.md#staging): that Cloudflare accepts the address
   condition and refuses a token from any other address. Then the operator deploys it
   to production. To restrict the minter token to the broker, first
   [give the broker a fixed address](broker.md#give-the-broker-a-fixed-address).
2. **`v2` moves to this release.** An earlier release fails every job of a tenant
   that sets `request_ip`, and the runs of a repository whose scope declares
   `cloudflare` or `tenant`. Callers on `@v1` or `@stable` move to `@v2` first.
3. **The tenant administrator** adds
   [`request_ip`](bootstrap.md#runner-addresses) and has the operator add the
   [minter token](bootstrap.md#cloudflare-job-tokens).
4. **Each consumer** adds `cloudflare` to its stacks and signs the scope. The other
   tenant signs too for a stack that names one.
5. **When no stack uses it any more,** the tenant administrator removes
   `cloudflare/cloudflare` from both provider files and deletes the static tokens.

## v2.3.0 and broker-v0.4.0 — opt-in read-only `actions` for the GitHub provider

No caller changes anything, and a tenant that does not opt in keeps the same
GitHub provider token.

- **Environments of private repositories:** GitHub requires `actions: read` to
  read a `github_repository_environment` of a private repository, so previews
  after the first apply failed with `403 Resource not accessible by
  integration`. A tenant can now list `"actions"` in
  [`github_provider.permissions`](bootstrap.md#github-provider-optional-permissions).
  The token then carries `actions: read` in `plans-preview` and in `apply`,
  never `write`.
- **Broker validation:** the broker refuses a malformed `github_provider` block,
  or an unknown or duplicate permission in it, with `settings`. It used to
  ignore unknown and duplicate names. The workflow already refused all of these,
  so no working tenant is affected.

### Opt in to `actions`

Follow this order. The setting applies to every consumer in the tenant that uses
`integrations/github`:

1. **The operator deploys `broker-v0.4.0`.** An older broker ignores `"actions"`,
   so the refresh keeps failing with `403`.
2. **`v2` moves to this release, and every caller in the tenant uses it**,
   self-managed state repositories included. An earlier release refuses the
   value and fails every job of its callers. No `v1` release accepts it, so
   callers on `@v1` or `@stable` move to `@v2` first.
3. **The tenant administrator gives the Org Provider App** `Actions: Read`, not
   `Read & Write`, and approves the change on the installation. Without it,
   GitHub refuses the token and every job that asks for one fails at bootstrap
   with `app_permission`.
4. **The tenant administrator adds `"actions"`** to
   `github_provider.permissions` in `config/settings.json`.

## broker-v0.3.1 — refusals of `github-token` say why

A broker image only: the operator deploys it, `v2` does not move and no caller
changes anything.

- **Named refusals:** `/v1/github-token` answers `403` with the category of the
  refusal instead of `denied`, so the
  [`github-token`](usage.md#access-to-another-repository) action's error says
  what to fix, such as `installation`, `app_permission`, `signature` or
  `not_granted`. What is refused is unchanged. A job that holds no grant can now
  tell [which fact about the target](broker.md#refusals-and-token-lifetime)
  refused it.
- **Renamed categories:** a missing App permission is `app_permission`, no longer
  `installation`, and an invalid `grants` field is `invalid_grants`, no longer
  `grants`, on every endpoint.
- **Log field:** the service log no longer has `reason`; `error` holds the
  category. Change any log filter or alert that reads `reason` or
  `error = denied`.

## v2.2.0 — `workflows: write` grants, kept Ansible collections, hardened review gates

No caller changes anything. A tenant that set `tailscale.audience` to one of the
broker's own audiences must change it first; see the Tailscale audience entry.
Before a repository signs a grant with `workflows: write`, follow
[the rollout order](#grants-that-release-workflows-write).

- **Ansible collections:** previews and applies of an `ansible.microsoft.ad`
  stack keep the pinned Ansible collections in a workflow artifact of the
  consumer repository, `infra-ansible-collections`, and no longer need Ansible
  Galaxy on every run.
  [Each archive is checked against its pinned hash](adapters.md#where-the-collections-come-from)
  before use. The first run after the upgrade still downloads them. A download
  is retried, then falls back from Galaxy to the mirror `dl.alai.sh` under the
  same check; if both fail, the error names the collection, the hosts and their
  HTTP status.
- **Odoo recovery journals:** `scope-gate` no longer has a reason to escalate an
  `odoo` stack only because it has no
  [recovery journal](adapters.md#the-recovery-journal) yet while its preview
  changes no record. Its prompt now says that the journal is not an inventory of
  the managed records, so this is expected when they already match the source.
  Other adapters and incomplete or failed previews are judged as before.
- **Refused Odoo records:** the [`odoo`](adapters.md#the-odoo-adapter) adapter
  runs `@godoo-dev/stateman` 0.5.1. A new record that Odoo plainly refuses no
  longer [blocks the stack](adapters.md#preview-and-apply): correct the
  definition and run again. An entry that an earlier release left for such a
  record still needs [one repair](bootstrap.md#repair-an-odoo-recovery-journal).
- **Changed Odoo users:** changing a stack's `odoo_user` no longer requires the
  tenant administrator to retire its recovery journal. Existing journals keep
  working.
- **Tailscale audience:** a job that joins the tailnet now fails when
  `tailscale.audience` in `config/settings.json` is the broker's audience or the
  workload identity audience used to reach the broker, as a
  [provider login](bootstrap.md#4-provider-logins-and-oidc) with one already does. A tenant
  that set such a value gives its Tailscale identity
  [another audience](bootstrap.md#tailscale-connectivity) before `v2` moves to
  this release. No other tenant changes anything.
- **Reviewer CLIs:** the gates install Claude Code and Codex from committed
  lockfiles that pin every package by hash, and no package runs an install
  script. The versions stay the same.

### Grants that release `workflows: write`

A [grant](usage.md#grants-to-other-repositories) can now release
`workflows: write`, which GitHub requires, with `contents: write`, to push
changes to `.github/workflows/*`. `workflows: read` is refused, because GitHub
has no such level. As for every `write`, it is never released to a
`pull_request` or `pull_request_target` run or to a `refs/pull/*` ref.

Both the broker and the workflow refuse a whole scope that holds a permission
they do not know, so **both must ship before any repository signs
`workflows: write`**:

1. **The operator deploys a broker image that accepts it** (`broker-v0.3.0` or
   later). With an older broker, a scope that contains it loses every grant in
   it, and bootstrap of a repository with an `odoo` stack fails.
2. **`v2` moves to this release.** An earlier release fails the runs of a
   repository whose scope contains it.
3. **The tenant administrator gives the Org Provider App**
   `Workflows: Read & Write` and `Contents: Read & Write`, and approves the
   change on the installation that covers the target repository.
4. **The target repository signs and merges** a scope whose grant lists
   `workflows: write`. The calling job then requests it from the
   [`github-token`](usage.md#access-to-another-repository) action.

## v2.1.1 — review gates join the tailnet

With `tailscale: true` or `tailscale-exit-node: true`, `trust-gate` and
`scope-gate` now join the tailnet too, so a run on GitHub-hosted runners can use
a reviewer endpoint that only the tailnet reaches. The gates never route through
the exit node. Callers that pass neither input see no change, and no caller
changes its workflow.

**Action needed before `v2` moves to this release**, an exception to the
non-breaking rule under [Versioning and tags](#versioning-and-tags): a tenant
with a caller that joins must let its Tailscale identity admit the gates. They
have no environment, so an identity bound to the `machines-planner` and
`machines-executor` subjects refuses them, and every run of such a caller stops
in `trust-gate`. The tenant administrator:

1. Creates a new identity with the same tags and the subject and claim rules of
   [the federated identity](bootstrap.md#the-federated-identity). An existing
   identity's subject cannot be edited. One that already has all of them needs
   no replacement.
2. Checks that the services those tags reach are fit for the gates, which join
   before the source is reviewed.
3. While no run is in progress, sets `tailscale.oauth_client_id` in
   `config/settings.json` to the new client ID. If the file sets `audience`,
   updates it to the new identity's, or removes it to use the default.
4. Deletes the old identity after a run has succeeded with the new one. The new
   identity also admits the jobs of the previous release, so steps 1 to 4 do not
   wait for this one.

The joining jobs no longer keep the Tailscale binaries in the Actions cache.
The cached copy was run as root without a checksum, and a branch of the consumer
repository could write it. Each joining job now downloads the binaries and
verifies their checksum.

Before `v2` moves to this release, maintainers confirm on `v2-rc`, with a test
tenant, that both gates join on a pull request and on a push.

## v2.1.0 — several stacks per repository

A signed scope now declares the [stacks](usage.md#stacks) a run executes, and
the workflow runs them one after another in the existing jobs. OpenTofu is the
first [adapter](adapters.md) behind a common contract. **This release breaks
every `v2` caller until its scope declares `stacks`**, an exception to the rule
under [Versioning and tags](#versioning-and-tags); there is no fallback.

Order of the rollout:

1. **The operator deploys a broker image that accepts `stacks`** (`broker-v0.2.0`
   or later). An older broker refuses the whole scope, and with it every
   [grant](usage.md#grants-to-other-repositories) in it. The new broker still
   accepts scopes without `stacks`, so existing grants keep working.
2. **`v2` moves to this release.** From then on a run of a scope without
   `stacks` fails in the trust gate and applies nothing. An earlier release
   refuses a scope with `stacks`, so a scope cannot be prepared on the branch
   before this step.
3. **Each consumer opens one PR** that adds `stacks`, has the scope signed again
   and, if it uses them, reshapes its project inputs. The PR's own run passes:
   only the submitted scope needs `stacks`, not the one on the admitted branch.

What a consumer changes:

- **`infra/scope.md`:** for a repository with one root at `infra/`, add exactly
  this. The ID `default` keeps the existing state file; with another ID the run
  stops instead of planning everything anew.
  ```yaml
  stacks:
    - id: default
      adapter: opentofu
      path: infra
  ```
- **`project-inputs`:** the secret is now an object per stack ID. Change
  `{"name": "value"}` to `{"default": {"name": "value"}}`. To keep the old
  value for runs still on `v1`, store the new one under another secret name and
  pass that in the same PR.
- **`infra/verify.py`:** with one stack it still receives that stack's logins;
  with several it receives none. Evidence that contains a project input is now
  refused. In its input file, `specification` lists each stack's `adapter`,
  `path` and `providers`, and `preview` has `state_blobs` instead of
  `state_blob` and no top-level `plan_sha256`.
- **Committed `terraform.tfstate*`, `.terraform/` or `*.tfplan`** in a stack
  directory is refused.

**Active Directory.** The new
[`ansible.microsoft.ad`](adapters.md#the-ansiblemicrosoftad-adapter) adapter
runs a reviewed Ansible playbook against on-premises Active Directory. It is
optional, and stacks of other adapters install nothing for it. To use it, the
tenant administrator adds a read-only and a write
[login](bootstrap.md#active-directory-logins), and the consumer adds the stack
to its signed scope. Its preview is
[advisory](adapters.md#the-preview-is-advisory): there is no saved plan, and
apply runs the approved playbook again. Kerberos is not supported. Before `v2`
moves to this release, maintainers confirm on `v2-rc`, against a test
organizational unit, that the preview account cannot write and that the apply
account can write only there.

**Odoo.** The new [`odoo`](adapters.md#the-odoo-adapter) adapter applies
declared Odoo 18 records with `@godoo-dev/stateman`, as the user the stack names
and with a key the broker issues for each job.
It is optional, and stacks of other adapters install nothing for it. The tenant
administrator sets up [Odoo job keys](bootstrap.md#odoo-job-keys) first. Its
recovery journal is a new kind of file on the `state` branch,
`state/<repository-id>/<stack-id>.sops.json`, which
[`infra_workflow.reencrypt`](broker.md#re-encrypt-a-state-snapshot) now takes as
well. A failed creation [blocks the stack](adapters.md#preview-and-apply) under its
XML ID. Before `v2`
moves to this release, maintainers confirm on `v2-rc`, against a staging Odoo,
that preview and apply work with their issued keys, that Odoo refuses those keys
afterwards and that the journal is published.

What a tenant administrator checks: a provider profile may no longer set a
variable that starts with `NODE_`, `NPM_` or `ANSIBLE_`.

**Issued logins.** The broker can [issue a login](broker.md#issued-credentials)
for one stack and job and revoke it when the job ends. Odoo is the first target:
an `odoo` stack names a user ID in `odoo_user`.
Callers, tenants and scopes without an `odoo` stack change nothing. No release
could run an `odoo` stack, but a broker accepted a scope that listed one without
`odoo_user`. The new broker refuses that scope and its grants, and the old one
refuses the field, so remove such a stack and sign the scope again before the
broker is deployed.

For a tenant that will use an `odoo` stack, the order is: deploy the broker
(`broker-v0.2.0` accepts `odoo_user`; an older one refuses the whole scope and
its grants), set up [Odoo job keys](bootstrap.md#odoo-job-keys), and only then
sign a scope with the stack and its `odoo_user`.

**Runtime keys.** An `odoo` stack can declare
[`runtime_keys`](usage.md#runtime-keys): Odoo API keys without an expiry date for
the project's application, which `apply` delivers through `exports`. Scopes that
declare none change nothing. Before anyone signs a scope with them, the operator
deploys the broker (`broker-v0.2.0` has the new `/v1/runtime-keys`; an older one
refuses the whole scope and its grants), and a tenant that already deployed
`job-keys.mjs` from a candidate replaces it with this release's
([maintenance](bootstrap.md#odoo-job-keys)): the earlier action refuses to mint
such a key, which fails the apply with `HTTP 502: odoo` before any stack runs.
Before `v2` moves to this release, maintainers confirm on `v2-rc`, against a
staging Odoo, that a runtime key is delivered, still works after the job's cleanup
and the next cron run, and is not minted again by the next run.

`read-state` takes an optional `stack`, and `age-key` is optional for a job that
needs only `commit` or `blob`. Finish running applies before `v2` moves: a saved
plan of one release cannot be applied by the other. State files, exports and
recipients are unchanged.

## v2.0.1 — superseded previews stop quietly

A push to a PR while its older preview was still running could make that preview
fail as untrusted before the newer run cancelled it, which raised a failure
diagnostic. A preview job that finds the PR's head moved now stops the run
without a report or a failure diagnostic. The old commit's run still fails, and no
later job of it runs. Every other refusal is unchanged. Callers change nothing;
see [gates, apply and report](usage.md#gates-apply-and-report).

## v2.0.0 — brokered credentials

`v2` removes the static bootstrap credential and the GitHub App private keys a
tenant used to store for the workflow. A tenant's shared provider logins and
reviewer credentials stay in its encrypted `config/`, and its age identities
stay long-lived, now wrapped by Cloud KMS. Jobs obtain short-lived credentials from the operator's
[token broker](broker.md) with their GitHub OIDC identity. This is a breaking
release: callers change their workflow, and the tenant administrator and the
broker operator prepare the tenant first.

- A tenant administrator follows [migrate a tenant](#migrate-a-tenant).
- A consumer repository follows
  [migrate a consumer repository](#migrate-a-consumer-repository), once its
  administrator says the tenant is ready.

`v1` keeps working for callers that have not moved, on `@v1` and `@stable`.

### What changes for callers

- `infra.yml` no longer takes `secrets.bootstrap`. Pass
  `with: broker: ${{ vars.INFRA_BROKER }}` and call it as
  `infra.yml@v2`. The broker accepts no other ref: `@stable`, exact version
  tags, branches and commit SHAs are refused for managed jobs. `@stable` stays
  on the `v1` line.
- `read-state@v2` takes `broker` and no longer takes `app-client-id`,
  `app-private-key` or `state-repository`; the broker selects the state
  repository. Every job that calls it needs `id-token: write`.
- The calling `infra` job keeps `id-token: write`; all managed jobs except
  `report` now use it.
- Managed jobs are refused on self-hosted runners unless the operator enables
  them for the tenant; see [custom runners](bootstrap.md#5-optional-custom-runners).
- `report` now runs on the caller's `runs-on` like every other job, instead of
  always on GitHub-hosted `ubuntu-24.04`. A caller with a self-hosted
  `runs-on` no longer needs a hosted runner for the run to finish; its runners
  now also receive the `report` job's workflow token (`pull-requests: write`).
  The broker's self-hosted opt-in does not cover this job, which never calls
  the broker: `report` runs on the selected runners even when the broker
  refuses the others. A caller must trust the runners it selects with pull
  request writes and with the report itself. Callers on the default runner see
  no change.
- A single `reviewer` now runs through the pinned CLI in a filtered child
  process instead of a reviewer action. Its decision record has the same shape
  as an ordered review's. The custom-endpoint Codex path no longer retries
  transient connection errors by itself; use
  [ordered reviewers](bootstrap.md#ordered-reviewers) for fallback.
- A gate installs an adapter's pinned CLI the first time a reviewer that uses
  it runs, instead of installing every CLI before the first review. The CLI of
  a fallback adapter that is never reached is never installed.
- A run in progress while the state repository's `main` changes stops and
  needs **Re-run all jobs**.
- A newer infrastructure call for a PR cancels that PR's preview in progress
  instead of waiting for it, and the cancelled preview posts no report.
  Previews of different PRs no longer wait for each other. Runs that can apply
  still queue one at a time, and `infra.yml` never cancels them. Callers change
  nothing; see [gates, apply and report](usage.md#gates-apply-and-report) for
  callers that set their own `concurrency`.
- A signed scope may have at most 6144 bytes of prose after its frontmatter,
  and the scope gate reads that prose as limits instead of an inventory. `v1`
  accepts longer scopes; the `v2` trust gate refuses them. A consumer over the
  limit shortens its scope as
  [Write and sign the scope](../CONSUMERS.md#3-write-and-sign-the-scope)
  describes, has it signed and merges it before moving to `v2`. The same
  section requires an opening "Editing this file" section in every scope. Add
  it the next time the scope is signed; no check looks for it.
- `tailscale` defaults to `false`, as it has since
  [`v1.7.1`](#v171--explicit-tailscale-opt-in). A caller that moves to `v2`
  from an earlier release and relied on the automatic join must pass
  `tailscale: true`.

### New in `v2`

**Tokens for another repository.** A repository can let named
jobs of other repositories, in any organization the broker serves, obtain a
short-lived least-privilege token for it, with no personal access token,
deploy key or additional GitHub App.

- The repository that is accessed adds
  [`grants`](usage.md#grants-to-other-repositories) to its signed
  `infra/scope.md`. A workflow release from before `grants` existed (every
  `v1` release) refuses a scope that contains the field, so add it only to
  repositories whose callers are on `v2`.
- The calling job uses the new
  [`github-token`](usage.md#access-to-another-repository) action with
  `id-token: write`.
- The tenant administrator installs the Org Provider App on each repository
  that declares grants and gives it `Contents: Read` plus every permission a
  grant releases. A tenant that had no Org Provider App creates one and gives
  the operator its key, as for the State App.
- The operator deploys a broker image that serves `/v1/github-token`, and
  lists each broker location's digest in the action as well as in the
  workflow; see [publish the broker location](broker.md#publish-the-broker-location).
- Grants release `contents` and `packages` at `read` or `write`. Whether an
  installation token works against the container registry across
  organizations is untested; do not rely on `packages` for that yet.

**Offline re-encryption of a state snapshot.** When a repository's state
identity is lost, an administrator holding another identity that decrypts the
snapshot, normally the recovery identity, moves it to new recipients with
`python -m infra_workflow.reencrypt`, without the broker or Cloud KMS. See
[re-encrypt a state snapshot](broker.md#re-encrypt-a-state-snapshot).

**Broker health check.** The broker answers `GET /health` for post-deploy
checks and uptime monitoring; see [health check](broker.md#health-check).

### What does not change

The scope signature and frontmatter fields apart from `grants`, the
`.enc.tfstate` format, exports, `project-age-recipient` and each project's own
`INFRA_STATE_AGE_KEY`, the tenant's `tailscale` settings, and the tenant's
off-host `recovery_recipient`.

Saved plans are still encrypted, with a key derived the same way: from the
state identity the job holds, then per run from the repository ID, the run ID
and the source commit. Three details differ from `v1`, and none needs action
beyond finishing `v1` runs first
([migrate a tenant](#migrate-a-tenant), step 5):

- The state identity is the repository's own, no longer the tenant's shared
  `state_age_key`, so one repository's jobs cannot derive a sibling's plan
  keys.
- OpenTofu stretches that key with 200,000 PBKDF2 iterations, the fewest it
  accepts, instead of its default. The key is already a derived 256-bit key,
  so the extra stretching cost run time and added no protection.
- Only the OpenTofu commands that write or read the saved plan receive the
  key.

### Migrate a tenant

**What the administrator needs first.** GitHub never returns a secret's value,
so `INFRA_BOOTSTRAP` itself is not a source of the old keys.

- *An identity that decrypts the existing `config/*.sops.json`*: the off-host
  recovery identity, or a copy of `state_age_key` kept when the tenant was set
  up. With neither, recreate each config file from the original secret values.
- *The existing `state_age_key`, once*, so jobs can still read existing state
  while it moves to new identities. With a kept copy, wrap it as described
  below. Without one, wrap it straight from the secret: run a one-off job that
  reads `secrets.INFRA_BOOTSTRAP`, authenticates to Google Cloud with a role
  that can only encrypt with the tenant's KMS key, builds each registry
  plaintext with `jq` and pipes it into `gcloud kms encrypt`, and prints only
  the ciphertexts. The job must run in a repository that can read the secret:
  any repository the organization secret is visible to, or, where each
  repository holds its own `INFRA_BOOTSTRAP` (a personal account), each of
  those repositories for its own entry. Delete that workflow afterwards.
- With no copy and the secret already deleted, existing state is readable only
  by the recovery identity and each project's own identity; see
  [break-glass recovery](broker.md#break-glass-recovery). With none of those
  either, that state cannot be recovered.

Migrate in this order. `v1` callers keep working until they are moved in
step 5.

1. Replace any cloud or Tailscale trust rule that matches the managed
   workflow by wildcard (`refs/tags/v*`) with the exact refs in use today
   (`@refs/tags/v1`, `@refs/tags/stable` or an exact version tag a caller
   pins) plus `@refs/tags/v2`. A wildcard
   also matches `v2-rc`, which only a staging broker with test tenants may
   serve. Then set `recovery_recipient` in `config/settings.json` if the tenant has none,
   add it to `.sops.yaml` and run `sops updatekeys` on every
   `config/*.sops.json`; each consumer's next apply adds it to its state. It is
   the tenant's way to read its data without the broker.
2. The operator [deploys the broker](broker.md#deploy). For the existing
   State App, and for the App from `config/github-provider.sops.json` (the Org
   Provider App) when the tenant has one, generate an **additional** private key in the App's settings
   and have the operator import that one into Cloud KMS. The keys `v1` uses
   stay valid, so `v1` callers are not affected. The operator registers the
   tenant and publishes the `INFRA_BROKER` value. Set it as an organization
   variable, or on a personal account as a repository variable of each
   consumer repository.
3. Generate a **new** config identity. Add its recipient to `.sops.yaml` next
   to the existing recipients and run `sops updatekeys` on every
   `config/*.sops.json`. Do not reuse a state identity as the config identity:
   every job, gates and diagnostics included, receives the config identity.
4. Commit `config/keys.json` on the state repository's `main`
   ([key registry](broker.md#tenant-key-registry)):
   - `config`: the new config identity.
   - `repositories.<id>` for every consumer, and for the state repository if it
     manages itself: a **new** identity per repository, with the identity its
     state is encrypted to today as `previous_age_key`. That is the tenant's
     shared `state_age_key`, or on a personal account that already used a
     per-repository `state_age_key`, that repository's own.

   Wrap each repository's new identity twice while it is at hand: once with
   `previous_age_key`, the entry to commit now, and once without, the entry
   step 6 commits. A ciphertext cannot be edited afterwards, and an entry
   wrapped later around a different identity could not read the state step 6
   publishes. Neither ciphertext is secret.

   While an entry carries the tenant's shared key as `previous_age_key`, that
   repository's planner and executor still hold an identity that decrypts its
   siblings' not-yet-migrated state. Complete steps 5 and 6 for every
   repository without delay.
5. First, still on `v1`, shorten, sign and merge any scope with more than 6144
   bytes of prose. Then move each caller to `@v2` as
   [migrate a consumer repository](#migrate-a-consumer-repository) describes:
   change the `uses:` refs, replace `secrets.bootstrap` with the `broker`
   input, update the `read-state` inputs and add `id-token: write` to the jobs
   that call it. Before a caller moves, add `@refs/tags/v2` to the
   exact-match OIDC trust rules and runner-group `selected_workflows` that
   name the ref it uses today, and keep the old ref until step 7. Before a
   repository's first `v2` run, let its `v1` runs that can apply finish and
   cancel only its `v1` previews: a saved plan from one cannot be applied by
   the other, and a cancelled apply can leave state to
   [recover](usage.md#failures-and-recovery).
6. Let each repository apply once on `v2`. That apply republishes its state,
   and exports with default recipients, for its new state identity. Confirm
   the old recipient is gone from the snapshot, then replace the entry with
   the ciphertext step 4 wrapped without `previous_age_key`:
   ```sh
   git fetch origin state
   git show origin/state:state/SNAPSHOT.enc.tfstate | jq -r '.sops.age[].recipient'
   ```
7. When no caller uses `v1` any more, retire the static credentials:
   - delete the `INFRA_BOOTSTRAP`, `INFRA_STATE_READER_PRIVATE_KEY` secrets and
     the `INFRA_STATE_READER_CLIENT_ID` variable everywhere they were set;
   - delete the State-Reader App if the tenant created one, and in the settings of the State App and
     the Org Provider App delete every private key except the one imported
     into Cloud KMS, which revokes the keys `v1` stored in a secret and a
     config file;
   - remove the old recipients from `.sops.yaml`, then run `sops updatekeys`
     and `sops rotate --in-place` on every `config/*.sops.json`, so only the
     new config identity and the recovery identity can read them;
   - delete `config/github-provider.sops.json` if the tenant has it;
   - rotate the credentials inside `config/*.sops.json` (provider logins,
     reviewer tokens, Sentry DSN), since the old identity could read them in
     earlier commits;
   - remove the `v1` and `stable` refs from every infrastructure-provider and
     Tailscale OIDC trust rule that names the managed workflow, leaving
     exactly `infra.yml@refs/tags/v2`. A rule that still matches `v1` or
     `stable` keeps trusting the `v1` workflow, which accepts whatever
     bootstrap credential its caller supplies. This does not apply to the federation that admits callers to
     the broker: that one is bound to owner IDs, because `read-state` reaches
     the broker from consumers' own workflows.

   Keep `recovery_recipient` unchanged throughout. Before deleting an old key,
   check with the command above for each snapshot, and with
   `jq -r '.sops.age[].recipient' config/NAME.sops.json` for each config file,
   that the recovery recipient is listed and nothing depends on the old key.

### Migrate a consumer repository

Start when the tenant administrator confirms steps 1 to 4 of
[migrate a tenant](#migrate-a-tenant): the broker
serves the tenant, the repository can read the `INFRA_BROKER` variable, and
the repository's ID is in `config/keys.json`.

1. **Check the scope, still on `v1`.** Measure the prose of `infra/scope.md`:
   ```sh
   sed '1,/^---[[:space:]]*$/d' infra/scope.md | wc -c
   ```
   Over 6144 bytes, rewrite it as limits instead of an inventory, as
   [Write and sign the scope](../CONSUMERS.md#3-write-and-sign-the-scope)
   describes, have an admitted signer sign it, and merge it before the next
   step. `v1` accepts the shorter scope, but refuses `stacks`: that goes into
   the PR of step 3.
2. **Let the repository's `v1` runs end** before its first `v2` run, which is
   the run of the PR in the next step. Let a run that can apply finish; cancel
   only previews.
3. **Change the calling workflows**, in one PR, in every workflow file that
   uses `infra.yml` or `read-state`. In the same PR add
   [`stacks`](usage.md#stacks) to `infra/scope.md`, have it signed again, and
   pass [project inputs](adapters.md#project-exclusive-secret-inputs) by stack
   ID, under a new secret name while `v1` runs still need the old one:

   | In | Remove | Add or change |
   | --- | --- | --- |
   | The job that calls `infra.yml` | `secrets.bootstrap` | `uses: ...infra.yml@v2` and `with: broker: ${{ vars.INFRA_BROKER }}` |
   | Each job that uses `read-state` | `state-repository`, `app-client-id`, `app-private-key` | `uses: ...read-state@v2`, `with: broker: ${{ vars.INFRA_BROKER }}` and `id-token: write` in the job's `permissions` |

   ```diff
      prepare:
   -    permissions: {contents: read}
   +    permissions: {contents: read, id-token: write}
        steps:
          - id: state
   -        uses: chispa-sideral/infra-workflows/.github/actions/read-state@v1
   +        uses: chispa-sideral/infra-workflows/.github/actions/read-state@v2
            with:
   -          state-repository: OWNER/infra-state
   -          app-client-id: ${{ vars.INFRA_STATE_READER_CLIENT_ID }}
   -          app-private-key: ${{ secrets.INFRA_STATE_READER_PRIVATE_KEY }}
   +          broker: ${{ vars.INFRA_BROKER }}
              age-key: ${{ secrets.INFRA_STATE_AGE_KEY }}
      infra:
   -    uses: chispa-sideral/infra-workflows/.github/workflows/infra.yml@v1
   +    uses: chispa-sideral/infra-workflows/.github/workflows/infra.yml@v2
        with:
   +      broker: ${{ vars.INFRA_BROKER }}
          state-commit: ${{ needs.prepare.outputs.state_commit }}
          project-age-recipient: ${{ vars.INFRA_STATE_AGE_RECIPIENT }}
        secrets:
   -      bootstrap: ${{ secrets.INFRA_BOOTSTRAP }}
          project-inputs: ${{ secrets.INFRA_PROJECT_INPUTS }}
   ```

   Everything else stays: `age-key`, `commit`, `state-commit`,
   `project-age-recipient`, `paths`, `runs-on`, the
   `tailscale` inputs, the `permissions` of the job that calls `infra.yml`
   (it already has `id-token: write`), and the `INFRA_STATE_AGE_KEY`
   and `INFRA_STATE_AGE_RECIPIENT` values.
   [Consumer setup](../CONSUMERS.md#5-add-the-workflow) has the complete `v2`
   workflow. Call `infra.yml` as `@v2` exactly: the broker refuses its jobs at
   `@stable`, an exact version tag, a branch or a commit SHA. Use
   `read-state@v2` with it.
4. **Check what the repository relied on:**
   - *Tailnet access:* coming from a release before `v1.7.1` without
     `tailscale-exit-node: true`, add `tailscale: true` if the root needs the
     tailnet.
   - *Self-hosted `runs-on`:* the broker refuses managed jobs there until the
     operator enables them for the tenant, and `report` now runs on those
     runners too; see [custom runners](bootstrap.md#5-optional-custom-runners).
   - *The workflow's own `concurrency`:* do not set `cancel-in-progress` for
     runs that can apply, and do not reuse the `infra-<repository-id>-` group
     names; see [gates, apply and report](usage.md#gates-apply-and-report).
5. **Merge, and let the repository apply once on `v2`**, then tell the
   administrator. The
   first run on the admitted branch that calls `infra.yml` republishes the
   state for the repository's new state identity, even when the plan has no
   changes. A workflow that calls `infra.yml` only when `infra/` changed, like
   the example, gets there with its next merged `infra/` change. The
   administrator needs it for steps 6 and 7 of the tenant migration.
6. **Remove what `v1` used**, when the administrator confirms that no caller
   of the tenant is on `v1`: `INFRA_BOOTSTRAP`,
   `INFRA_STATE_READER_PRIVATE_KEY` and `INFRA_STATE_READER_CLIENT_ID` where
   they are set on the repository itself. Organization-level ones are the
   administrator's to delete.

Optionally, replace a personal access token or deploy key the repository uses
for another repository with the
[`github-token`](usage.md#access-to-another-repository) action.

### Release order and the broker image

**Before promoting `v2`** the release is proven on `v2-rc` against a
[staging broker](broker.md#staging) that serves test tenants only, and the
operator commits each broker location's digest under its own ref. Until a
digest is listed for a ref, the release trusts no broker there and its managed
jobs fail at bootstrap. See
[publish the broker location](broker.md#publish-the-broker-location).

**Broker image.** The broker is released separately from the workflow: a
`broker-vMAJOR.MINOR.PATCH` tag publishes
`ghcr.io/chispa-sideral/infra-workflows-broker` with build provenance, and
operators deploy the digest that run reports. A release candidate is tagged
`broker-vMAJOR.MINOR.PATCH-rc.N` (for example `broker-v0.1.0-rc.1`) and
published under its own image tag, leaving `broker-vMAJOR.MINOR.PATCH` free
for the final release. Protect the `broker-v*` tag
namespace with a tag ruleset, like `v2` and `v2-rc`.

`v2.0.0` needs a broker that serves `/v1/bootstrap`, `/v1/state-reader` and
`/v1/github-token`; `broker-v0.1.0`, the first final release, does. Its image
carries the service, its locked dependencies and the OpenSSH client; `uv`
builds the Python environment and is not in the image.

## v1.7.1 — explicit Tailscale opt-in

The `infra.yml` `tailscale` input now defaults to `false`. Tenant settings alone
no longer make `plans-preview` and `apply` join the tailnet.

- **Action needed before the tags move:** a consumer that relied on the
  automatic join, without `tailscale-exit-node: true`, must pass
  `tailscale: true`. Otherwise its preview and apply run without tailnet access.
  Callers on `@v1` or `@stable` pick up the new default as soon as those tags
  move to `v1.7.1`, with no change on their side. `v1.7.0` already accepts the
  input, so add it while the tags still point there. Callers pinned to an earlier
  release must add it together with the upgrade, because those releases reject it.
- This changes a default within `v1`, an exception to the non-breaking rule under
  [Versioning and tags](#versioning-and-tags).
- `tailscale-exit-node: true` joins on its own, so existing exit-node callers
  need no change. Combining it with `tailscale: false` is no longer an error and
  still joins.
- `tailscale: false`, added in `v1.7.0` to opt out, is now the default.
- Either input fails the job before OpenTofu runs when the tenant does not
  configure `tailscale`. See
  [Tailscale connectivity](bootstrap.md#tailscale-connectivity).

## v1.6.0 — opt-in `github-provider` permissions

Tenants that need optional `integrations/github` repository permissions (such
as `pages` for `github_repository_pages`) can enable them via
`github_provider.permissions` in `config/settings.json` (see
[GitHub provider optional permissions](bootstrap.md#github-provider-optional-permissions)).
Tenants that do not set `github_provider` keep the existing `Secrets`,
`Environments`, and `Administration` permission set with no behavior change.
Before adding `github_provider` to `config/settings.json`:

1. Upgrade every workflow sharing that `config/settings.json` (including
   self-managed state repositories), because older releases reject unknown
   fields in `config/settings.json` even when provider login is skipped.
2. Grant and approve the corresponding repository permission (for example
   `Pages: Read & Write`) on the tenant's `github-provider` App installation,
   since the opt-in applies to every ordinary consumer using
   `integrations/github` in the tenant.

## v1.5.0 — ordered reviewer fallback

Upgrade the workflow for all consumers of a tenant before adding
`reviewer.defaults` to tenant settings or signing a scope with `reviewers`.
Older releases reject the new fields. Both review gates now inherit a shared
Claude Sonnet then Codex Astra order when no selection is configured.
Explicit single selections keep their existing behavior. Before upgrading,
check tenants that set only `reviewer.allowed`. If no shared model matches,
add an explicit default such as `"adapter": "claude"` to retain the previous
implicit Claude selection. Otherwise an unspecified review will fail closed. To adopt automatic
fallback, [configure the order or opt into inheritance](bootstrap.md#ordered-reviewers).
On pull requests the signed base scope stays in force until merge.

## Versioning and tags

Releases are tagged with semantic versions (`v1.0.0`, `v1.1.0`, ...) plus
moving channel tags maintained by project maintainers under tag rulesets:

- `@v2`: fast-forwarded on non-breaking `v2.x.y` releases. The only ref the
  broker accepts for managed jobs, so `v2` consumers must use it; pair with
  cloud OIDC policies that name exactly `@refs/tags/v2`.
- `@v2-rc`: the release candidate. Only a staging broker with test tenants
  admits it, and no production trust rule names it; consumers do not call it.
- `@v1`: fast-forwarded on non-breaking `v1.x.y` releases, for consumers that
  have not migrated.
- `@stable`: stays on the `v1` line for exact-match OIDC policies and
  runner-group `selected_workflows` rules that name it. It is not promoted to
  `v2`.

Consumers do not need commit-SHA pins; `run_identity` validates the resolved
40-character `job.workflow_sha` across every stage of a run automatically.

## v1.1 releases

- **`v1.1.1`**: removed the retired `github-models` reviewer adapter and the
  `models: read` permission requirement. Tenants use `claude` (default) or
  `codex` with `config/reviewer.sops.json`.
- **`v1.1.0`**: added self-managed `infra/` support for tenant state
  repositories (optional `project-age-recipient`, skipped consumer-shared
  `github-provider`, and native `import {}` adoption) and optional Tailscale
  OIDC connectivity with `tailscale-exit-node` routing for `plans-preview` and
  `apply`.

## v1.0.0 breaking changes (migrating from pre-v1)

`v1.0.0` turns `infra-workflows` into a tenant-neutral, releasable product:

1. **Workflow renamed and consolidated:**
   - Replace `.../common-machines.yml@main` with
     `chispa-sideral/infra-workflows/.github/workflows/infra.yml@v1` (or
     `@stable`). `common-review.yml` has been inlined and removed.
   - Remove the retired `toolset: tofu` input from calling workflows.
   - Pass `secrets.bootstrap: ${{ secrets.INFRA_BOOTSTRAP }}`.
   - Pass `runs-on` only if you require a custom runner pool (defaults to
     `'["ubuntu-24.04"]'`).
2. **State repository separated from code:**
   - **Preserve existing state first:** push your existing `state` branch into
     `<state-repo>` (`git push <state-repo> refs/heads/state:refs/heads/state`)
     rather than creating an empty `state` branch, and verify each consumer's
     state blob decrypts via `read-state` before enabling `infra.yml`.
     An empty `state` branch would make preview treat existing resources as new.
   - Pass `state-repository: OWNER/infra-state` to `read-state@v1` when not
     using the default `<owner>/infra-state`.
   - Move `signers/*.allowed_signers`, optional `recovery_recipient`, and
     SOPS-encrypted provider/reviewer/Sentry/GitHub-provider config into
     `<state-repo>` protected `main` under `config/`.
   - Remove host-mounted `/run/infra-workflows` files; provision the single
     `INFRA_BOOTSTRAP` secret instead.
3. **Existing signed scopes and encrypted state:**
   - Existing `infra/scope.md` + `infra/scope.md.sig` files and existing
     `state/*.enc.tfstate` blobs remain compatible without re-signing or
     migrating state, provided the same signing keys and age keys are placed in
     `<state-repo>` `config/allowed_signers` and `INFRA_BOOTSTRAP`.
