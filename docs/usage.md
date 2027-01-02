# Usage

[Consumer setup](../CONSUMERS.md) shows how to wire the calling workflow.

## Signed scope

Keep `scope.md` and its detached SSH signature `scope.md.sig` in `infra/`.
The signed UTF-8 document names the repository, repository ID, owner ID, admitted
branch and [stacks](#stacks). Its prose sets limits for every stack, such as which kinds
of resource may be imported or destroyed, who holds privileges and who receives
credentials. It is not an inventory of `infra/`: a routine change within the
limits needs no new signature. [Write and sign the scope](../CONSUMERS.md#3-write-and-sign-the-scope)
has the required opening section and says what to write and leave out. A
signer listed in the tenant's `<state-repo>` `config/allowed_signers` signs the
exact file with the `infra-workflows-scope` namespace:

```sh
ssh-keygen -Y sign -f /private/owner-signing-key -n infra-workflows-scope infra/scope.md
```

```yaml
schema_version: 4
repository: example/project
repository_id: '123'
owner_id: '456'
ref: refs/heads/main
stacks:
  - id: default
    adapter: opentofu
    path: infra
exports:
  dev_credentials:
    - age1<host recipient>
  project_secret: []
```

Put the YAML between `---` delimiters and append the scope prose. `exports` and
[`grants`](#grants-to-other-repositories) are optional. There are no other fields,
and [no provider or adapter adds one](intent.md#the-signed-scope-is-closed). Every
stack lies in `infra/`; model environments inside a stack.

### Move a scope to schema 4

Schemas 1 to 3 still work, and a later release drops them. To move, set
`schema_version: 4`, remove the fields below and [sign](#signed-scope) the file
again. Do it once `v2` and the broker
[accept schema 4](releases.md#move-to-schema-4): an older one refuses the
whole scope, its grants included.

| Removed | Instead |
| --- | --- |
| `environment`, `infrastructure_path` | Nothing; neither had an effect. |
| `reviewer`, `reviewers` | The tenant's [reviewer settings](bootstrap.md#6-reviewer-adapters). |
| `odoo_user` on a stack | The tenant's [`job_user`](#the-odoo-user-of-a-stack), which the operator sets first. |
| `runtime_keys` on a stack | No replacement yet. A scope that declares [runtime keys](#runtime-keys) stays on schema 3 for now. |

`cloudflare` and `tenant` on a stack are refused in every schema. They were
replaced by [issued logins](#the-cloudflare-login-of-a-stack) and
[provider aliases](#another-tenants-cloudflare-account).

### Stacks

`stacks` names what a run executes, in order. Every run needs it: the trust
gate refuses a submitted scope without it.

```yaml
stacks:
  - id: default
    adapter: opentofu
    path: infra
  - id: network
    adapter: opentofu
    path: infra/network
    providers: [example/dns]
```

| Field | Value |
| --- | --- |
| `id` | Distinct name of at most 32 lowercase letters, digits and inner hyphens. It also names the stack's state, [project inputs](adapters.md#project-exclusive-secret-inputs) and outputs, so do not rename it. |
| `adapter` | The tool that runs the stack. This release has [`opentofu`](adapters.md#the-opentofu-adapter), [`ansible.microsoft.ad`](adapters.md#the-ansiblemicrosoftad-adapter) and [`odoo`](adapters.md#the-odoo-adapter). |
| `path` | Distinct directory of the stack: `infra` or one below it. |
| `providers` | Optional list of lowercase `namespace/name` login keys. An `opentofu` stack takes its providers from its lockfile, and the list narrows them. An `ansible.microsoft.ad` stack gets only the logins it lists, such as `microsoft/ad`. An `odoo` stack cannot list any. |

These are all the fields of a stack. In schemas 1 to 3 an `odoo` stack also has
[`odoo_user`](#the-odoo-user-of-a-stack), which is required there, and optionally
[`runtime_keys`](#runtime-keys).

A scope lists 1 to 16 stacks. Only declared directories run: a subdirectory of
an `opentofu` stack is a module, not a stack, until the scope lists it. See
[stacks and adapters](adapters.md) for execution order and what each stack
receives.

The `opentofu` stack with ID `default` owns the state file a repository had
before it declared stacks. A run stops when the `state` branch holds state of a
stack the scope does not declare, because a renamed or dropped stack would
otherwise leave its resources unmanaged or plan them again. To retire a stack,
first apply it with its resources removed, then have the tenant administrator
delete its state file from the `state` branch before the scope without it is
merged. An `ansible.microsoft.ad` stack keeps no state: dropping it stops no run
and leaves what it created in the directory. An `odoo` stack removes a record
only when its [`options.json`](adapters.md#the-odoo-adapter) says so.

### The Odoo user of a stack

Every stack with adapter `odoo` runs as the one Odoo user the tenant has chosen for
its jobs, [`issuers.odoo.job_user`](broker.md#configuration) in the broker's
configuration. The scope names no user:

```yaml
stacks:
  - id: directory
    adapter: ansible.microsoft.ad
    path: infra/ad
    providers: [microsoft/ad]
  - id: erp
    adapter: odoo
    path: infra/erp
```

[The `odoo` adapter](adapters.md#the-odoo-adapter) says what the stack's
directory holds.

- **What it does:** `plans-preview` and `apply` each get an Odoo API key of that
  user for that stack, issued by the
  [token broker](broker.md#the-odoo-issuer) for that one job and revoked when the
  job ends. No Odoo login is stored in the repository or in the tenant's
  `config/`.
- **Limits** on what a stack may change in Odoo go in the scope's prose, as for any
  other provider.
- **One key per stack:** no stack receives another's key.
- **A preview's key can write.** Preview and apply use the same user, so that a
  saved plan applies under the identity that made it, and Odoo keys have no
  read-only form.

**In schemas 1 to 3** the stack names the user itself, and a tenant without a
`job_user` runs it as that one:

```yaml
    odoo_user: 34  # infra-runner@example.com
```

Once the tenant sets `job_user`, **every** `odoo` stack of the tenant runs as that
user, also one whose scope still names another. The value is a positive whole
number in plain decimal, as Odoo shows it in the user's URL: a string is refused,
and so are forms such as `034` or `0x22`, which YAML reads as another number than a
person does. An ID is valid for the tenant's one Odoo database only. Changing the
user keeps the stack's [recovery journal](adapters.md#the-recovery-journal).

The tenant administrator first sets up
[Odoo job keys](bootstrap.md#odoo-job-keys), which includes a dedicated
infra-runner user for this.

### The Cloudflare login of a stack

An `opentofu` stack whose lockfile has `cloudflare/cloudflare` needs nothing in the
scope and nothing in its source: leave `api_token` out of the provider block, and
the provider reads the login from `CLOUDFLARE_API_TOKEN`. Which login that is, the
tenant decides [for each phase](bootstrap.md#issued-provider-logins):

- **Opted in:** the [token broker](broker.md#the-cloudflare-issuer) creates one token
  for the job, which every such stack of the job uses, and deletes it when the job
  ends. In `plans-preview` it can read the tenant's account and all its zones, in
  `apply` it can also write. The tenant's shared login for that phase is ignored,
  and a job that gets no token fails.
- **Not opted in:** the tenant's [shared login](bootstrap.md#4-provider-logins-and-oidc)
  for that phase, if it has one.

The token covers the whole account, so what limits a consumer is, as for every
provider, [the scope's prose and the two gates](intent.md#why-the-login-is-not-the-boundary).

An issued token works only from the tenant's
[`request_ip`](bootstrap.md#runner-addresses). On GitHub-hosted runners the
caller therefore normally sets `tailscale-exit-node: true`. It cannot manage API
tokens: a tenant whose stacks manage `cloudflare_account_token` resources
[keeps a shared login for `apply`](bootstrap.md#cloudflare-job-tokens).

### Another tenant's Cloudflare account

One root can also act on the account of another tenant that the same broker
serves. Give that tenant a provider alias, fed by a variable named after its
numeric GitHub owner ID:

```hcl
variable "cloudflare_api_token_789" {
  type      = string
  ephemeral = true
  sensitive = true
}

provider "cloudflare" {} # this tenant's account

provider "cloudflare" {
  alias     = "partner"
  api_token = var.cloudflare_api_token_789
}

resource "cloudflare_dns_record" "partner" {
  provider = cloudflare.partner
  # ...
}
```

The workflow finds the variable in the reviewed source, has the broker issue a
token in that tenant's account, and passes it to this stack alone.

- **The declaration** must be in the stack's own directory, once, with `type`,
  `ephemeral` and `sensitive` written exactly so. OpenTofu then keeps the value out
  of saved plans and state. The trust gate refuses anything else, and also a
  `terraform.tfvars` or `*.auto.tfvars` that mentions the variable. A value in
  [`project-inputs`](adapters.md#project-exclusive-secret-inputs) fails
  `plans-preview` before any stack runs, and a plan in which OpenTofu itself does not
  report the variable as ephemeral and sensitive is discarded. Pass the alias to a
  module through its `providers`.
- **The name is reserved** in the root of every `opentofu` stack:
  `cloudflare_api_token_` and a number means another tenant's login, never an input
  of the project.
- **The other tenant endorses the scope,** as below.
- **The scope's prose covers it.** The scope gate sees which alias each change goes
  through (`provider_config_key`) and needs the prose to allow the change in that
  tenant's account. Name the tenant there.
- **Both phases must be open there:** the other tenant also
  [opts in](bootstrap.md#issued-provider-logins) to issued Cloudflare logins for each
  phase. With `preview` alone, a pull request passes and the apply after the merge
  is refused.
- **What stays here:** the state, both gates, the reviewers and the addresses the
  token is limited to are this tenant's.

A signer of the other tenant signs the scope together with that tenant's owner ID.
The result goes beside the scope, in the same commit:

```sh
{ printf 'infra-workflows endorsement 789\n'; cat infra/scope.md; } |
  ssh-keygen -Y sign -f /private/partner-signing-key -n infra-workflows-scope \
  > infra/scope.md.789.sig
```

It is needed also when one key is in both tenants' `config/allowed_signers`: a
signature of the scope alone says nothing about another tenant. Any change to
`infra/scope.md` needs every signature again. The trust gate checks only
`infra/scope.md.sig`; the broker checks the endorsement when `plans-preview` starts,
and refuses with `target_signature`.

Before a tenant endorses someone else's repository, its administrator reads
[what that means](broker.md#logins-of-another-tenant). An endorsement does not
expire, and is withdrawn by removing the signer.

### Prose and reviewers

The prose after the frontmatter may be at most 6144 bytes. The trust gate
refuses a longer one on PR and push runs, and the report gives its size. Only
the submitted commit's scope is measured, so a PR can shorten a scope that is
over the limit on the admitted branch. The frontmatter does not count, but the
whole file may be at most 16384 bytes.

A scope of schema 4 names no reviewer, and its runs use the
[tenant or shared defaults](bootstrap.md#ordered-reviewers). In schemas 1 to 3 a scope
can choose one with `reviewer`, or an ordered list for automatic fallback with
`reviewers`:

```yaml
reviewers:
  - claude/claude-sonnet-5-6:medium
  - codex/gpt-6.3-astra:medium
```

Each entry specifies `adapter/model:effort`. Use `low`, `medium` or `high`.
Each gate starts at the top. It advances on a confirmed rate limit (HTTP `429`)
or temporary provider outage (HTTP `500`, `502`, `503`, `504` or `529`). An
approval, rejection or escalation ends that review.
Missing or invalid decisions, authentication failures, connection failures,
unknown errors and exhausted lists fail closed. The report shows the selected
reviewer and why earlier attempts were skipped. When a reviewer's error stops the
gate, the report names its class, such as `HTTP 401` or
`transport/connection error`, without the provider's response.

A single `reviewer` still takes `adapter` and `model` and runs once. Omit both
fields to inherit the [tenant or shared defaults](bootstrap.md#ordered-reviewers).
The gate checks every requested adapter and model against tenant policy
before loading credentials. Only the tenant controls endpoints and authentication.

To prevent pull requests from replaying an older signed scope with a weaker
reviewer, PR runs resolve the active reviewer for both `trust-gate` and
`scope-gate` from the verified signed `infra/scope.md` on the admitted base
branch. A reviewer change in a PR takes effect after merge. On first-time
onboarding when neither `infra/scope.md` nor `infra/scope.md.sig` exists on the
admitted base branch, PR runs inherit the tenant or shared defaults. The PR's proposed scope
is still verified for signature validity, context, and allowlist compliance.

`exports` maps sensitive output names of `opentofu` stacks, and the names of
[runtime keys](#runtime-keys), to lists of public age recipients (`age1...`). Omitting recipients for a declared export (leaving the
value empty or `[]`) defaults to the established state recipients
(`state_age_recipient`, `project-age-recipient`, and `recovery_recipient` when
configured). When explicit recipients are listed, `recovery_recipient` (if
configured) is included automatically so no exported output can land
unencrypted or unrecoverable. Declared OpenTofu outputs must be marked `sensitive = true`
in OpenTofu; preview and apply reject nonsensitive exports. Two stacks cannot
produce the same exported name.

### Grants to other repositories

`grants` lets named jobs of other repositories, in this organization or
another one the same broker serves, obtain a short-lived token for this
repository. The repository that is accessed declares it; nothing is configured
anywhere else.

```yaml
grants:
  - caller_owner_id: '456'
    caller_repository_id: '124'
    refs: [refs/heads/main]
    events: [push, workflow_dispatch]
    workflows: [example/caller/.github/workflows/release.yml@refs/heads/main]
    runner_environment: github-hosted
    permissions:
      contents: read
```

Every field is required and matched exactly against the calling job's GitHub
OIDC token; there are no patterns.

| Field | Matches |
| --- | --- |
| `caller_owner_id`, `caller_repository_id` | The caller's numeric owner and repository IDs, as quoted strings. A rename changes neither; a transfer to another owner changes the owner ID. |
| `refs` | The token's `ref`, such as `refs/heads/main` or `refs/tags/v1`. |
| `events` | The token's `event_name`. |
| `workflows` | The token's `workflow_ref`: `OWNER/REPO/.github/workflows/FILE@REF`, the workflow the run started from. It contains the caller's current owner and repository names. |
| `runner_environment` | `github-hosted` or `self-hosted`. |
| `permissions` | What the job may request: `contents` and `packages`, each `read` or `write`, and `workflows`, only `write`. A job may ask for less. |

After the caller is renamed, update `workflows`; after it is transferred,
update `workflows` and `caller_owner_id`. Either way sign the scope again:
until then the grant matches nothing.

A list holds 1 to 32 distinct entries and a scope 1 to 32 grants. One grant
must cover the whole request; grants are not added together. A `write` is
never released to a `pull_request` or `pull_request_target` run or to a
`refs/pull/*` ref, whatever a grant says.

GitHub refuses a push that adds or changes a file in `.github/workflows/`
unless the token has `workflows: write` as well as `contents: write`. Grant
both to a job that makes such pushes, and have the job request both:

```yaml
    permissions:
      contents: write
      workflows: write
```

`workflows: write` lets the calling job change what this repository's Actions
run, and so reach the secrets and identities those runs have. Grant it only to
a caller you trust with them. `workflows: read` does not exist in GitHub's API,
and a scope that contains it is refused. Do not sign `workflows: write` before
the broker and `v2` accept it; see
[the rollout order](releases.md#grants-that-release-workflows-write).

The broker reads grants from the scope on the admitted branch, and finds that
branch through the signed scope on the default branch, so both must carry a
valid signed scope when they differ; see
[the admitted branch of a target](broker.md#the-admitted-branch-of-a-target).
A grant takes effect when the signed scope is on that branch and stops when a
scope without it replaces it. The tenant's Org Provider App must be installed
on the repository with `Contents: Read` and each granted permission.

Signing the scope is what authorizes a grant: any signer in the tenant's
`config/allowed_signers` can grant access to any repository of that state
repository's trust domain. `infra.yml` validates `grants` and otherwise ignores
it; a workflow release from before `grants` existed refuses a scope that
contains it.

## Access to another repository

A job obtains the token with the
[`github-token`](../.github/actions/github-token/action.yml) action, after the
other repository has [granted](#grants-to-other-repositories) it:

```yaml
jobs:
  release:
    runs-on: ubuntu-24.04
    permissions: {contents: read, id-token: write}
    steps:
      - id: shared
        uses: chispa-sideral/infra-workflows/.github/actions/github-token@v2
        with:
          broker: ${{ vars.INFRA_BROKER }}
          repository: OTHER_OWNER/shared-config
      - uses: actions/checkout@v7
        with:
          repository: OTHER_OWNER/shared-config
          token: ${{ steps.shared.outputs.token }}
          path: shared-config
          persist-credentials: false
```

| Input | Use |
| --- | --- |
| `broker` | Required. `${{ vars.INFRA_BROKER }}`; the release accepts only the operator's published value. |
| `repository` | Required. The repository to access, `OWNER/NAME`. |
| `permissions` | One `name: level` per line, default `contents: read`. Each must be covered by the grant. |

The job needs `id-token: write` and no secret. The action is JavaScript on the
runner's own Node 24, with no dependencies to install. Its `token` output is
an installation token for that one repository with exactly the requested
permissions, masked in the log. The action's post step revokes it when the job
ends, as a best effort; a token that is not revoked expires within an hour of
its issue. Call the action once per repository.

A refused request fails with `GitHub token request failed (HTTP 403: CATEGORY)`.
The category says what to fix. The target is the repository the job asked for,
and its tenant is the one that serves the target's owner.

| Category | Meaning | Fix |
| --- | --- | --- |
| `not_granted` | No single grant of the target covers this job and every permission it requested. | Compare the grant's IDs, `refs`, `events`, `workflows`, `runner_environment` and `permissions` with the job. |
| `invalid_grants` | The `grants` field of the target's signed scope breaks [its rules](#grants-to-other-repositories). | Correct the field and sign the scope again. |
| `scope` | `infra/scope.md` or `infra/scope.md.sig` is missing from the target's default or admitted branch, is not an ordinary file of at most 16384 bytes, or is not a valid [scope](#signed-scope). | Merge a valid signed scope to that branch. |
| `signature` | No signer the target's tenant admits signed exactly this scope. | Sign it with an admitted key, or have the tenant administrator add the signer. |
| `context` | The signed scope names another repository, ID, owner or branch than the one it was read from. | Correct those fields, for example after a rename, and sign again. |
| `installation` | The tenant's Org Provider App is not installed on the target, or the installation is suspended. | Add the target to the App's installation. |
| `app_permission` | The App is installed on the target, but without `Contents: Read` or a permission the job requested. | Give the App the permission and approve it on the installation. |
| `state_repository` | The target is a tenant's state repository, which is never released. | None. |
| `target` | The broker serves no single tenant for the target's owner, or GitHub's answers about the target do not agree. | Check the `repository` input; otherwise ask the broker's operator. |
| `provider` | The target's tenant has no Org Provider App in the broker's configuration. | Ask the broker's operator. |
| `state_app` | A State App of the target's owner cannot read its state repository. | Ask the target's tenant administrator. |
| `signers` | `config/allowed_signers` in the tenant's state repository is missing or invalid. | Ask the target's tenant administrator. |
| `pull_request` | The job requested a `write` in a run a pull request controls. | Request it from another event. |
| `workflow` | The job belongs to `infra.yml`, which cannot use this action. | Use a job of your own workflow. |
| `tenant` | The broker does not serve the calling repository's owner. | Ask the broker's operator. |

The first reason found is reported, so fixing one can reveal another. A broker
older than `broker-v0.3.1` answers `denied` for every reason about the target.

## Workflow interface

[`infra.yml`](../.github/workflows/infra.yml) takes:

| Input | Use |
| --- | --- |
| `project-age-recipient` | The project's public age recipient, normally `vars.INFRA_STATE_AGE_RECIPIENT`. Optional when the [state repository manages itself](bootstrap.md#self-managed-infra-in-state-repo). |
| `state-commit` | The `commit` output of `read-state` in the caller. PR previews plan against it. |
| `paths` | Optional include patterns for additional source files outside `infra/`. |
| `tailscale` | Boolean, default `false`. Set to `true` to join the tenant’s tailnet in both gates, preview and apply. The run fails in `trust-gate`, before the review, if the tenant does not configure Tailscale. |
| `tailscale-exit-node` | Boolean, default `false`. Set to `true` to join the tailnet in the same jobs, with or without `tailscale: true`, and route preview and apply, not the gates, through the tenant’s configured exit node. The run fails in `trust-gate` if the tenant does not configure Tailscale, and in `plans-preview`, before any stack runs, if it configures no exit node. |
| `runs-on` | Optional JSON runner selector (default `'["ubuntu-24.04"]'`). |
| `broker` | Required. The operator's `INFRA_BROKER` variable, passed as `${{ vars.INFRA_BROKER }}`. The release pins its digest, so only the operator's broker is ever contacted; see [token broker](broker.md#publish-the-broker-location). |
| `project-inputs` secret | Optional JSON object of project-exclusive secret inputs by stack ID; see [project inputs](adapters.md#project-exclusive-secret-inputs). |

Tenants enable private connectivity with the optional `tailscale` block in
the pinned state repository's `config/settings.json`. A consumer joins only
when it passes `tailscale: true`, which keeps the usual internet route, or
`tailscale-exit-node: true`. `trust-gate`, `plans-preview`, `scope-gate` and
`apply` then join; the gates do so to reach a reviewer endpoint on the tailnet,
and never use the exit node. Joining
needs a runner that can start `tailscaled`, which an unprivileged container
runner without `/dev/net/tun` or `CAP_NET_ADMIN` cannot.
See [Tailscale connectivity](bootstrap.md#tailscale-connectivity)
for the required caller and reusable workflow claim bindings.

The calling job must grant `id-token: write`: every managed job except
`report` uses its GitHub OIDC token to obtain its credentials from the broker.
There is no bootstrap secret to pass. The broker accepts the workflow only
when it is called as `infra.yml@v2`; a branch, a commit SHA, an exact version
tag or `@stable` is refused.

It returns `state-commit`, the commit that holds every stack's state after
apply, `state-blob`, the state blob of the `opentofu` stack with ID `default`,
and `outputs`, a JSON object of each stack's nonsensitive outputs by stack ID.
All three are empty when apply did not succeed.

## Gates, apply and report

The trust gate pins the state repository's `main` config commit, verifies the
signature against `config/allowed_signers`, checks the scope context against
the run, and reviews the source before it runs with provider credentials. The
preview plans every stack against the selected state and saves one plan each.
The scope gate reviews all redacted plans together, including imports, moves, replacements, drift and
output changes, against the scope prose. Either gate can approve, reject or
escalate; only two approvals lead to apply.

The tenant's default reviewer adapter (`claude` or `codex`), optional model,
optional consumer allowlist (`allowed`), and optional custom HTTPS endpoints
with explicit keyless access (`base_url` and `"auth": "none"`, top-level or
per-adapter under `adapters`) are configured in `<state-repo>`
`config/settings.json`, not in consumer workflow inputs. A signed scope of schemas
1 to 3 may override the reviewer selection and effort.

On a PR the base branch must match the signed ref, and the run stops after the
scope gate. A PR plan is never applied. A push to the admitted branch starts a
fresh preview and review against the current state, then applies the approved
saved plans. An `ansible.microsoft.ad` stack has none: apply runs its approved
playbook again, and its preview is [advisory](adapters.md#the-preview-is-advisory). Runs on `push`, `workflow_dispatch` and `schedule` events can
apply.

When a newer run for the same PR, such as after another push, starts its
infrastructure call, it cancels that PR's preview in progress. A newer run that
skips the call cancels nothing. A cancelled preview posts no report.

The cancellation can come late, because the newer run may still be in the
caller's own earlier jobs. Each preview job therefore checks the PR's head when
it starts. If the head has moved past the run's commit, the job fails with
`the pull request head moved past this run's commit; this preview is superseded`
and nothing runs after it: no preview or gate, no report and no failure
diagnostic. The old commit keeps a failed run because it was never approved.
Every other refusal, such as a fork, a closed PR or an invalid scope signature,
is still reported as a failure.

If the preview of the PR's current head was itself cancelled, for example
because an older run started its call later, re-run it. Previews of different PRs
run independently.

Runs that can apply share one queue per repository: they run one at a time, and
`infra.yml` never cancels one for a preview or a newer push. A caller's own
`concurrency` still applies to its whole run, so do not set
`cancel-in-progress` there for runs that can apply, and do not reuse the
`infra-<repository-id>-` group names.

The report writes the run summary and keeps one comment on the PR, or on the
merged PR for a push run.

## State and outputs

Call `read-state` in each job that needs the file, passing
`broker: ${{ vars.INFRA_BROKER }}` and the project's age identity, and grant
that job `id-token: write`. The broker selects the tenant's state repository
and returns a read-only token for it, which the action revokes once the
snapshot is read. Its `path` output is a private native state file in that job. Its `commit` and `blob` outputs can
cross job boundaries; pass `commit` back as an input to read the same snapshot
again. Read outputs from the file with `tofu output -state=PATH`:

```sh
tofu -chdir=infra output -state="$STATE" -raw hostname
```

`read-state` reads the `opentofu` stack with ID `default` unless its `stack`
input names another. A job that needs only `commit` or `blob` can leave out
`age-key`: nothing is decrypted and `path` is empty. A stack that has no state
yet has an empty `blob`, and its `path` is an empty state.

Sensitive outputs stay in state and never become Actions outputs.

### Exported sensitive outputs

When `infra/scope.md` declares `exports`, `apply` encrypts each declared
sensitive output that OpenTofu produces using SOPS and age (binary JSON input,
so keys and values are encrypted together) and commits it alongside state on
the `state` branch at `outputs/<repository-id>/<output>.sops.json`.

- **When files are published or removed:** `apply` publishes when state changes
  or when an export's recipients or declared set change, and skips committing
  when both are unchanged. Stale export files are removed when an export is
  removed from `infra/scope.md` or is no longer produced by OpenTofu. With
  several `opentofu` stacks, removal waits until the last of them succeeded.
  A repository without an `opentofu` stack removes no export file. The file of a
  [runtime key](#runtime-keys) has its own rule for when it is written.
- **Retrieving and decrypting on a host:** fetch
  `outputs/<repository-id>/<output>.sops.json` from the `state` branch using a
  read-only credential for the state repository, then decrypt locally with the
  host's age identity:

  ```sh
  sops decrypt --output-type binary outputs/<repository-id>/<output>.sops.json
  ```

  The decrypted stream is the output's canonical JSON value.
- **Revocation:** removing a recipient from `exports` stops future exports to
  that identity; rotate the underlying credential to revoke access to values
  already retrieved from earlier commits.

### Runtime keys

An application that calls Odoo needs a login that outlives the job that deployed
it. In a scope of schemas 1 to 3, an `odoo` stack can declare one API key per name,
for any Odoo user, and `apply` delivers it as an
[export](#exported-sensitive-outputs) of the same name. Schema 4 has no such field:
a repository that uses runtime keys stays on schema 3 until they have a place of
their own.

```yaml
stacks:
  - id: erp
    adapter: odoo
    path: infra/erp
    odoo_user: 34
    runtime_keys:
      app_odoo: 57  # the user the application runs as
exports:
  app_odoo: [age1<runtime recipient>]
```

[Project credentials](consumers/credentials.md#example-an-odoo-api-key-for-an-application)
follows such a key from the declaration to the application.

- **Names:** each needs an entry in `exports`, belongs to one stack and must not
  be the name of an OpenTofu output, not even of one the same run removes. A
  scope can declare 16 keys.
- **The user:** the numeric ID follows the rules of
  [`odoo_user`](#the-odoo-user-of-a-stack). The signature is the permission: a
  tenant's `job_user` does not change whose key this is.
- **When a key is minted:** only by `apply`, and only when the export file does
  not exist yet or its recipients changed. The preview lists the key as
  `runtime_keys.<name>` with its user and everyone who can decrypt it, for the
  scope gate to review. Otherwise the key is left alone.
- **How it is delivered:** before the first stack runs, `apply` has the
  [token broker](broker.md#runtime-keys) mint the key, encrypts it and commits
  `outputs/<repository-id>/<name>.sops.json` on the `state` branch. The
  decrypted value is the key as a JSON string. It is never part of a plan, the log,
  the report or the recovery journal.
- **It does not expire,** and nothing here rotates or revokes it. Removing the
  declaration leaves the key valid. An Odoo administrator can delete it in Odoo.
- **Another user needs another name.** Changing only the ID keeps the file, and
  with it the key of the previous user. In a repository without an `opentofu`
  stack so does dropping a name and declaring it again, because its file stays.
- **A recipient change mints a new key,** because the broker keeps no copy of the
  old one, which stays valid in Odoo. An export without explicit recipients
  follows the state recipients, so [rotating the state
  identity](broker.md#rotate-keys) counts as such a change.
- **A failed delivery:** if `apply` stops after the key was minted and before its
  file was committed, nobody has that key. The next run mints another, and the
  unused one stays in Odoo.

## Failures and recovery

Each stack's state is published when its own turn ends, before the next stack
starts. When a stack changes state and then fails, apply publishes its partial
state, starts no later stack, and the job fails; the report lists stacks it
never reached as not applied. Once the cause is fixed, rerun all jobs or push a fix; the
new attempt plans and reviews against the published state.

If Git publication itself fails — or if export validation or encryption fails
after state changed — the run keeps an encrypted `infra-state-recovery-*`
artifact for 14 days. An output-only publication failure (when state did not
change) creates no recovery artifact. Reconcile any recovery artifact with the
current state file before running apply again. Before applying, the workflow
checks that every stack's state blob still matches the one in the review.
