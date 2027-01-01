# Use infra-workflows

Follow these steps to manage a repository's infrastructure through
`chispa-sideral/infra-workflows`. Infra-workflows supplies ordinary OpenTofu
execution, [Ansible](docs/adapters.md#the-ansiblemicrosoftad-adapter) for
on-premises Active Directory, [stateman](docs/adapters.md#the-odoo-adapter) for Odoo, the two signed-scope review gates and encrypted Git state storage.
The project owns its OpenTofu root, signed scope, CI, release jobs,
project-owned credentials and their delivery. See [intent and ownership](docs/intent.md).

These steps set up a repository on `v2`. A repository that already calls
`infra.yml@v1` or `@stable` follows
[migrate a consumer repository](docs/releases.md#migrate-a-consumer-repository)
instead.

## 1. Identify resources and owners

List the resources the project needs, the existing resources it should adopt,
and the tool that currently writes each one. Give each property one writer.
The [DNS import example](docs/consumers/cloudflare.md#a-deployments-own-tunnel)
shows how to take over an existing record.

All of it goes in this repository's `infra/`, including the project's service
accounts, custom IAM roles and workload identity federation. The tenant's
provider login creates them, and your [signed scope](#3-write-and-sign-the-scope)
says what the project may change. Do not ask the tenant to create or adjust them
for you; see [who owns what](docs/intent.md#who-owns-what).

Get the repository and owner IDs:

```sh
gh api repos/OWNER/REPO --jq '{repository_id: .id, owner_id: .owner.id}'
```

Ensure the repository can read your tenant's `INFRA_BROKER` variable, and ask
the tenant administrator to admit the repository by its ID. There is no
bootstrap secret and no state-reader credential: jobs obtain short-lived
credentials from the operator's [token broker](docs/broker.md) with their
GitHub OIDC identity, and the broker selects your tenant's state repository.
See [operator setup](docs/bootstrap.md).

Anything this needs on the tenant's side is the tenant administrator's to
change, not the project's: a tenant-wide provider login that is missing or
broken, an admitted scope signer,
your repository's entry in the state repository's `config/keys.json`,
or a state repository for a new organization. Where infra-workflows operates
the tenant's state repository, send that as a
[tenant state request](docs/capture.md#what-a-tenant-state-request-contains)
to the infra-workflows project. Do not edit the state repository from your
project.

## 2. Prepare the OpenTofu root

Put infrastructure in a root at `infra/` and keep the default local backend. A
repository can declare several roots as separate [stacks](docs/usage.md#stacks);
one is enough for most. A stack that manages Active Directory has
[its own layout](docs/adapters.md#the-ansiblemicrosoftad-adapter) instead.
The workflow supplies `terraform.tfstate`. Place local modules and other files
whose changes should trigger infrastructure review under `infra/`. With
OpenTofu 1.12.5 installed:

```sh
tofu -chdir=infra init -backend=false
tofu -chdir=infra providers lock -platform=linux_amd64
tofu -chdir=infra validate
```

Commit `infra/.terraform.lock.hcl`. The managed init reads it with
`-lockfile=readonly`, so a provider change updates the declared pin and the
lockfile in the same PR. Shared tenant providers receive phase logins from the
state repository's SOPS config; see [stacks and adapters](docs/adapters.md).

## 3. Write and sign the scope

Create `infra/scope.md` with the actual repository, IDs and admitted branch:

```markdown
---
schema_version: 3
repository: OWNER/REPO
repository_id: '123456789'
owner_id: '987654321'
ref: refs/heads/main
environment: default
infrastructure_path: infra
stacks:
  - id: default
    adapter: opentofu
    path: infra
---
## Editing this file
This file sets limits; the HCL is the inventory. Edit it only when a
change crosses a limit, and tell the owner which limit and why.
- Write: accounts, projects and zones; identities, their owners and
  privileges; public exposure; who receives credentials; data retention;
  maximum size, count and spend; which kinds of resource may be imported,
  replaced, destroyed or released from state; what is forbidden.
- Leave out: resource addresses, versions, sizes within a limit, how
  things work, history, finished work. Delete these when you find them.
Never remove a prohibition to save space.

## Limits
State this project's limits here.
```

`stacks` names what runs, in order; a run is refused without it. Keep a stack's
`id` once it has state.

The "Editing this file" section is required in every scope. Copy it as it is,
so that whoever edits the file next sees the rules. No check looks for it; the
signer does.

Below it, state the limits. The scope gate approves ordinary changes that
clearly fall within them, even when a resource is not named, so a routine
change to `infra/` needs no new signature. Say what is allowed by kind where
you can: "container services in this project may be replaced" outlasts a list
of today's services. A kind of resource or effect the scope does not cover is
not authorized. Imports, destruction, new privileges, public exposure and new
credential recipients always need the scope to allow them.

The text after the frontmatter may be at most 6144 bytes, including the
required section. A longer one fails the trust gate and the PR comment says
so. Check the size before asking for a signature:

```sh
sed '1,/^---[[:space:]]*$/d' infra/scope.md | wc -c
```

An admitted signer listed in `<state-repo>` `config/allowed_signers` signs the
exact file and returns `infra/scope.md.sig`:

```sh
ssh-keygen -Y sign -f /private/owner-signing-key -n infra-workflows-scope infra/scope.md
```

Commit both files. Any change to the scope needs a new signature. See
[signed scope](docs/usage.md#signed-scope).

## 4. Create the state identity

Each project has its own age identity for its state. Generate it in a private
directory, store it, and keep a backup in the project's secret manager. It must
be a classic X25519 key; post-quantum keys are refused. age 1.4 and later
generate post-quantum keys unless given `-pq=false` (age 1.2 and earlier has no
such flag; leave it out there):

```sh
umask 077
age-keygen -pq=false -o state.agekey
gh secret set INFRA_STATE_AGE_KEY --repo OWNER/REPO < state.agekey
gh variable set INFRA_STATE_AGE_RECIPIENT --repo OWNER/REPO --body "$(age-keygen -y state.agekey)"
rm state.agekey
```

The apply job encrypts the project's state for this recipient, the
repository's own state recipient held by the broker, and the tenant's recovery
recipient. `read-state`
uses the project's identity to decrypt it in the project's own jobs.

## 5. Add the workflow

This example workflow reads state, decides whether `infra/` changed, calls
`infra.yml@v2` when it did, and then runs the project's release.
Grant `id-token: write` on the calling `infra` job and on every job that uses
`read-state` (GitHub validates permissions at startup and cannot elevate them
inside a reusable workflow). The jobs use it to obtain their credentials from
the broker.

```yaml
name: Release
on:
  pull_request: {branches: [main]}
  push: {branches: [main]}
permissions: {}
jobs:
  prepare:
    runs-on: ubuntu-24.04
    permissions: {contents: read, id-token: write}
    outputs:
      state_commit: ${{ steps.state.outputs.commit }}
      infra_changed: ${{ steps.diff.outputs.infra_changed }}
    steps:
      - id: state
        uses: chispa-sideral/infra-workflows/.github/actions/read-state@v2
        with:
          broker: ${{ vars.INFRA_BROKER }}
      - uses: actions/checkout@v7
        with: {fetch-depth: 0, persist-credentials: false}
      - id: diff
        env:
          BASE: ${{ github.event.pull_request.base.sha || github.event.before }}
          HEAD: ${{ github.event.pull_request.head.sha || github.sha }}
        run: |
          range="$BASE..$HEAD"
          if [ "$GITHUB_EVENT_NAME" = "pull_request" ]; then
            range="$BASE...$HEAD"
          fi
          if git diff --quiet "$range" -- infra/; then
            echo infra_changed=false >> "$GITHUB_OUTPUT"
          else
            echo infra_changed=true >> "$GITHUB_OUTPUT"
          fi

  infra:
    needs: prepare
    if: needs.prepare.outputs.infra_changed == 'true' && (github.event_name == 'pull_request' || github.ref == 'refs/heads/main')
    permissions:
      contents: read
      actions: read
      pull-requests: write
      id-token: write
    uses: chispa-sideral/infra-workflows/.github/workflows/infra.yml@v2
    with:
      broker: ${{ vars.INFRA_BROKER }}
      state-commit: ${{ needs.prepare.outputs.state_commit }}
      project-age-recipient: ${{ vars.INFRA_STATE_AGE_RECIPIENT }}
      # Optional: select a custom runner pool when needed for private networks or IP allowlists.
      # runs-on: '{"group":"infra-workflows-machines","labels":["infra-workflows-machines"]}'
    secrets:
      project-inputs: ${{ secrets.INFRA_PROJECT_INPUTS }}

  release:
    needs: [prepare, infra]
    if: >-
      !cancelled() && github.event_name == 'push'
      && needs.prepare.result == 'success'
      && (needs.infra.result == 'success' || needs.infra.result == 'skipped')
    runs-on: ubuntu-24.04
    environment: production
    permissions: {contents: read, id-token: write}
    steps:
      - id: state
        uses: chispa-sideral/infra-workflows/.github/actions/read-state@v2
        with:
          broker: ${{ vars.INFRA_BROKER }}
          age-key: ${{ secrets.INFRA_STATE_AGE_KEY }}
          commit: ${{ needs.infra.outputs.state-commit || needs.prepare.outputs.state_commit }}
      - uses: actions/checkout@v7
        with: {persist-credentials: false}
      - uses: opentofu/setup-opentofu@v2
        with: {tofu_version: 1.12.5, tofu_wrapper: false}
      - env:
          STATE: ${{ steps.state.outputs.path }}
        run: |
          hostname=$(tofu -chdir=infra output -state="$STATE" -raw hostname)
          ./scripts/deploy "$hostname"
```

Notes on the example:

- `read-state` takes no state repository: the broker selects the one your tenant registered for this repository. `INFRA_BROKER` is a variable, not a secret; a workflow release uses it only when it is the value the operator published.
- `read-state` needs a Linux x64 runner. Its `path` output exists only in the job that ran it; its `commit` and `blob` outputs can cross jobs.
- To check out or push to another repository from one of your own jobs, use the `github-token` action instead of a personal access token or deploy key; see [access to another repository](docs/usage.md#access-to-another-repository). The other repository must grant your job first in its own signed scope.
- Set `with.tailscale: true` when the root or the tenant’s reviewer endpoint is on the tenant’s tailnet. The gates, preview and apply then join it as ephemeral nodes, using the `tailscale` block in the state repository’s `config/settings.json`. The default is `false`. The tenant binds GitHub OIDC to the caller identity and `job_workflow_ref`, with no static Tailscale secrets.
- Set `with.tailscale-exit-node: true` to join the same way and require the tenant’s configured exit node for preview and apply; `tailscale: true` is not needed as well. The default is `false`. See [Tailscale connectivity](docs/bootstrap.md#tailscale-connectivity).
- A stack that [declares its Cloudflare permissions](docs/usage.md#the-cloudflare-permissions-of-a-stack) gets a token that works only from the tenant’s runner addresses. On GitHub-hosted runners that normally means `with.tailscale-exit-node: true`.
- Grant `id-token: write` on the calling job, as in the example. Joining also needs a runner that can start `tailscaled`.
- `runs-on` defaults to `["ubuntu-24.04"]`. Pass a JSON runner label array or `{group, labels}` object when a tenant uses custom self-hosted runners.
- `prepare` passes no `age-key`: it needs only the state commit. A job that reads outputs passes it, and `stack` when the stack's ID is not `default`.
- `INFRA_PROJECT_INPUTS` is optional and only for project-exclusive secret inputs: a JSON object with one object of inputs per stack ID, such as `{"default": {"name": "value"}}`. Omit `secrets.project-inputs` when no stack needs any; see [project inputs](docs/adapters.md#project-exclusive-secret-inputs).
- Call the workflow as `@v2`. The broker refuses managed jobs called by any other ref, including `@stable`, an exact version tag, a branch or a commit SHA.
- Moving from `v1`: follow [migrate a consumer repository](docs/releases.md#migrate-a-consumer-repository), after the tenant administrator has [migrated the tenant](docs/releases.md#migrate-a-tenant).

## 6. Verify the first runs

Open a PR with the root, the lockfile and the signed scope. The infrastructure
call runs the trust gate, the preview and the scope gate, and posts one report
comment on the PR. When a later push calls it again, that PR's unfinished
preview is cancelled, or fails as superseded, without a report. A PR never
applies. After merge, the push run plans again on the admitted branch, applies
the approved saved plan, publishes the new state and runs the release.
[Usage](docs/usage.md) explains gates, outputs, failures and recovery.

## Optional examples

- [Project credentials](docs/consumers/credentials.md)
- [Cloudflare](docs/consumers/cloudflare.md)
- [Consumer deployments](docs/consumers/deployment.md)
- [Komodo](docs/consumers/komodo.md)
