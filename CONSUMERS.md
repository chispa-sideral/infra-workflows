# Use infra-workflows

Follow these steps to manage a repository's infrastructure through
`chispa-sideral/infra-workflows`. Infra-workflows supplies ordinary OpenTofu
execution, the two signed-scope review gates and encrypted Git state storage.
The project owns its OpenTofu root, signed scope, CI, release jobs,
project-owned credentials and their delivery. See [intent and ownership](docs/intent.md).

## 1. Identify resources and owners

List the resources the project needs, the existing resources it should adopt,
and the tool that currently writes each one. Give each property one writer.
The [DNS import example](docs/consumers/cloudflare.md#a-deployments-own-tunnel)
shows how to take over an existing record.

Get the repository and owner IDs:

```sh
gh api repos/OWNER/REPO --jq '{repository_id: .id, owner_id: .owner.id}'
```

Ensure the repository has access to your tenant's `INFRA_BOOTSTRAP` secret and
state-reader credentials (`INFRA_STATE_READER_CLIENT_ID` variable and
`INFRA_STATE_READER_PRIVATE_KEY` secret), and note your tenant's
`state-repository` (for example, `OWNER/infra-state`). See
[operator setup](docs/bootstrap.md).

Anything this needs on the tenant's side is the tenant administrator's to
change, not the project's: a shared provider login, an admitted scope signer,
your repository's `state_age_recipient` in the state repository's `.sops.yaml`,
or a state repository for a new organization. Where infra-workflows operates
the tenant's state repository, send that as a
[tenant state request](docs/capture.md#what-a-tenant-state-request-contains)
to the infra-workflows project. Do not edit the state repository from your
project.

## 2. Prepare the OpenTofu root

Put infrastructure in one root at `infra/` and keep the default local backend.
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
state repository's SOPS config; see [OpenTofu execution](docs/adapters.md).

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
---
Describe the permitted resources and effects, existing resources to adopt,
which tool owns each property, and any sensitive outputs and what they carry.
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
directory, store it, and keep a backup in the project's secret manager:

```sh
umask 077
age-keygen -o state.agekey
gh secret set INFRA_STATE_AGE_KEY --repo OWNER/REPO < state.agekey
gh variable set INFRA_STATE_AGE_RECIPIENT --repo OWNER/REPO --body "$(age-keygen -y state.agekey)"
rm state.agekey
```

The apply job encrypts the project's state for this recipient, the tenant's
state recipient, and the tenant's optional recovery recipient. `read-state`
uses the project's identity to decrypt it in the project's own jobs.

## 5. Add the workflow

This example workflow reads state, decides whether `infra/` changed, calls
`infra.yml@v1` (or `@stable`) when it did, and then runs the project's release.
Grant `id-token: write` on the calling `infra` job (GitHub
validates permissions at startup and cannot elevate them inside a reusable
workflow).

```yaml
name: Release
on:
  pull_request: {branches: [main]}
  push: {branches: [main]}
permissions: {}
jobs:
  prepare:
    runs-on: ubuntu-24.04
    permissions: {contents: read}
    outputs:
      state_commit: ${{ steps.state.outputs.commit }}
      infra_changed: ${{ steps.diff.outputs.infra_changed }}
    steps:
      - id: state
        uses: chispa-sideral/infra-workflows/.github/actions/read-state@v1
        with:
          state-repository: OWNER/infra-state
          app-client-id: ${{ vars.INFRA_STATE_READER_CLIENT_ID }}
          app-private-key: ${{ secrets.INFRA_STATE_READER_PRIVATE_KEY }}
          age-key: ${{ secrets.INFRA_STATE_AGE_KEY }}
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
    uses: chispa-sideral/infra-workflows/.github/workflows/infra.yml@v1
    with:
      state-commit: ${{ needs.prepare.outputs.state_commit }}
      project-age-recipient: ${{ vars.INFRA_STATE_AGE_RECIPIENT }}
      # Optional: select a custom runner pool when needed for private networks or IP allowlists.
      # runs-on: '{"group":"infra-workflows-machines","labels":["infra-workflows-machines"]}'
    secrets:
      bootstrap: ${{ secrets.INFRA_BOOTSTRAP }}
      project-inputs: ${{ secrets.INFRA_PROJECT_INPUTS }}

  release:
    needs: [prepare, infra]
    if: >-
      !cancelled() && github.event_name == 'push'
      && needs.prepare.result == 'success'
      && (needs.infra.result == 'success' || needs.infra.result == 'skipped')
    runs-on: ubuntu-24.04
    environment: production
    permissions: {contents: read}
    steps:
      - id: state
        uses: chispa-sideral/infra-workflows/.github/actions/read-state@v1
        with:
          state-repository: OWNER/infra-state
          app-client-id: ${{ vars.INFRA_STATE_READER_CLIENT_ID }}
          app-private-key: ${{ secrets.INFRA_STATE_READER_PRIVATE_KEY }}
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

- `state-repository` in `read-state` defaults to `${{ github.repository_owner }}/infra-state`; set it explicitly whenever an organization holds multiple state repositories (for example, company vs. personal).
- `read-state` needs a Linux x64 runner. Its `path` output exists only in the job that ran it; its `commit` and `blob` outputs can cross jobs.
- When the tenant sets `tailscale` in the state repository’s `config/settings.json`, preview and apply join its tailnet as ephemeral nodes. Grant `id-token: write` on the calling job. The tenant binds GitHub OIDC to the caller identity and `job_workflow_ref`, with no static Tailscale secrets.
- Set `with.tailscale: false` when this consumer does not need the tailnet, for example on unprivileged container runners that cannot start `tailscaled`. Preview and apply then skip the join. The default is `true`.
- Set `with.tailscale-exit-node: true` to require the tenant’s configured exit node for both jobs. The default is `false`. Combining it with `tailscale: false` fails the run at the start of `trust-gate`. See [Tailscale connectivity](docs/bootstrap.md#tailscale-connectivity).
- `runs-on` defaults to `["ubuntu-24.04"]`. Pass a JSON runner label array or `{group, labels}` object when a tenant uses custom self-hosted runners.
- `INFRA_PROJECT_INPUTS` is optional and only for project-exclusive secret input variables. Omit `secrets.project-inputs` when the root needs none; see [OpenTofu execution](docs/adapters.md).
- Pin consumer workflows to the major tag `@v1` (or `@stable` if you want zero-touch major promotions).

## 6. Verify the first runs

Open a PR with the root, the lockfile and the signed scope. The infrastructure
call runs the trust gate, the preview and the scope gate, and posts one report
comment on the PR. A PR never applies. After merge, the push run plans again on
the admitted branch, applies the approved saved plan, publishes the new state
and runs the release. [Usage](docs/usage.md) explains gates, outputs, failures
and recovery.

## Optional examples

- [Project credentials](docs/consumers/credentials.md)
- [Cloudflare](docs/consumers/cloudflare.md)
- [Consumer deployments](docs/consumers/deployment.md)
- [Komodo](docs/consumers/komodo.md)
