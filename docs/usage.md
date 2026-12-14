# Usage

[Consumer setup](../CONSUMERS.md) shows how to wire the calling workflow.

## Signed scope

Keep `scope.md` and its detached SSH signature `scope.md.sig` in `infra/`.
The signed UTF-8 document names the repository, repository ID, owner ID and
admitted branch. It describes allowed effects for the whole root, including
imports, privileged resource changes, access grants and sensitive outputs. A
signer listed in the tenant's `<state-repo>` `config/allowed_signers` signs the
exact file with the `infra-workflows-scope` namespace:

```sh
ssh-keygen -Y sign -f /private/owner-signing-key -n infra-workflows-scope infra/scope.md
```

```yaml
schema_version: 3
repository: example/project
repository_id: '123'
owner_id: '456'
ref: refs/heads/main
environment: default
infrastructure_path: infra
```

Put the YAML between `---` delimiters and append the scope prose. The
frontmatter holds exactly these fields. `infrastructure_path` is always
`infra`. `environment` is required for schema compatibility and otherwise
unused; model environments in the root. Imports, access grants and sensitive
outputs are described in the prose, which the gates review.

## Workflow interface

[`infra.yml`](../.github/workflows/infra.yml) takes:

| Input | Use |
| --- | --- |
| `project-age-recipient` | The project's public age recipient, normally `vars.INFRA_STATE_AGE_RECIPIENT`. Optional when the [state repository manages itself](bootstrap.md#self-managed-infra-in-state-repo). |
| `state-commit` | The `commit` output of `read-state` in the caller. PR previews plan against it. |
| `paths` | Optional include patterns for additional source files outside `infra/`. |
| `tailscale-exit-node` | Boolean, default `false`. Set to `true` to route preview and apply through the tenant’s configured exit node. The job fails before OpenTofu runs if the exit node or Tailscale configuration is missing. |
| `runs-on` | Optional JSON runner selector (default `'["ubuntu-24.04"]'`). |
| `bootstrap` secret | Required JSON bootstrap credential (`INFRA_BOOTSTRAP`) for the tenant's state repository and age identity. |
| `project-inputs` secret | Optional JSON map of project-exclusive secret input variables; see [OpenTofu execution](adapters.md). |

Tenants enable private connectivity with the optional `tailscale` block in
the pinned state repository's `config/settings.json`. With the default input,
configured jobs join the tailnet and keep their usual internet route. Only
`plans-preview` and `apply` join. The caller grants `id-token: write` for
short-lived OIDC authentication. See [Tailscale connectivity](bootstrap.md#tailscale-connectivity)
for the required caller and reusable workflow claim bindings.

It returns `state-commit` and `state-blob` for the state that apply published,
and `outputs`, the root's nonsensitive outputs as JSON. All three are empty
when apply did not run.

## Gates, apply and report

The trust gate pins the state repository's `main` config commit, verifies the
signature against `config/allowed_signers`, checks the scope context against
the run, and reviews the source before it runs with provider credentials. The
preview plans against the selected state and saves the plan. The scope gate
reviews the redacted plan, including imports, moves, replacements, drift and
output changes, against the scope prose. Either gate can approve, reject or
escalate; only two approvals lead to apply.

The reviewer adapter (`claude`, `github-models`, or `codex`) and optional model
are configured in `<state-repo>` `config/settings.json`, not in consumer
workflow inputs.

On a PR the base branch must match the signed ref, and the run stops after the
scope gate. A PR plan is never applied. A push to the admitted branch starts a
fresh preview and review against the current state, then applies the approved
saved plan. Runs on `push`, `workflow_dispatch` and `schedule` events can
apply. Previews and applies for one repository queue separately, so a preview
never displaces a pending apply.

The report writes the run summary and keeps one comment on the PR, or on the
merged PR for a push run.

## State and outputs

Call `read-state` in each job that needs the file, passing `state-repository`
if your tenant does not use `<owner>/infra-state`. Its `path` output is a
private native state file in that job. Its `commit` and `blob` outputs can
cross job boundaries; pass `commit` back as an input to read the same snapshot
again. Read outputs from the file with `tofu output -state=PATH`:

```sh
tofu -chdir=infra output -state="$STATE" -raw hostname
```

Sensitive outputs stay in state and never become Actions outputs.

## Failures and recovery

When a merge changes state and then fails, apply publishes the partial state
and the job fails. Once the cause is fixed, rerun all jobs or push a fix; the
new attempt plans and reviews against the published state.

If Git publication itself fails, the run keeps an encrypted
`infra-state-recovery-*` artifact for 14 days. Reconcile it with the current
state file before running apply again. Before applying, the workflow checks
that the consumer's state blob still matches the one in the review.
