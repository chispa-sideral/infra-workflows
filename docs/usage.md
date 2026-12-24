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
reviewer:
  adapter: codex
  model: gpt-5.4
exports:
  dev_credentials:
    - age1<host recipient>
  project_secret: []
```

Put the YAML between `---` delimiters and append the scope prose. The
frontmatter also accepts `exports` and one of `reviewer` or `reviewers`.
`infrastructure_path` is always `infra`. `environment` is required for schema
compatibility and otherwise unused; model environments in the root. Imports,
access grants and sensitive outputs are described in the prose, which the gates
review.

For automatic fallback, replace the single `reviewer` mapping with an
ordered list and sign the updated scope.

```yaml
reviewers:
  - claude/claude-sonnet-5-6:medium
  - codex/gpt-6.3-astra:medium
```

Each entry specifies `adapter/model:effort`. Use `low`, `medium` or `high`.
Each gate starts at the top. It advances on a confirmed rate limit or temporary
provider outage. An approval, rejection or escalation ends that review.
Missing or invalid decisions, authentication failures, unknown errors and
exhausted lists fail closed. The report shows the selected reviewer and why
earlier attempts were skipped.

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

`exports` maps sensitive OpenTofu output names to lists of public age
recipients (`age1...`). Omitting recipients for a declared export (leaving the
value empty or `[]`) defaults to the established state recipients
(`state_age_recipient`, `project-age-recipient`, and `recovery_recipient` when
configured). When explicit recipients are listed, `recovery_recipient` (if
configured) is included automatically so no exported output can land
unencrypted or unrecoverable. Declared outputs must be marked `sensitive = true`
in OpenTofu; preview and apply reject nonsensitive exports.

## Workflow interface

[`infra.yml`](../.github/workflows/infra.yml) takes:

| Input | Use |
| --- | --- |
| `project-age-recipient` | The project's public age recipient, normally `vars.INFRA_STATE_AGE_RECIPIENT`. Optional when the [state repository manages itself](bootstrap.md#self-managed-infra-in-state-repo). |
| `state-commit` | The `commit` output of `read-state` in the caller. PR previews plan against it. |
| `paths` | Optional include patterns for additional source files outside `infra/`. |
| `tailscale` | Boolean, default `false`. Set to `true` to join the tenant’s tailnet in preview and apply. The job fails before OpenTofu runs if the tenant does not configure Tailscale. |
| `tailscale-exit-node` | Boolean, default `false`. Set to `true` to join the tailnet, with or without `tailscale: true`, and route preview and apply through the tenant’s configured exit node. The job fails before OpenTofu runs if the exit node or Tailscale configuration is missing. |
| `runs-on` | Optional JSON runner selector (default `'["ubuntu-24.04"]'`). |
| `broker` | Required. The operator's `INFRA_BROKER` variable, passed as `${{ vars.INFRA_BROKER }}`. The release pins its digest, so only the operator's broker is ever contacted; see [token broker](broker.md#publish-the-broker-location). |
| `project-inputs` secret | Optional JSON map of project-exclusive secret input variables; see [OpenTofu execution](adapters.md). |

Tenants enable private connectivity with the optional `tailscale` block in
the pinned state repository's `config/settings.json`. A consumer joins only
when it passes `tailscale: true`, which keeps the usual internet route, or
`tailscale-exit-node: true`. Only `plans-preview` and `apply` join. Joining
needs a runner that can start `tailscaled`, which an unprivileged container
runner without `/dev/net/tun` or `CAP_NET_ADMIN` cannot.
See [Tailscale connectivity](bootstrap.md#tailscale-connectivity)
for the required caller and reusable workflow claim bindings.

The calling job must grant `id-token: write`: every managed job except
`report` uses its GitHub OIDC token to obtain its credentials from the broker.
There is no bootstrap secret to pass. The broker accepts the workflow only
when it is called as `infra.yml@v2`; a branch, a commit SHA, an exact version
tag or `@stable` is refused.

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

The tenant's default reviewer adapter (`claude` or `codex`), optional model,
optional consumer allowlist (`allowed`), and optional custom HTTPS endpoints
with explicit keyless access (`base_url` and `"auth": "none"`, top-level or
per-adapter under `adapters`) are configured in `<state-repo>`
`config/settings.json`, not in consumer workflow inputs. Consumers may override
the reviewer selection and effort via signed `infra/scope.md` frontmatter.

On a PR the base branch must match the signed ref, and the run stops after the
scope gate. A PR plan is never applied. A push to the admitted branch starts a
fresh preview and review against the current state, then applies the approved
saved plan. Runs on `push`, `workflow_dispatch` and `schedule` events can
apply. Previews and applies for one repository queue separately, so a preview
never displaces a pending apply.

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

Sensitive outputs stay in state and never become Actions outputs.

### Exported sensitive outputs

When `infra/scope.md` declares `exports`, `apply` encrypts each declared
sensitive output that OpenTofu produces using SOPS and age (binary JSON input,
so keys and values are encrypted together) and commits it alongside state on
the `state` branch at `outputs/<repository-id>/<output>.sops.json`.

- **When files are published or removed:** `apply` publishes when state changes
  or when an export's recipients or declared set change, and skips committing
  when both are unchanged. Stale export files are removed when an export is
  removed from `infra/scope.md` or is no longer produced by OpenTofu.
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

## Failures and recovery

When a merge changes state and then fails, apply publishes the partial state
and the job fails. Once the cause is fixed, rerun all jobs or push a fix; the
new attempt plans and reviews against the published state.

If Git publication itself fails — or if export validation or encryption fails
after state changed — the run keeps an encrypted `infra-state-recovery-*`
artifact for 14 days. An output-only publication failure (when state did not
change) creates no recovery artifact. Reconcile any recovery artifact with the
current state file before running apply again. Before applying, the workflow
checks that the consumer's state blob still matches the one in the review.
