# Architecture

Each project owns `infra/`, its signed scope, which declares the
[stacks](adapters.md) in it, and its calling workflow. It
reads its state before deciding whether to call the infrastructure workflow,
and runs its own build, test and deploy jobs.

Infra-workflows owns [`read-state`](../.github/actions/read-state/action.yml),
[`github-token`](../.github/actions/github-token/action.yml), the
[Infrastructure workflow](../.github/workflows/infra.yml) and the
[token broker](broker.md), which an operator deploys once for its tenants.
The repository has two components that share no code: `components/workflow`
(the jobs and the `infra_workflow` package they run) and `components/broker`
(the `infra_broker` service and its image). They meet only over HTTP, and the
contract tests under `tests/contract` run the workflow's client and the
`github-token` action against the broker.

A project job that needs another repository, in its own organization or
another one the broker serves, calls `github-token`. The broker reads the
`grants` of that repository's signed `infra/scope.md`, verifies the signature
against the signers of that repository's own tenant, and mints a token for
that one repository when a grant names the calling job. See
[tokens for another repository](broker.md#tokens-for-another-repository).

Every job except `report` starts by exchanging its GitHub OIDC token at the
broker for a state-repository token and the age identities it may hold; there
is no static bootstrap secret. For a stack that an issuer module at the broker
serves, such as an `odoo` stack or an `opentofu` stack that declares its Cloudflare
permissions, the job also receives a login that exists for that stack and job
alone. Such a stack can act on another tenant of the broker when
[that tenant signed the scope too](broker.md#stacks-of-another-tenant).
[Responsibilities and boundaries](broker.md#responsibilities-and-boundaries) of
the broker say what its core owns, what an issuer module owns and when to add
one. The Odoo issuer calls a server action that ships as a stateman module in
`components/odoo`. A job reaches only a broker whose location the
workflow release lists for the exact ref it was called at: `v2` lists the
production broker and `v2-rc` the staging one, and each broker in turn admits
only its own ref. Each tenant
keeps one private state repository with two branches:
- `main` (protected, admin-only): holds `config/` (admitted signers, settings,
  the key registry that admits each repository, and SOPS-encrypted
  provider/reviewer/Sentry config).
- `state` (orphan branch): holds the encrypted state of each consumer's stacks,
  the default one in `state/<repository-id>-<owner>-<repo>.enc.tfstate` and any
  other under `state/<repository-id>/`.

| Job | Responsibility |
| --- | --- |
| `trust-gate` | Pin the state repository's `main` config commit the broker served, verify the signed scope against `config/allowed_signers`, and review the source packet before it runs with provider credentials. |
| `plans-preview` | Read tenant config at the pinned `main` commit and the consumer's state snapshot from the `state` branch, preview each stack in order, save the encrypted plans and publish redacted changes for review. |
| `scope-gate` | Review the plans of all stacks against the signed scope at the pinned config commit, with their state commit and blobs identified. |
| `apply` | On the admitted branch, check the pinned config commit, every saved plan and every state blob, then apply each stack's saved plan, or run its reviewed playbook, in order. Encrypt and publish each stack's changed state before the next starts, including partial results. |
| `report` | Publish the result to the Actions summary and PR. It holds the workflow token only and never calls the broker. |
| `failure-diagnostics` | Optionally send sanitized stage failures to Sentry when `config/sentry.sops.json` is configured. |

Every job, `report` included, runs on `inputs.runs-on` (default
`["ubuntu-24.04"]`), so a caller that selects its own runners needs no
GitHub-hosted runner to finish a run. On a self-hosted runner that includes the
`report` job's workflow token, which can write the PR comment. For private network connectivity or fixed egress
IPs, configure optional Tailscale OIDC (and optional `exit_node` routing) in
`<state-repo>` `config/settings.json`; both gates, `plans-preview` and `apply`
join the tenant tailnet as ephemeral nodes when the consumer passes
`tailscale: true` or `tailscale-exit-node: true`. Only `plans-preview` and
`apply` use the exit node. Alternatively, pass a custom runner selector in
`runs-on`. The approval binds the caller identity, `state_repository`,
`config_commit`, `workflow_repository`, source, and the digest of the review
document, which names every saved plan by its own digest. OpenTofu also
validates its saved plan when applying it. An `ansible.microsoft.ad` stack has
no plan to validate: its preview record takes the plan's place in the approval,
and apply runs the reviewed playbook again.

The merge concurrency group holds one execution per repository through
publication; later runs wait and never cancel it. Each PR has its own group, in
which a newer preview cancels the older one. A preview job that finds the PR's
head moved before that cancellation arrives fails and sets its `superseded`
output, which keeps `report` and `failure-diagnostics` from running. A preview
only reads state, and a PR run never applies, so a cancelled run cannot leave
state half written. The publisher compares all of the consumer's state blobs and fast-forwards
the `state` branch without touching `main`. If publication fails, the encrypted
recovery file remains available in the run for 14 days.
