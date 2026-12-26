# Project documentation

Read [intent](intent.md), [usage](usage.md) and [architecture](architecture.md)
for the product. [Consumer setup](../CONSUMERS.md) covers callers. Optional
consumer examples cover [project credentials](consumers/credentials.md),
including an [in-repo SOPS file](consumers/credentials.md#example-an-in-repo-sops-file),
[SSH delivery](consumers/credentials.md#example-ssh-delivery-to-a-host) and an
[Odoo API key for an application](consumers/credentials.md#example-an-odoo-api-key-for-an-application),
[Cloudflare](consumers/cloudflare.md),
[deployments](consumers/deployment.md) and [Komodo](consumers/komodo.md).
[Operator setup](bootstrap.md) covers state-repository setup, SOPS config, OIDC
and custom runners. [Token broker](broker.md) covers the service that releases
each job's credentials: its configuration, deployment, key registry and
recovery. [Credentials and state encryption](machine-custody.md),
[Stacks and adapters](adapters.md), [execution references](execution-references.md)
and [releases and migration](releases.md) describe their interfaces.
[Verification](verification.md) owns the check command.

## Requests and tenant operations

[Requests and work records](capture.md) says what to send this project and
how, including changes to the tenant state repositories it
[operates](intent.md#tenant-state-repositories-operated-from-this-project).
Agents working in this project use two project skills under `.agents/skills/`:
[infra-workflows-capture](../.agents/skills/infra-workflows-capture/SKILL.md)
to take a request in, and
[infra-workflows-delivery](../.agents/skills/infra-workflows-delivery/SKILL.md)
to make an authorized change in a tenant's state repository.

## Contribute a change

Use `mafe-si:deliver-change`, pass this file as the project delivery procedure,
and record judge calls in `.scratch/judge.md`. Open a PR against `main` in
`chispa-sideral/infra-workflows`. Run `just check` (which runs
`uv run --script scripts/verify.py`, the same command CI runs) before pushing.
Agents run it, `just lint` and `just test` in a compute sandbox through
`mafe-si:use-compute`, never on the editing host;
[verification](verification.md#where-the-check-runs) says what the sandbox
needs. Changes to consumer-facing workflows require a coordinated release note
when their contract changes.

## Judge notes

- Require a different-model review for credentials and security boundaries.
- Review changes to `runtime.py`, `config.py`, `signed_scope.py`, `github.py`
  or `state_codec.py` in `components/workflow/infra_workflow/`,
  `components/workflow/jobs/review-gate/`,
  `components/workflow/jobs/github-provider/`, or the state read/write path
  for cross-consumer effects.
- Update the usage or operator page that owns a changed contract. Keep live
  observations and credential values out of product documentation.
- This repository is public and its project skills load in every agent
  session here. Tenant organization and repository names, cloud identifiers
  and other live operational details stay out of files, commits, PRs and
  issues.
- [capture.md](capture.md), [intent.md](intent.md) and the two skills under
  `.agents/skills/` state one request contract; a change to one is checked
  against the others.
