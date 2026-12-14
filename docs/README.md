# Project documentation

Read [intent](intent.md), [usage](usage.md) and [architecture](architecture.md)
for the product. [Consumer setup](../CONSUMERS.md) covers callers. Optional
consumer examples cover [project credentials](consumers/credentials.md),
including an [in-repo SOPS file](consumers/credentials.md#example-an-in-repo-sops-file)
and [SSH delivery](consumers/credentials.md#example-ssh-delivery-to-a-host),
[Cloudflare](consumers/cloudflare.md),
[deployments](consumers/deployment.md) and [Komodo](consumers/komodo.md).
[Operator setup](bootstrap.md) covers state-repository setup, SOPS config, OIDC
and custom runners. [Credentials and state encryption](machine-custody.md),
[OpenTofu execution](adapters.md), [execution references](execution-references.md)
and [releases and migration](releases.md) describe their interfaces.
[Verification](verification.md) owns the check command.

## Contribute a change

Use `mafe-si:deliver-change`, pass this file as the project delivery procedure,
and record judge calls in `.scratch/judge.md`. Open a PR against `main` in
`chispa-sideral/infra-workflows`. Run `just check` locally (which runs
`uv run --script scripts/verify.py`, the same command CI runs). Changes to
consumer-facing workflows require a coordinated release note when their
contract changes.

## Judge notes

- Require a different-model review for credentials and security boundaries.
- Review changes to `shared/runtime.py`, `shared/config.py`,
  `shared/signed_scope.py`, `shared/github.py`, `shared/state_codec.py`,
  `jobs/review-gate/`, `jobs/github-provider/`, or the state read/write path
  for cross-consumer effects.
- Update the usage or operator page that owns a changed contract. Keep live
  observations and credential values out of product documentation.
