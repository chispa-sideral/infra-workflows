---
name: infra-workflows-delivery
description: Deliver infra-workflows work. Repository changes follow docs/README.md; this skill adds how to make an authorized change in a tenant's infra-state repository from this project (tenant-level provider logins, signers, settings, SOPS recipients, consumer onboarding, a new organization's bootstrap), since a tenant state repository has no project of its own, and the rule against imperative infrastructure changes. Taking the request in uses infra-workflows-capture.
---

# Deliver infra-workflows work

An agent delivering a change to this repository, on the owner's request or a
lead's, uses `mafe-si:deliver-change` with
[the contributing section and judge notes](../../../docs/README.md#contribute-a-change)
as the project procedure. An agent given one bounded step of another agent's
change, or a request that changes no code here, does that step with the
project's tasks.

For the first kind, a merge to `main` runs the checks workflow and nothing
else: it publishes and deploys nothing. Callers run a moving release tag such
as `v2`, and the broker image is published only from a `broker-v*` tag, so
merging alone does not roll a change out to tenants;
[releases](../../../docs/releases.md#versioning-and-tags) do that separately.

A change in a tenant's state repository is the second kind. Nothing in this
repository changes, so it has no PR and no judge call here. The rest of this
skill is what the docs do not say about making one.

## What authorizes a tenant state change

The owner's request in this project, for the named change in the named state
repository. [infra-workflows-capture](../infra-workflows-capture/SKILL.md) holds
a request from another project's agent until then. The authorization covers
that state repository only: not the consumer's repository, its secrets or
variables, and not another tenant. It never covers cloud resources, IAM or
workload federation that serve a workload, for one consumer or shared by
several. Those [belong to a consumer](../../../docs/intent.md#the-consumer-side)
and change only through that consumer's own `infra/`. If the work turns out to
need such a change, stop and return that part to the requester.

A state repository's own `infra/` root is different: it declares tenant-level
resources only, and it changes through a PR in that repository and the two
gates, as
[self-managed `infra/`](../../../docs/bootstrap.md#self-managed-infra-in-state-repo)
describes.

## No imperative infrastructure changes

Never change infrastructure with a cloud CLI (`gcloud`, `az`, `aws` and the
like), a raw API call or a web console. A declarative path that is missing,
blocked or slower is a reason to stop and report, not to fall back. Read-only
inspection, and encrypting a value with a KMS key, change no infrastructure. The
only exceptions are the approved ones below.

**Approval of a result is not approval of a command.** When the owner approves
what a consumer or a tenant should end up with, that does not authorize an
imperative change to reach it.

Imperative operations are allowed only on these tenant-side surfaces, never on
infrastructure that serves a workload:

- commits to `config/*` and `.sops.yaml` in `<org>/infra-state`, and deleting a
  [retired stack's](../../../docs/usage.md#stacks) state file from its `state`
  branch;
- GitHub App creation, permissions, installation and key custody;
- the manual steps for the broker, its KMS keys and its issuers in
  [token broker](../../../docs/broker.md),
  [Odoo job keys](../../../docs/bootstrap.md#odoo-job-keys) and
  [Cloudflare job tokens](../../../docs/bootstrap.md#cloudflare-job-tokens);
- creating a state repository, its branches and rulesets and the tenant's
  `INFRA_BROKER` variable, and changing them while nothing declares them;
- the one-time bootstrap of a tenant-level provider login or
  [tailnet identity](../../../docs/bootstrap.md#the-federated-identity), or the
  repair or replacement of a broken or over-narrowed one, while no declarative
  path exists;
- the documented recovery of the broker, keys, state snapshots and Odoo
  journals.

Being on the list is not enough for an imperative change to a live system: a
cloud account, directory, tailnet, GitHub setting or any other provider, by
command, API call or console. Before making one, send the owner:

1. the words "imperative exception", with the exact commands or steps and what
   they change;
2. why no declarative path exists;
3. how the result becomes declared afterwards, normally an `import {}` block in
   the state repository's
   [`infra/`](../../../docs/bootstrap.md#self-managed-infra-in-state-repo), or
   why it cannot be.

Proceed only when the owner approves that exception as such. A command beyond
those approved needs its own approval. Otherwise stop and report the blocker.
Name every exception used in the final report, with what is still undeclared.

## Make the change

[Change config on a running tenant](../../../docs/bootstrap.md#change-config-on-a-running-tenant)
gives the file and SOPS operations; bootstrapping a state repository for a new
organization follows [operator setup](../../../docs/bootstrap.md) from the top.
What they leave to this project:

- **Working copy:** clone the state repository into `.scratch/` of this working
  tree and work there. Anywhere else in the tree, `just check` reads the
  tenant's files and a careless `git add` publishes them in this public
  repository. Remove the clone when the change is verified.
- **Identity:** the push to `main` uses the owner's own GitHub access as the
  tenant's administrator, and reports a bypassed ruleset; that is the expected
  path. Never route the change through the state App or a consumer's
  credentials. If the session's GitHub identity lacks administrator access to
  that repository, stop and tell the owner.
- **Private identity for SOPS:** this repository holds no key that decrypts a
  tenant's config, and the editing host may hold none either. When an
  operation needs one, look for a suitable operational identity through
  `mafe-si:manage-secrets`. Never ask to place an off-host recovery key on the
  editing host; when no operational identity is available, prepare everything
  that needs no key first (such as `.sops.yaml` edits) and have the owner run
  the `sops` step themselves.
- **Decrypted content:** to confirm a file survived re-encryption, list its
  top-level keys and its recipients. Never print or keep its values.
- **Scope of a login:** one per provider and phase for the whole tenant, as
  [provider logins](../../../docs/bootstrap.md#4-provider-logins-and-oidc)
  describes. Do not lock it to the consumer that asked or cut it down to that
  consumer's resource types.
- **Secret values for new logins:** prefer an OIDC
  [token file](../../../docs/bootstrap.md#github-oidc-token-files) profile,
  which stores none and gives OpenTofu one token for one audience. When a
  static secret is needed, request it through the host's private
  secret request (delivered as a file), delete the delivered file as soon as
  the operation ends, and say so in the report.
- **Order:** land `config/` on `main` while the tenant has no run in progress,
  then have the consumer rerun. A run that started earlier pinned the previous
  config: it stops at its next job and needs all jobs re-run.

## Check it and report

The consumer's next `infra.yml` run is the check. Do not rerun a consumer's
workflow from here unless the owner separately authorizes it (a non-PR rerun
can apply infrastructure); instead, report the landed config commit so the
requester reruns the job and returns the result. A PR run stops after the scope
gate, so say plainly that an apply login is untested until the consumer's first
run on its admitted branch.

A failure caused by something the consumer holds (its `INFRA_BROKER`
variable, its scope signature, its project age identity) goes back to the
requester with the job's error. Do not fix it in the consumer's repository.

Report to the requester and the owner: the state repository's config commit,
what changed, what was checked and what remains on the consumer's side. That
report stays in the thread. The commit message in the state repository can
name the consumer; nothing in this repository's issues, PRs, commits or files
names the tenant, the consumer or their cloud identifiers.

A product gap found on the way (a missing provider capability, an unclear
error) is captured as a tenant-neutral issue and is not built as part of the
tenant change.
