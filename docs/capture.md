# Requests and work records

Send infra-workflows two kinds of request, as its
[ownership boundary](intent.md) describes:

- **Product requests:** the shared workflow, review gates, state format,
  tenant configuration contract and these docs.
- **Tenant state requests:** a change in an `<org>/infra-state` repository that
  this project operates, or in the tenant machinery around it. Do not open a
  separate project for a state repository, and do not edit one from a consumer
  project.

Work that [belongs to the consumer](intent.md#the-consumer-side) stays with the
consumer and is declined here: its `infra/` root, signed scope, calling
workflow, project age identity, repository secrets and variables, and every
cloud resource, service account, custom role, IAM binding or workload identity
federation that serves a workload. When several consumers share one, it goes in
the `infra/` of one of them, never in the state repository.

## Cloud access: what to send and what to do yourself

| You need | Where it goes |
| --- | --- |
| A new cloud resource, service account, role, binding or workload federation, or a change to one | Your own `infra/`, within your signed scope, through `infra.yml@v2`. Not a request. |
| A kind of resource your signed scope does not cover | Your own `infra/scope.md`, signed again. Not a request. |
| A provider your tenant has no login for, in one phase or both | A tenant state request for a tenant-level login. |
| A tenant login that is broken: expired, revoked, refusing a repository the tenant has admitted, locked to one repository, or cut down to the resource types of one consumer | A tenant state request to repair it or replace it with a tenant-level one. |

For example, a request to add bucket permissions to a consumer's custom
role is declined. If the role serves its workload, the consumer changes it in
its own `infra/`. If the role is what limits the tenant's login, the request
to send is to replace that login, not to add one more permission to it.

## Where requests go

GitHub Issues in `chispa-sideral/infra-workflows` is the only work tracker, and
it is public. Knowledge belongs in [the docs home](README.md); work belongs in
issues.

- A product request becomes an issue, written in tenant-neutral terms.
- A tenant state request goes to an agent session of this project (from another
  project's agent, through `mafe-si:coordinate-projects`), not into an issue:
  it names private repositories. The requester keeps its own record and links
  nothing private here.

Intake records or holds a request; it does not start the change. A change in a
state repository can grant access to a tenant's shared credentials, so it
starts when the project's owner (acting as tenant administrator) asks for it in
this project. The requester gets the result back: what changed in the state
repository, the config commit, and what remains on the consumer's side.

## What a tenant state request contains

- The state repository (`<org>/infra-state`) and the consumer repository that
  shows the need. A provider login still serves the whole tenant.
- The operation, in the terms of [operator setup](bootstrap.md): for example
  add or replace a tenant-level provider login for one phase or both, admit a
  scope signer,
  admit a repository to the tenant or rotate its state identity in the
  [key registry](broker.md#tenant-key-registry), change `settings.json`, or
  bootstrap a state repository for a new organization.
- For a provider login, what is missing or broken about it at tenant level.
- The public values the operation needs: lowercase `namespace/name` provider
  addresses from the lockfile, variable names, OIDC client IDs and audiences,
  age recipients (`age1...`), SSH public keys.
- The run or PR that shows the need, and how to tell the change worked (for
  example the consumer's preview reaching `plans-preview`).

Never include secret values, private keys or tokens. Name where the tenant's
administrator can supply a secret value instead; it is asked for privately when
the change is made.

## What stays out of this repository

This repository is public. Tenant organization and repository names, cloud
account and project identifiers, service-account names, run links to private
repositories and other live operational details stay out of its issues, PRs,
commits and files. When a tenant state request reveals product work, the issue
describes the product gap without them.
