# Intent and ownership

Infra-workflows lets projects manage resources with their own OpenTofu roots,
Ansible playbooks for on-premises Active Directory and record definitions for Odoo, even when a change
needs privileges the project should not exercise unreviewed.
The project declares its stacks and limits in a signed scope, and the shared workflow checks both source
and planned effects before applying.

Each tenant owns its private state repository (configuration, admitted signers,
SOPS-encrypted provider logins and encrypted consumer state), its GitHub Apps,
and its optional custom runners. Each consumer project owns its infrastructure
code, signed scope, project age identity and release workflow. Infra-workflows
owns the reusable reviewed workflow and Git state format.

## What belongs in this repository

Change this repository when an issue concerns the shared workflow, review
gates, state format or tenant configuration contract. Tenant credentials,
private organization and repository names, live operational records and
project examples never enter this public repository, its issues or its PRs.

## Tenant state repositories operated from this project

The tenants this project's maintainers administer have no project of their
own: their `<org>/infra-state` repositories are not registered as separate
projects in the maintainers' agent host (T3 Code). This project operates them.
A consumer project that needs a change in such a state repository, or in the
tenant machinery around it, [sends the request here](capture.md), and an agent
working in this project makes the change directly in the affected
`<org>/infra-state` repository, following [operator setup](bootstrap.md) and
[credentials and state encryption](machine-custody.md).

This covers the tenant side of the product:

- the state repository's `config/` on `main`: shared provider logins, admitted
  signers, `settings.json`, the reviewer credentials and the
  [key registry](broker.md#tenant-key-registry) that admits each repository;
- `.sops.yaml` recipients and re-encryption of `config/`, and admitting or
  removing a consumer repository in the key registry;
- the state repository itself, its rulesets and `state` branch, its GitHub
  Apps, and the tenant's registration with the [token broker](broker.md);
- bootstrapping a state repository for a new organization or trust domain.

The consumer keeps what it owns: its `infra/` root, signed scope, calling
workflow, project age identity, and the secrets and variables of its own
repository. A tenant administered by someone else operates its own state
repository from [operator setup](bootstrap.md); this project then only receives
requests about the product.
