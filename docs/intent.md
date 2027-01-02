# Intent and ownership

Infra-workflows lets projects manage resources with their own OpenTofu roots,
Ansible playbooks for on-premises Active Directory and record definitions for Odoo, even when a change
needs privileges the project should not exercise unreviewed.
The project declares its stacks and limits in a signed scope, and the shared workflow checks both source
and planned effects before applying.

## Who owns what

Infra-workflows owns the reusable reviewed workflow and the Git state format.
Everything else belongs either to the tenant or to one consumer repository.

### The tenant side

The tenant side is the private state repository `<org>/infra-state` and the
machinery around it. It owns the following and nothing more:

- **Provider logins, one per provider and phase for the whole tenant:** a
  read-only one in `config/providers-preview.sops.json` and a privileged one in
  `config/providers-apply.sops.json`, with the cloud identities behind them.
  Three kinds of login come from the [broker](broker.md) instead: an
  `integrations/github` token for each repository, the keys of `odoo` stacks and,
  in the phases the tenant [opts in to](bootstrap.md#issued-provider-logins), the
  Cloudflare token of a job.
- **The config plane and trust roots:** `config/allowed_signers`,
  `config/keys.json`, `config/settings.json`, `config/reviewer.sops.json`,
  `config/sentry.sops.json` and `.sops.yaml`; the tenant's GitHub Apps and
  their keys; its registration with the broker; the
  [identity that joins jobs to its tailnet](bootstrap.md#the-federated-identity);
  tenant-level credential issuers, such as the
  [Odoo action and infra-runner user](bootstrap.md#odoo-job-keys) and the
  [Cloudflare minter token](bootstrap.md#cloudflare-job-tokens); and its
  optional custom runners.
- **Encrypted consumer state and exports**, which `apply` writes to the `state`
  branch.

The state repository's own optional
[`infra/`](bootstrap.md#self-managed-infra-in-state-repo) manages those tenant
resources only.

### The consumer side

A consumer repository owns all of its own infrastructure, in its own `infra/`.
That includes its cloud resources, service accounts, custom IAM roles and
bindings, and the workload identity federation of its applications and CI. It
creates and changes them through `infra.yml@v2`, which uses the tenant's
provider logins. It also owns its signed scope, calling workflow, project age
identity, release workflow, and the secrets and variables of its repository.

Infrastructure that several consumers share belongs in the `infra/` of one
consumer repository. It never belongs in the state repository.

### The signed scope is closed

The frontmatter of `infra/scope.md` holds only what the core of this product
owns: which repository and branch may run, what runs, who receives outputs and
which other repositories get a token. From schema 4 on, these are all its fields:

- **Top level:** `schema_version`, `repository`, `repository_id`, `owner_id`,
  `ref`, `stacks`, `exports` and `grants`.
- **Each entry of `stacks`:** `id`, `adapter`, `path` and `providers`.

A provider, adapter or issuer never adds a field, whatever it needs. Each other
fact has a place already:

| What | Where |
| --- | --- |
| A limit on what a consumer may change | The scope's prose, which the gates read |
| Which resources, provider configurations and accounts a stack uses | The native source in `infra/` |
| Which logins and reviewers the tenant uses | The tenant's `config/` |
| How an issuer reaches its target, and as whom | The tenant's entry in the [broker's configuration](broker.md#configuration) |

A test of [the contract suite](../tests/contract/test_broker_wire.py) holds the
workflow and the broker to exactly these fields. Schemas 1 to 3 also have
`environment`, `infrastructure_path`, `reviewer`, `reviewers` and, on `odoo` stacks,
`odoo_user` and `runtime_keys`. They are accepted
[until every repository has moved](usage.md#move-a-scope-to-schema-4), and nothing is
added to them.

### Why the login is not the boundary

The signed `infra/scope.md`, the `trust-gate` and the `scope-gate` decide what
a consumer may change. The tenant's apply login is deliberately broader than
any one consumer needs.

Do not express a consumer's limits on the tenant side, as a login locked to one
repository or a custom role listing the resource types one consumer uses today.
Such a role is a second copy of the scope that no gate reviews, and every new
kind of resource then needs an operator to edit it by hand. State the limit in
the signed scope instead. The workflow refuses a login that
[names one repository](bootstrap.md#a-login-names-no-single-repository); the other
forms are left to review.

Two arrangements narrow access without that problem:

- Consumers of one state repository share a trust domain and its logins. A
  consumer that must not share them gets
  [its own state repository](bootstrap.md#2-create-github-apps-and-register-with-the-broker).
- A login that only one project uses is that project's own, passed as a
  [project input](adapters.md#project-exclusive-secret-inputs).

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

This covers [the tenant side](#the-tenant-side) and only that: its `config/`,
including admitting or removing a consumer repository in the
[key registry](broker.md#tenant-key-registry) and re-encrypting files for new
recipients; the state repository itself, with its rulesets and `state` branch;
and bootstrapping a state repository for a new organization or trust domain.

[The consumer side](#the-consumer-side) stays with the consumer, its cloud IAM
and workload federation included, even when the consumer asks for the change
here. A tenant administered by someone else operates its own state
repository from [operator setup](bootstrap.md); this project then only receives
requests about the product.
