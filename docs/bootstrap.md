# Operator setup

Each tenant (organization or trust domain) owns one private state repository,
its GitHub Apps, and its optional custom runners. The operator of the
[token broker](broker.md) registers the tenant there; no tenant stores a static
bootstrap credential. One organization may host multiple independent state
repositories (for example, company and personal trust domains): the broker
configuration assigns each repository of the second domain to its state
repository by repository ID.

A tenant's administrator performs this setup and every later change to the
state repository. For the tenants that the maintainers of infra-workflows
administer, an agent working in the infra-workflows project does it on
request; see
[tenant state repositories operated from this project](intent.md#tenant-state-repositories-operated-from-this-project).

## 1. Create the state repository

Create a private GitHub repository (for example, `OWNER/infra-state`) with two
branches:

- `main`: holds tenant configuration under `config/` and `.sops.yaml`.
  Protect `main` with a repository ruleset allowing only administrators to
  push, with **no bypass** for the state-writer GitHub App.
- `state` (orphan branch): holds encrypted consumer state files under `state/`.
  Allow fast-forward pushes from the state-writer App; block force-pushes and
  branch deletion.

Initialize the orphan `state` branch:

```sh
git checkout --orphan state
git rm -rf .
git commit --allow-empty -m "Initialize state branch"
git push -u origin state
```

## 2. Create GitHub Apps and register with the broker

1. **State App** (required): register a private GitHub App owned by the tenant
   with `Contents: Read & Write`, installed **only** on `OWNER/infra-state`.
   The broker mints every state-repository token from it, read-only except for
   `apply`, so no separate state-reader App is needed.
2. **Org Provider App** (only when consumers use the `integrations/github`
   OpenTofu provider, have an [`odoo` stack](#odoo-job-keys) or use a provider
   whose [login is issued](#issued-provider-logins), or a repository
   [grants tokens to other repositories](broker.md#tokens-for-another-repository)):
   register a private GitHub App, installed on those repositories and
   **never** on `OWNER/infra-state`.
   - For `integrations/github`: `Secrets`, `Environments` and `Administration`
     read/write (plus any
     [opt-in permission](#github-provider-optional-permissions)), installed on
     the consumer repositories.
   - For grants: `Contents: Read` and every permission a grant releases,
     installed on each repository that declares `grants`.
   - For `odoo` stacks and issued provider logins, another tenant's included:
     `Contents: Read`, installed on each consumer that has one, so that the broker
     can read its signed scope. The state repository's own stacks do not need the
     App.

   Register the App with the permissions of the uses the tenant has, and no
   others.
3. **Give the broker operator a private key of each App**: generate one in
   the App's settings for this purpose. The operator
   [imports it into Cloud KMS](broker.md#deploy) and records the App's Client
   ID in the broker configuration, and the downloaded file is deleted, so that
   key exists only in KMS.
4. **Config identity**: generate one classic X25519 age identity for the tenant's
   `config/*.sops.json`, wrap it for the broker and keep only its public
   recipient; see [tenant key registry](broker.md#tenant-key-registry).
5. **State identities**: generate and wrap one classic X25519 age identity per repository
   that will call `infra.yml`, the state repository included when it
   [manages itself](#self-managed-infra-in-state-repo). Infra-workflows derives
   each repository's `state_age_recipient` and saved-plan master key from its
   identity at runtime.
6. **Broker location**: set the operator's `INFRA_BROKER` value as an
   organization variable visible to the tenant's repositories. It is not a
   secret, and the workflow release accepts only the value the operator
   [published](broker.md#publish-the-broker-location).

A repository joins the tenant when its ID is added to `config/keys.json` and
leaves when the entry is removed. Create a separate state repository and
tenant entry for any separate trust domain.

### Personal GitHub accounts

A personal account is a tenant like any other, keyed by the account's owner
ID. It has no organization variables, so set `INFRA_BROKER` as a repository
variable on each consumer repository. Every repository has its own state
identity, as in an organization.

## 3. Populate `config/` on `main`

Create `.sops.yaml` on `main` targeting the public recipient of the tenant's
config identity and the off-host `recovery_recipient`. The broker releases the
config identity only to jobs, so an administrator edits these files with the
recovery identity, or approves
[a KMS unwrap](#change-config-on-a-running-tenant) by an operator.
The recovery identity also reads tenant data
[without the broker](broker.md#break-glass-recovery):

| File | Required | Purpose |
| --- | --- | --- |
| `config/allowed_signers` | Yes | Plain SSH public keys limited to `namespaces="infra-workflows-scope"`. |
| `config/keys.json` | Yes | Plain JSON [key registry](broker.md#tenant-key-registry): the wrapped config identity and, per admitted repository ID, its wrapped state identity. |
| `config/settings.json` | No | Plain JSON: optional [`tailscale`](#tailscale-connectivity), optional [`github_provider`](#github-provider-optional-permissions), optional [`request_ip`](#runner-addresses), optional [`issued_logins`](#issued-provider-logins), optional `recovery_recipient` (`age1...`), optional `workflow_repository` (default `chispa-sideral/infra-workflows`), optional `reviewer` (default `adapter`/`model`, optional `allowed` consumer `(adapter, model)` allowlist, and optional `base_url`/`auth` or per-adapter `adapters` keyless endpoints). |
| `config/providers-preview.sops.json` | No | SOPS-encrypted JSON map of shared provider logins for read-only planning. |
| `config/providers-apply.sops.json` | No | SOPS-encrypted JSON map of shared provider logins for apply. |
| `config/reviewer.sops.json` | When any authorized reviewer adapter uses vendor auth | SOPS-encrypted JSON holding `claude_oauth_token` or `anthropic_api_key` (not both) for `claude`, and/or `openai_api_key` for `codex`. Never decrypted when the selected adapter uses `base_url` with `"auth": "none"`. |
| `config/sentry.sops.json` | No | SOPS-encrypted JSON `{"dsn": "https://..."}` for optional failure diagnostics. |

## 4. Provider logins and OIDC

A provider login belongs to the tenant, not to a consumer. Each provider has one
login per phase, and every consumer whose stacks use that provider receives it:

- **Preview** can only read.
- **Apply** is privileged: it can manage what the tenant's consumers manage with
  that provider, including the service accounts, roles and workload federation
  they declare in their own `infra/`.
- **Limits on one consumer** go in its signed scope, which the two gates
  enforce. Do not lock the login to one repository or give it a custom role that
  lists one consumer's resource types; see
  [why the login is not the boundary](intent.md#why-the-login-is-not-the-boundary).

Creating the cloud identity behind the first login of a provider is a one-time
manual step when nothing can declare it yet. Afterwards, declare it in the state
repository's [own `infra/`](#self-managed-infra-in-state-repo) where that root
can manage it. [Tailscale](#create-the-first-login) is a worked example.

Each phase file (`config/providers-preview.sops.json` and
`config/providers-apply.sops.json`) maps lowercase `namespace/name` provider
addresses from a stack's OpenTofu lockfile, or the keys a stack of another
adapter lists under [`providers`](usage.md#stacks), to either `env` or `oidc`
variables:

```json
{
  "example/dns": {
    "env": {"DNS_API_TOKEN": "<token>"}
  },
  "example/service": {
    "oidc": {
      "SERVICE_CLIENT_ID": "example-client-id",
      "SERVICE_AUDIENCE": "example-audience"
    }
  }
}
```

Keep `integrations/github` out of these files
(`components/workflow/infra_workflow/providers.py` rejects it there). Ordinary
consumers receive a token of the tenant's Org Provider App
from the broker.

Prefer a [token file](#github-oidc-token-files) over a native `oidc` profile.
A native `oidc` profile hands the whole OpenTofu process the job's ability to
request GitHub OIDC tokens for any audience; a token file hands it one token
for one audience. No profile may use the broker's audience or the workload
identity audience the workflow uses to reach the broker, as an `audience` or
as an `oidc` value; the job fails on a selected profile that does.

Each profile holds exactly one nonempty map, `env` or `oidc`, validated when
that provider is selected by one of a consumer's stacks. Each stack receives
only the profiles it selected. Each value is a nonblank
single-line string of at most 4096 characters. Variable names match
`[A-Z][A-Z0-9_]*`, are not shared between two providers of one stack, and cannot
be a base process variable such as `PATH` or `HOME`, `ENV`, `SHELLOPTS`,
`CDPATH`, or start with `TF_`, `TOFU_`, `INFRA_`, `ACTIONS_`, `RUNNER_`,
`GITHUB_`, `GIT_`, `LD_`, `DYLD_`, `PYTHON`, `SSH_`, `BASH`, `NODE_`, `NPM_` or
`ANSIBLE_`. The job that
reads the file fails on a selected profile that breaks these rules.

### Issued provider logins

For some providers the broker can issue a login for each job, so that the tenant
stores none. `issued_logins` in `config/settings.json` opts the tenant in, for each
phase on its own:

```json
{
  "issued_logins": {
    "preview": ["cloudflare/cloudflare"],
    "apply": ["cloudflare/cloudflare"]
  }
}
```

- **Providers:** `cloudflare/cloudflare` is the only one so far. Set up
  [its issuer](#cloudflare-job-tokens) first. Every job fails on another name.
- **It is for the whole tenant.** In a listed phase, every `opentofu` stack whose
  lockfile has the provider gets the issued login, and its profile in
  `config/providers-<phase>.sops.json` is ignored. Nothing falls back to that
  profile: when the broker cannot issue the login, the job fails at bootstrap.
- **A phase that is not listed** keeps the profile.
- **Other tenants:** the list says nothing about them. A repository of another tenant
  gets a login here in both phases, listed or not, once the issuer is set up and
  [this tenant endorsed](broker.md#logins-of-another-tenant) its scope.
- **When to add it:** an earlier workflow release refuses the field and fails every
  job, so add it only [after `v2` has moved](releases.md#switch-a-tenant-to-issued-cloudflare-logins).

### A login names no single repository

A selected profile that names one GitHub repository fails the job before any
tool starts, whichever consumer runs it. The error gives the provider, not the
value. Refused are:

- **in any value:** a GitHub OIDC subject of one repository, such as
  `repo:OWNER/REPO:environment:machines-executor`, with or without the
  `@<id>` parts;
- **in an `audience` or an `oidc` value:** the URL of one repository,
  `https://github.com/OWNER/REPO`.

Both are also found inside a JSON value. The state repository and the
`workflow_repository` of `config/settings.json` may be named, and so may all
repositories of an owner (`repo:OWNER/*`, `https://github.com/OWNER`) or those
that match a wildcard (`repo:OWNER/app-*`). To fix a refused profile, give the
login an audience or subject that every consumer of the tenant shares. If only
one project uses the login, pass it as a
[project input](adapters.md#project-exclusive-secret-inputs) instead.

The check refuses only what is certain to name one repository. Review each
`config/` commit for what it cannot see:

- **Other consumer-specific values:** a resource, role or branch name, a
  cluster host, a tag, an exit node or a reviewer endpoint. A tenant-wide
  value can look the same.
- **The cloud side:** the trust rule and the role behind the login, which
  `config/` does not hold.
- **What the run does not use:** a profile no stack selects, and
  `config/providers-apply.sops.json` in a PR run, which never applies.
- **Other files:** `config/reviewer.sops.json`, `config/sentry.sops.json` and
  `config/allowed_signers`. `config/keys.json` lists repositories by design.

### Active Directory logins

An [`ansible.microsoft.ad`](adapters.md#the-ansiblemicrosoftad-adapter) stack
logs in over PSRP, to a domain controller or to a domain member that has the
ActiveDirectory PowerShell module, with two domain accounts: one that can
only read, for preview, and one that can write in the managed organizational
unit, for apply. Give both phase files the same key and variable names, each
with its own account:

```json
{
  "microsoft/ad": {
    "env": {"AD_USERNAME": "infra-preview@example.com", "AD_PASSWORD": "<password>"}
  }
}
```

The key and the names are your choice; the consumer's signed scope lists the
key and its inventory reads the variables. A stack that lists it with an `oidc`
or token-file profile is refused. Any consumer of the tenant whose signed scope
lists a shared key receives it. Do not pass a directory login through
[`project-inputs`](adapters.md#project-exclusive-secret-inputs): preview and
apply receive the same inputs, so preview would hold the write account.

On the domain, as its administrator:

1. **Transport:** give that Windows host an HTTPS listener for WinRM (port
   5986) with a certificate the runner can validate. For a private authority,
   commit its public certificate to the stack and set `ansible_psrp_ca_cert`
   in the inventory; do not turn validation off. Restrict the port to the
   runners' network, such as the [Tailscale](#tailscale-connectivity) tags.
2. **Both accounts:** ordinary domain users, members of the host's built-in
   `Remote Management Users` group, which the default PowerShell endpoint admits
   without administrator rights. On a domain controller that group covers every
   domain controller. If the endpoint's permissions were changed, admit both
   accounts there (`Set-PSSessionConfiguration`), and check with
   `Enter-PSSession` that each can connect. The documented setup uses NTLM, so
   keep both accounts out of `Protected Users`.
3. **Preview:** no other group and no delegated right. A domain user can read
   most of the directory, which is enough for a preview. Check that
   `ms-DS-MachineAccountQuota` is `0`: its default lets every domain user add
   computers.
4. **Apply:** delegate the managed organizational unit only, for the object
   classes and rights the tenant's playbooks need. This example lets the
   account create and delete users and groups there, and gives it full control
   (`GA`) of those users and groups, including their passwords and permissions.
   Grant less when those playbooks do less:

   ```powershell
   $ou = "OU=Managed,DC=example,DC=com"
   dsacls $ou /I:T /G "EXAMPLE\infra-apply:CCDC;user" "EXAMPLE\infra-apply:CCDC;group"
   dsacls $ou /I:S /G "EXAMPLE\infra-apply:GA;;user" "EXAMPLE\infra-apply:GA;;group"
   ```

   Never use a member of `Domain Admins` or another protected group.

Before relying on it, run the stack against a test organizational unit: the
preview must show the change, the preview account must be refused when it tries
to write, and the apply account must be refused outside the unit.

### GitHub provider optional permissions

By default, the broker grants only `Secrets`, `Environments`, and
`Administration` (`read` in `plans-preview`, `write` in `apply`) when minting
an `integrations/github` token. Tenants can opt in to additional repository
permissions in `config/settings.json`, by name and without a level:

```json
{
  "github_provider": {
    "permissions": ["actions", "pages"]
  }
}
```

| Value | Needed for | `plans-preview` | `apply` | Org Provider App permission |
| --- | --- | --- | --- | --- |
| `"actions"` | Refreshing a `github_repository_environment` of a private repository, which otherwise fails with `403 Resource not accessible by integration` | `read` | `read` | `Actions: Read` |
| `"pages"` | `github_repository_pages` | `read` | `write` | `Pages: Read & Write` |

- **Allowed values:** only those in the table. The broker and the workflow each
  refuse an unknown or duplicate value, so the job fails.
- **`actions` is read-only:** no job ever receives `actions: write`, which
  could dispatch, rerun and cancel workflows, even if the App has it. Grant the
  App `Actions: Read` only. Read access covers the repository's workflow runs,
  logs and artifacts.
- **Tenant-wide scope and prerequisites:** opt-in permissions apply to every
  ordinary consumer using `integrations/github` in the tenant, including
  consumers that do not need them. Grant the permission in the table to the
  tenant's Org Provider App and approve it on the installation before adding
  the value to `config/settings.json`; otherwise GitHub rejects token minting
  and the job fails at bootstrap with `app_permission`.
- **Rollout compatibility:** a workflow release that does not know
  `github_provider` or one of its values fails every job of its callers, even
  when provider login is skipped. Before adding one, move every caller sharing
  that `config/settings.json` (including self-managed state repositories) to a
  release that accepts it. No `v1` release accepts `"actions"`, so callers on
  `@v1` or `@stable` move to `@v2` first. For `"actions"`, follow
  [the rollout order](releases.md#opt-in-to-actions).

### GitHub OIDC token files

For a provider that reads a subject token from disk, add both `audience`
and `token_file` alongside `oidc`. The audience follows the value rules
above. Choose a new variable name for `token_file` under the same naming
and uniqueness rules as the map keys. The workflow sets that variable to
an absolute path and replaces its literal `${VARIABLE}` placeholder in
this profile's values only. It does not expand other environment variables.

For Google Workload Identity Federation, replace the placeholders below
with your workload identity pool provider's resource name. This example
uses direct resource access and Google's default allowed audience. The
GitHub token audience includes `https:`, while the Google credential's
audience starts with `//`.

```json
{
  "hashicorp/google": {
    "audience": "https://iam.googleapis.com/projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/POOL/providers/PROVIDER",
    "token_file": "GOOGLE_SUBJECT_TOKEN_FILE",
    "oidc": {
      "GOOGLE_CREDENTIALS": "{\"type\":\"external_account\",\"audience\":\"//iam.googleapis.com/projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/POOL/providers/PROVIDER\",\"subject_token_type\":\"urn:ietf:params:oauth:token-type:jwt\",\"token_url\":\"https://sts.googleapis.com/v1/token\",\"credential_source\":{\"file\":\"${GOOGLE_SUBJECT_TOKEN_FILE}\"}}"
    }
  }
}
```

The workflow requests a fresh token immediately before each `plan` or
`apply`, writes it to a private file (0600) outside the source tree and
removes it when the command exits, including on failure. Only that command
and its children receive the file profile's variables. All providers in
the command share the environment. A separate native `oidc` profile still
enables GitHub token-request variables for the whole OpenTofu process.

The GitHub token expires in minutes and the workflow does not refresh it
during the command. Even within the 20-minute command timeout, a provider
that first exchanges the token late or needs another exchange can fail.
Use native OIDC when the provider needs to request fresh tokens itself.

### Tailscale provider logins

Consumers that manage Tailscale resources from their own `infra/`, such as the
OAuth client of a Kubernetes operator, need the tenant to have a
`tailscale/tailscale` login. This is not
[the identity that joins jobs to the tailnet](#the-federated-identity), and the
login alone does not need `tailscale: true`: the provider calls Tailscale's
public API.

Like every provider login, it is one per phase for the whole tenant. If the
phase files already have a `tailscale/tailscale` entry, it serves the next
consumer too: when it lacks a scope or a tag,
[widen its identity](#create-the-first-login) instead of replacing the entry.
Replace an identity that admits only one repository with
one that matches the rules below.

Use two federated identities for the issuer
`https://token.actions.githubusercontent.com`, one per phase:

| | Preview | Apply |
| --- | --- | --- |
| Subject | `repo:OWNER@<owner_id>/*:environment:machines-planner` | `repo:OWNER@<owner_id>/*:environment:machines-executor` |
| To manage OAuth clients | `oauth_keys:read` | `oauth_keys` |
| To manage federated identities, including these two | `federated_keys:read` | `federated_keys` |
| To give a client or an identity other scopes | nothing more | the same scopes, and a tag if they include `devices:core` or `auth_keys` |

- **Subject:** it matches every repository of the owner, the state repository
  included, in that phase's environment only. If some of them use another `sub`
  format, adapt the pattern as
  [the joining identity](#the-federated-identity) describes, and keep the
  environment in it.
- **Custom claim rules:** add the three rules of
  [the joining identity](#the-federated-identity), with the same values:
  `job_workflow_ref`, `repository_owner_id` and `runner_environment`. Do not add
  a rule that names one repository.
- **Several trust domains under one owner:** an identity takes a single subject
  pattern, so it cannot list repositories. Narrow the part before
  `:environment:` to a pattern that only this tenant's repositories match, the
  state repository included, such as a shared name prefix. Without one, managed
  jobs of the other domain can use this login too: the client ID is not a
  secret.
- **Scopes:** choose them for what the tenant's consumers manage, not only for
  the consumer that asked first. For other kinds of resource, add the matching
  [Tailscale scope](https://tailscale.com/kb/1623/trust-credentials), its
  `:read` form for preview.
- **Tag:** give the apply identity a tag that covers the tags consumers assign:
  that tag itself, or one that owns them under `tagOwners` in the tailnet
  policy, which must define it first. Every consumer's
  apply can then use all of them; which ones a consumer may use goes in its
  signed scope.
- **Preview must read every kind of key that consumers manage.** When Tailscale
  answers `404` for a key, the provider treats it as deleted and plans a new
  one, so each apply can create another long-lived client. After the first
  apply, check that a second preview shows no change before anything else is
  applied.

The provider accepts `file:` values, so give it a
[token file](#github-oidc-token-files). Each phase file holds its own
identity's client ID:

```json
{
  "tailscale/tailscale": {
    "audience": "api.tailscale.com/EXAMPLE_CLIENT_ID",
    "token_file": "TAILSCALE_ID_TOKEN_FILE",
    "oidc": {
      "TAILSCALE_OAUTH_CLIENT_ID": "EXAMPLE_CLIENT_ID",
      "TAILSCALE_IDENTITY_TOKEN": "file:${TAILSCALE_ID_TOKEN_FILE}"
    }
  }
}
```

#### Create the first login

The two identities belong to the tenant, so the state repository's
[own `infra/`](#self-managed-infra-in-state-repo) declares them. That root uses
the same login, so it cannot log in to create the first pair. Break that loop
once:

1. The operator creates both identities, including the `federated_keys` scopes
   that step 3 needs, in the Tailscale admin console. To create them through
   the API instead, use an API access token that expires in one day, then revoke
   it. Do not pass it to the pipeline: it carries all of the operator's own
   permissions, and so would every phase that receives it.
2. The operator adds both logins to the phase files, as
   [a config change](#change-config-on-a-running-tenant).
3. The state repository declares both as `tailscale_federated_identity` in its
   `infra/`, with `import {}` blocks whose `id` is the client ID. Its signed
   scope must authorize the import and should forbid replacing or destroying
   them: a replaced identity has a new client ID, which the phase files do not
   hold, so every consumer's Tailscale stacks are locked out.

From then on the identities change through PRs in the state repository, with one
exception: the apply identity can hand out only the scopes and tags it holds. To
give it a new one, the operator widens it in Tailscale first, then the state
repository's `infra/` declares the same.

Consumers declare only their own Tailscale resources, in their own `infra/`.
Every consumer that uses the provider receives this login, and its reach is the
whole tailnet:

- **`federated_keys`** can change the trust rule of any federated identity or
  delete it, these two and [the joining identity](#the-federated-identity)
  included, and can create one that admits callers outside `infra.yml`.
- **`oauth_keys`** can change or delete any OAuth client, and can create one
  whose secret does not expire.

As with any login, what limits a consumer is its signed scope and the two gates.
Have that scope name the clients, identities, scopes and tags the consumer
manages, and never an identity of the tenant.

### Odoo job keys

A repository with an `odoo` [stack](usage.md#the-odoo-user-of-a-stack) needs no
`ODOO_*` login in the provider files. The broker issues an Odoo API key for each
such stack of a job; [the Odoo issuer](broker.md#the-odoo-issuer) describes how. The same
action mints the [runtime keys](usage.md#runtime-keys) that consumers declare for
their applications. The setup
in the tenant's Odoo 18 is one server action, one cron and two users. The action
and the cron ship with this project as a `@godoo-dev/stateman` module,
[`job-keys.mjs`](../components/odoo/job-keys.mjs).

Keep the two users separate, and use neither as a person's account:

| User | Rights | Used by |
| --- | --- | --- |
| Broker account | Internal user without administrator rights, with password login over RPC. | The broker, only to run the server action. The action refuses to mint a key for it. |
| Infra-runner user | Internal user with **Administration / Settings** and **Extra Rights / Contact Creation** rights, without a password. | `odoo` stacks, which [run as it](usage.md#the-odoo-user-of-a-stack) and receive a key for each job. |

1. **Broker account.** Create the internal Odoo user the broker logs in as and
   note its numeric user ID. Password login over RPC must work for it, so without
   two-factor authentication. The action accepts calls from this user ID only.
   Whoever holds its password can obtain a key of any other user, so use it for
   nothing broader.
2. **Resources.** In `OWNER/infra-state`, create a directory for the stack, such
   as `infra/odoo`. Copy `job-keys.mjs` there from the release tag in use, and
   beside it write `resources.mjs`, which also declares the infra-runner user:
   ```js
   import { lookup, resource } from '@godoo-dev/stateman';
   import { jobKeys } from './job-keys.mjs';

   export const resources = [
     ...jobKeys({ brokerUserId: 123 }),
     resource('res.users', 'infra_workflows.runner_user', {
       name: 'Infra runner',
       login: 'infra-runner@example.com',
       groups_id: [
         lookup('res.groups', { full_name: 'Administration / Settings' }),
         lookup('res.groups', { full_name: 'Extra Rights / Contact Creation' }),
       ],
     }),
   ];
   ```
   The lookups match each group's English name. They name
   `base.group_system` and `base.group_partner_manager`. Creating a `res.users`
   record in Odoo 18 also creates its `res.partner` record, and Administration /
   Settings alone does not allow that. A stack that creates users as the
   infra-runner user fails without Contact Creation.
3. **First deployment, by hand.** The broker cannot mint until the action
   exists. A tenant administrator runs stateman once with an existing Odoo
   administrator login, from a machine that may hold it. This run creates the
   action, the cron and the infra-runner user. With Node.js 24, work in a copy of
   the stack directory outside the repository, so that nothing below is
   committed:
   ```sh
   mkdir odoo-setup && cd odoo-setup
   cp -r PATH_TO_INFRA_STATE/infra/odoo resources
   npm init --yes && npm install @godoo-dev/stateman@0.5.1
   ```
   Write `connection.mjs` there. The client reads the login from the
   environment:
   ```js
   import { createClient } from '@godoo-dev/client';
   import { createConnection } from '@godoo-dev/stateman';

   export default createConnection(await createClient(), { url: process.env.ODOO_URL });
   ```
   Then plan, read `plan.json`, and apply it:
   ```sh
   export ODOO_URL=https://ODOO_HOST ODOO_DB=ODOO_DATABASE ODOO_USER=ADMINISTRATOR_LOGIN
   read -rs ODOO_PASSWORD && export ODOO_PASSWORD
   npx stateman plan resources --connection ./connection.mjs --journal "$PWD/recovery.json" --out plan.json
   npx stateman apply plan.json --connection ./connection.mjs --journal "$PWD/recovery.json"
   npx stateman drift resources --connection ./connection.mjs --journal "$PWD/recovery.json"
   unset ODOO_PASSWORD
   ```
   `drift` must exit `0`. Check in Odoo that the scheduled action
   "infra-workflows: remove expired job keys" is active, and note the record ID
   of the server action "infra-workflows: job keys" and the user ID of the
   infra-runner user. The cron runs as the administrator who created it, and Odoo
   stops running it when that user is no longer an administrator; assign it to
   the infra-runner user now.
   Delete `plan.json`, and keep `recovery.json`.
4. **Broker.** Give the operator the origin, database, service login, action ID,
   the user ID of the infra-runner user as `job_user`
   and the [wrapped password](broker.md#wrap-an-issuers-secret) for the tenant's
   `issuers.odoo` [settings](broker.md#configuration). On a tenant that already runs
   `odoo` stacks, read [what setting `job_user` changes](broker.md#configuration)
   first.
5. **Org Provider App.** Install it with `Contents: Read` on each consumer with
   an `odoo` stack; the broker reads the signed scope with it. The state
   repository needs nothing more.
6. **Maintenance.** Declare the directory
   as an ordinary [`odoo` stack](adapters.md#the-odoo-adapter) of `OWNER/infra-state`, which maintains these
   records from then on. Only an administrator can edit server actions, so
   `job_user` has to be one. To update, copy the module from
   the new release tag in a reviewed pull request.

Every other `odoo` stack of the tenant runs as the infra-runner user too, so a
new consumer needs no Odoo setup of its own. Its jobs then hold administrator
keys, previews included.

An Odoo administrator can edit the action and so decide who gets a key. The
action's checks protect against every other user. To move the broker to another
account, change `brokerUserId` and the broker's settings together.

### Cloudflare job tokens

The broker can create a Cloudflare API token for each job, limited to the tenant's
runner addresses, in place of the `cloudflare/cloudflare` login in the provider
files. [The Cloudflare issuer](broker.md#the-cloudflare-issuer) describes what such a
token may do. One tenant has one Cloudflare account here.

1. **Runner addresses.** Declare [`request_ip`](#runner-addresses). Without it
   no token is issued.
2. **Minter token.** In the Cloudflare account, create an account-owned API token
   with `Account API Tokens: Edit` (`Account API Tokens Write` in the API) for
   that account. Cloudflare decides what it may pass on. This token can create a token
   with any permission it may pass on, so it goes to the broker's operator alone.
   Never put it in `config/`, in a provider file or in a repository.
3. **Limit the minter token to the broker,** when the operator has given the broker
   [a fixed address](broker.md#give-the-broker-a-fixed-address): set the token's
   client IP filter to that address. It is not one of the runner addresses, because
   the broker makes these calls. Without a fixed address, leave the filter off.
4. **Broker.** Give the operator the account ID and the
   [wrapped token](broker.md#wrap-an-issuers-secret) for the tenant's
   `issuers.cloudflare` [settings](broker.md#configuration).
5. **Org Provider App.** Install it with `Contents: Read` on each consumer whose
   stacks use the provider; the broker reads the signed scope with it. A consumer
   without it fails at bootstrap with `provider` or `installation` once the tenant
   opts in. The state repository needs nothing more.
6. **Opt in to `preview`** in [`issued_logins`](#issued-provider-logins) and let every
   consumer's next pull request run. When Cloudflare refuses the full set of groups,
   the job fails at bootstrap with `cloudflare`: have the operator name the groups in
   `permissions`.
7. **Opt in to `apply`,** then remove the provider from both provider files and delete
   the static tokens in Cloudflare.

**Keep a shared login for `apply`** when a stack of the tenant manages
`cloudflare_account_token` resources, for example the token an application uses at run
time. No issued token can manage API tokens. Opt in to `preview` alone, and keep in
`config/providers-apply.sops.json` a token created in the dashboard, with its client IP
filter set to the [runner addresses](#runner-addresses). A repository of another tenant
whose scope this tenant endorsed still applies with an issued token.

To let a repository of another tenant act on this tenant's account, take steps 2 to
4 and sign
[an endorsement](usage.md#another-tenants-cloudflare-account) of that repository's
scope. Read [what that means](broker.md#logins-of-another-tenant) first.

### Runner addresses

`request_ip` in `config/settings.json` lists the public addresses from which the
tenant's preview and apply jobs reach the internet:

```json
{
  "request_ip": ["EXIT_NODE_IPV4/32", "EXIT_NODE_IPV6_PREFIX/64"]
}
```

- **Used by** the [Cloudflare issuer](broker.md#the-cloudflare-issuer), which
  limits every token to these addresses. It is optional, and nothing else reads
  it.
- **Values:** 1 to 32 distinct public CIDR blocks, each written as its network
  address and prefix (`/32` for one IPv4 address). IPv4 blocks are `/16` or longer, IPv6
  blocks `/32` or longer. Every job fails on another value.
- **GitHub-hosted runners have no fixed address.** Route them through an
  [exit node](#tailscale-connectivity), which needs `tailscale-exit-node: true` in
  the caller, or use [custom runners](#5-optional-custom-runners) behind a fixed
  one. List the IPv6 addresses too if jobs can use them: Cloudflare refuses a
  token from an address that is not listed.
- **In another tenant's account** the same addresses apply: a token for
  [another tenant's account](usage.md#another-tenants-cloudflare-account) is limited to
  the calling tenant's `request_ip`. That tenant trusts this list, so keep it as narrow
  as the jobs' real egress.
- **When to add it:** a workflow release before `v2.4.0` refuses the field and fails
  every job.

### Repair an Odoo recovery journal

An `odoo` stack's [journal](adapters.md#the-recovery-journal) can stop every later
preview of that stack in two ways. The tenant administrator settles them, with write access to the `state` branch and an identity that decrypts it,
normally the recovery identity.

- **`RECOVERY_REQUIRED: Uncertain create for XML_ID`:** a creation was started and
  the journal has no record ID for it. Releases before v2.2.0 also left such an
  entry when Odoo plainly refused the record. Look for the record in Odoo.
- **`RECOVERY_TARGET`:** the URL or name of the stack's database changed.

Let running workflow runs finish. Then, in a private directory outside any
repository, decrypt `state/<repository-id>/<stack-id>.sops.json` of the `state`
branch:

```sh
SOPS_AGE_KEY_FILE=recovery.agekey sops --config /dev/null decrypt \
  --input-type json --output-type binary STACK_ID.sops.json > recovery.json
```

Every entry has a `state`; `complete` and `refused` ones need no attention.

- **Uncertain creation, no record in Odoo:** delete the entry.
- **Uncertain creation, the record exists:** set `"state": "record-created"` and
  add its `"id"`. The next preview shows that the stack adopts this record.
- **Changed database:** settle uncertain entries first. When all are
  `complete` or `refused`, delete the journal from the `state` branch instead of
  editing it; the records keep their XML IDs. In a different database, not only a
  renamed or moved one, the stack starts from what that database holds.

Encrypt an edited journal again for all the recipients the workflow uses, as in
[re-encrypt a state snapshot](broker.md#re-encrypt-a-state-snapshot), which also
says how to publish the file. Then delete the plaintext and start a new run.

```sh
sops --config /dev/null encrypt --age STATE_RECIPIENT,RECOVERY_RECIPIENT,PROJECT_AGE_RECIPIENT \
  --input-type binary --output-type json recovery.json > STACK_ID.sops.json
```

### Tailscale connectivity

Create a Tailscale federated identity for the GitHub Actions issuer
(`https://token.actions.githubusercontent.com`). Grant writable `auth_keys`
scope for the CI tags. Set its subject and claim rules as
[the federated identity](#the-federated-identity) describes. Tailnet policy
controls which private services and exit nodes those tags can reach.

Add the public client ID and authorized tags to `config/settings.json` on
the state repository's protected `main`.

```json
{
  "tailscale": {
    "oauth_client_id": "example-client-id",
    "tags": ["tag:ci"],
    "exit_node": "egress.example.ts.net"
  }
}
```

The optional `audience` defaults to Tailscale's generated
`api.tailscale.com/<oauth_client_id>`. Set it explicitly for a custom audience.
It may not be the broker's audience or the workload identity audience the
workflow uses to reach the broker, and it may not
[name one repository](#a-login-names-no-single-repository): every job that joins
fails before it requests the token.
When a consumer opts in, `trust-gate`, `plans-preview`, `scope-gate` and `apply`
each join as an ephemeral node using GitHub OIDC. No static Tailscale secret is
needed. The gates join so that they can reach a
[reviewer endpoint](#custom-https-endpoint-with-explicit-keyless-access) on the tailnet.

To use fixed egress, configure `exit_node` with
the approved exit node's Tailscale IP or hostname, include any tag required by
tailnet policy to use that exit node in `tags`, and pass
`tailscale-exit-node: true` to `infra.yml`. Only `plans-preview` and `apply`
route through the exit node. The gates join without it: they reach a tailnet
reviewer directly, and their other traffic, to GitHub, npm and a vendor's
reviewer API, keeps the runner's own route. A reviewer that admits only the
exit node's address is therefore not reachable from the gates.

The setting makes the tailnet available to every consumer in the tenant but
joins none of them. A consumer opts in by passing `tailscale: true` to
`infra.yml`, or `tailscale-exit-node: true` for exit-node routing. That is the
caller's choice, so do not rely on the join or on exit-node egress as an access
control over consumers. A reviewer `base_url` on the tailnet does not make the
gates join by itself.

#### The federated identity

The tenant settings hold one client ID, so one identity admits all four jobs.
Their GitHub OIDC tokens carry these subjects:

| Job | End of `sub` |
| --- | --- |
| `plans-preview` | `:environment:machines-planner` |
| `apply` | `:environment:machines-executor` |
| `trust-gate`, `scope-gate` on a pull request | `:pull_request` |
| `trust-gate`, `scope-gate` on a push, a dispatch or a schedule | `:ref:refs/heads/BRANCH` |

The gates have no environment on purpose: with one, they would match the cloud
trust rules and the broker releases meant for the planner or the executor. An
identity whose subject names only the environments therefore refuses the gates,
and the run stops in `trust-gate`. Configure the identity with:

- **Subject:** `repo:OWNER@<owner_id>/*`, which covers the four forms above in
  every repository of the owner.
- **Custom claim rules, all three:**
  - `job_workflow_ref` exactly
    `chispa-sideral/infra-workflows/.github/workflows/infra.yml@refs/tags/v2`.
    This rule is what keeps the identity narrow. Without it, any workflow in any
    repository of the owner could join the tailnet.
  - `repository_owner_id` exactly the owner's numeric ID.
  - `runner_environment` exactly `github-hosted`. Leave this rule out only if
    managed jobs also join from self-hosted runners.

Check the `sub` format of the owner's repositories first. Older repositories
use `repo:OWNER/REPO:...` without the IDs, unless they opted in to the
immutable format, and an organization can define its own template. If all of them
use the older format, the subject is `repo:OWNER/*`. If the owner has both, opt
the older ones in so that one subject matches them all. If you cannot, use
`repo:OWNER*/*`, and only together with the `repository_owner_id` rule: the
pattern alone also matches other owners whose name starts the same way.
Tailscale does not allow editing the `Subject` match after creation, so
[replace an existing identity](releases.md#v211--review-gates-join-the-tailnet)
instead.

What this admits:

- **A gate joins before anything is reviewed.** Whoever can push a branch to a
  consumer repository can open a pull request whose `trust-gate` joins. The gates
  execute no code from the consumer, and the reviewer runs without tools, so
  that person gets no connection of their own. A pull request from a fork gets no
  OIDC token, unless a private or internal repository enables "Send write tokens to
  workflows from pull requests"; keep that setting off.
- **All four jobs share the tags.** The gates can reach every service the tags
  can. Let the tags reach only services that authenticate their callers, or that
  any consumer's gate may use, such as a keyless reviewer endpoint. A joined job
  also accepts the subnet routes advertised to its tags and the tailnet's DNS
  settings, so a DNS server the tailnet imposes must be reachable from the tags.
- **The rules cover the owner, not one tenant.** If repositories of another trust
  domain share the owner, their managed jobs match this identity too.

### Cloud OIDC trust policies across major upgrades

Always bind cloud OIDC trust policies to **both** the tenant's caller identity
(`sub` / `repository_owner_id` + environment `machines-planner` or
`machines-executor`) **and** `job_workflow_ref`. Never trust `job_workflow_ref`
alone on a public reusable workflow. The
[Tailscale identity](#the-federated-identity) is the one exception to the
environment: it also admits the gates, which have none. Do not widen a cloud
provider's rule the same way; the gates need no provider login.

The rule behind a shared provider login admits the tenant's consumers, so do not
pin it to one repository. Where a cloud matches only exact subjects, add one
trust entry per admitted repository to the same identity. A rule that matches
the owner admits every `infra.yml@v2` job of that owner in that environment, and
the broker releases the tenant's configuration only to repositories in
`config/keys.json`. When one owner has several trust domains, name each domain's
repositories in its rule instead of the owner alone.

Bind `job_workflow_ref` to exactly
`chispa-sideral/infra-workflows/.github/workflows/infra.yml@refs/tags/v2`
(with the tag protected by a tag ruleset), in wildcard-capable systems (AWS
IAM, GCP WIF, Tailscale WIF) as much as in exact-match ones (standard Azure
Entra FIC, GitHub runner-group `selected_workflows`). From `v2` on, the broker
accepts only `infra.yml@v2`, so `@stable`, exact version tags, branches and
commit SHAs cannot run the managed jobs.

Do not keep a `refs/tags/v*` wildcard or a `v1` or `stable` rule once a tenant
has migrated: those rules still trust the `v1` workflow, which takes its
bootstrap credential from the caller. A tenant that is mid-migration lists
both exact refs until its last caller has moved.

## Change config on a running tenant

Adding a shared provider login, admitting a signer, admitting a consumer
repository (its ID and wrapped state identity in `config/keys.json`) or
changing `settings.json` is a commit to `config/` or `.sops.yaml`
on the state repository's `main`, pushed with administrator access. The state
App cannot write there.

A consumer that starts to manage another kind of resource with a provider the
tenant already has needs no change here. It changes its own `infra/` and, when
its limits do not cover the resource, its signed scope.

- **When it takes effect:** each run pins the `main` commit when its trust gate
  starts. A run that is still in progress when `main` changes stops at its next
  job, because the broker then serves a newer commit than the one pinned; use
  **Re-run all jobs**. Land config changes while no run is in progress.
- **Which job reads what:** the gates load `config/allowed_signers` and
  `config/settings.json` (and decrypt `config/reviewer.sops.json` only when
  the selected adapter uses vendor credentials rather than a custom `base_url`
  with `"auth": "none"`); `plans-preview` reads
  `config/providers-preview.sops.json`; `apply` reads
  `config/providers-apply.sops.json`. A PR never applies, so a PR run does not
  exercise a new apply login; the first push to the admitted branch does.
- **A new encrypted file** needs only the public recipients in `.sops.yaml`:
  write the JSON, then `sops --encrypt --in-place config/<name>.sops.json`.
- **Editing an existing file or changing the recipient list** needs a private
  identity that is already a recipient. The broker releases the config identity
  only to jobs, so the tenant administrator runs the `sops` step where the
  off-host recovery key is held, for example to change recipients:
  ```sh
  for f in config/*.sops.json; do sops updatekeys --yes "$f"; done
  ```
  Alternatively, with the tenant administrator's approval, an operator who may
  decrypt with the tenant's KMS key unwraps the `config` entry of
  `config/keys.json` with the same
  [additional authenticated data](broker.md#tenant-key-registry) and passes its
  `age_key` to `sops` as `SOPS_AGE_KEY` in that process only, never on disk or
  in output. Do not grant that decrypt access just for an edit: the same key
  also unwraps every repository's state identity and the issuers' secrets.
  When neither identity is available, recreate each file from the original
  secret values instead.
- **Removing a recipient:** `sops updatekeys` alone retains the existing data
  encryption key, so rotate the data key (`sops rotate --in-place <file>`)
  when removing a recipient. Earlier commits remain readable by the removed
  identity, so also rotate the credentials in those files when that identity is
  no longer trusted.

## Self-managed `infra/` in `<state-repo>`

This root declares [tenant-level resources](intent.md#the-tenant-side) only,
such as the cloud identities behind the provider logins and the Odoo job-key
action. Never add a consumer's resources, service accounts, roles or workload
federation; they belong in that consumer's `infra/`.

Complete the manual bootstrap first. Restrict write access, branch creation and
PR creation in this private repository to tenant administrators. Keep the state
App's push access limited to the orphan `state` branch. List this repository's
own ID in `config/keys.json` with its own state identity. Never install the Org
Provider App on this repository; the broker never mints its token for it.
If its root needs the GitHub provider, pass a repository-exclusive credential
through its stack's [`project-inputs`](adapters.md#project-exclusive-secret-inputs) and reference the corresponding sensitive
OpenTofu variable in the provider configuration.

A phase file holds one login per provider, so for a provider that consumers also
use, this root receives the same tenant-wide login they do. Only for a provider
that no consumer uses, bind the OIDC registration exclusively to the state
repository's applicable subject,
`repo:OWNER/<state-repo>:environment:machines-planner` or
`repo:OWNER/<state-repo>:environment:machines-executor`, alongside the
`job_workflow_ref` restriction above. Give the planner read-only access.

On `main`, add the `infra/` root and its [signed scope](usage.md#signed-scope).
To adopt a manually created federation registration or credential, declare its
resource and a native OpenTofu `import {}` block pairing the resource address
(`to`) with its provider-specific import ID (`id`). Explicitly authorize adoption
of those resources in the signed `infra/scope.md`. The gates review the import
plan and apply publishes the adopted state to this repository's `state` branch.

Use one job in `.github/workflows/infra.yml`. The state repository can omit
both `read-state` and `project-age-recipient`. Land `config/` changes on
`main` before opening an `infra/` PR that depends on them. The trust gate
reads signers and settings from the protected `main` commit.

```yaml
name: Infrastructure
on:
  pull_request:
    branches: [main]
    paths: ['infra/**', '.github/workflows/**']
  push:
    branches: [main]
    paths: ['infra/**', '.github/workflows/**']
  workflow_dispatch:
jobs:
  infra:
    if: github.event_name == 'pull_request' || github.ref == 'refs/heads/main'
    permissions:
      contents: read
      actions: read
      pull-requests: write
      id-token: write
    uses: chispa-sideral/infra-workflows/.github/workflows/infra.yml@v2
    with:
      broker: ${{ vars.INFRA_BROKER }}
    secrets:
      project-inputs: ${{ secrets.INFRA_PROJECT_INPUTS }}
```

## 5. Optional custom runners

By default `infra.yml` runs on GitHub-hosted `ubuntu-24.04`. When a tenant
needs fixed egress IPs (for example, for its [`request_ip`](#runner-addresses)) or
private network connectivity, provision stateless Linux x64 self-hosted runners
and pass `runs-on` from the consumer workflow:

```yaml
with:
  runs-on: '{"group":"infra-workflows-machines","labels":["infra-workflows-machines"]}'
```

No host credential mount is required. Note that GitHub Actions restricts
organization self-hosted runner groups to reusable workflows owned by the same
organization.

The broker refuses a managed job on a self-hosted runner unless the operator
sets `self_hosted_runners` for the tenant in the
[broker configuration](broker.md#configuration). Ask for that only when the
organization disables repository-level self-hosted runners, restricts the
runner group to the repositories of this trust domain, and uses runners that
keep nothing between jobs: a job on a self-hosted runner receives the same
credentials, and whoever controls that runner can read them. `read-state` in a
consumer's own job is not affected.

That opt-in governs what the broker releases, nothing else. `report` runs on
the selected runners too and never calls the broker, so it runs there with or
without the opt-in, holding the workflow token that writes the PR comment
(`pull-requests: write`). Whoever controls a selected runner can therefore
write to the repository's pull requests and alter the report. The report is
informational and cannot authorize an apply, but select only runners you trust
with both.

## 6. Reviewer adapters

### Ordered reviewers

Both gates use the first selection defined by the signed scope, the tenant
and finally the shared workflow. A selection replaces the whole list.
To set a tenant order in `config/settings.json`, use the following form.

```json
{
  "reviewer": {
    "defaults": ["claude/claude-sonnet-5-6:medium", "codex/gpt-6.3-astra:medium"]
  }
}
```

Use a nonempty list of distinct `adapter/model:effort` strings. Model names
start with a letter or digit and may include dots, underscores and hyphens.
Effort is `low`, `medium` or `high`. Use `reviewer.adapters` for custom endpoints.
An explicit list authorizes its adapter/model pairs. Use `allowed` for
additional pairs a signed scope may select.

To inherit the order above from `SHARED_REVIEWERS` in
[components/workflow/infra_workflow/config.py](../components/workflow/infra_workflow/config.py),
omit `defaults` and the single selection fields (`adapter`, `model`,
`base_url`, `auth`). If `allowed` is present, only matching shared pairs are inherited. An empty intersection
fails closed when the gate needs that default. An inherited entry without a
configured credential or keyless endpoint is skipped. Supply credentials for
every explicit choice. Existing single selections stay single until migrated.

Reviews use the pinned Claude Code and Codex CLIs, each installed from
[a committed lockfile](../components/workflow/jobs/review-gate) with package
install scripts disabled. Each gate advances
on a terminal HTTP 429, 502, 503, 504 or 529 without a decision. A timeout,
an ambiguous failure or an invalid response stops the gate.

### Single reviewer

Configure `reviewer` in `config/settings.json`. A single reviewer runs once,
through the same pinned CLI and filtered child process as an ordered list, with
the adapter's default model when `model` is omitted. It never advances to
another reviewer: a rate limit or outage fails the gate.

- `claude` (default): exactly one of `claude_oauth_token` or
  `anthropic_api_key` in `config/reviewer.sops.json`.
- `codex`: `openai_api_key` in `config/reviewer.sops.json`, with the `read-only`
  sandbox and shell tool disabled.

### Custom HTTPS endpoint with explicit keyless access

Both `claude` and `codex` support an optional HTTPS `base_url` for an
inference service that authorizes runner requests without a client API key.
Configuring `base_url` requires `"auth": "none"` explicitly; omitting `auth`
is rejected so stored credentials in `config/reviewer.sops.json` are never
sent to a custom endpoint.

```json
{
  "reviewer": {
    "adapter": "codex",
    "model": "gpt-5.4",
    "base_url": "https://llm.example.invalid/v1",
    "auth": "none"
  }
}
```

- For `codex`, pass the OpenAI-compatible base URL (for example
  `https://llm.example.invalid/v1`). The gate runs `codex exec` directly in
  `--sandbox read-only --ephemeral` with an isolated `CODEX_HOME/config.toml`
  (`requires_openai_auth = false`), sending no `Authorization` header.
- For `claude`, pass the Anthropic-compatible root URL (for example
  `https://llm.example.invalid`; Claude Code appends `/v1/messages`). The gate
  sets `ANTHROPIC_BASE_URL` and passes a non-secret `"keyless"` placeholder
  for `anthropic_api_key` (`x-api-key: keyless`) while clearing inherited
  `ANTHROPIC_AUTH_TOKEN` and `ANTHROPIC_CUSTOM_HEADERS`.
- In both cases `config/reviewer.sops.json` is not required and is never
  decrypted when the selected adapter is keyless, even if it remains in the
  state repository.

### Consumer reviewer allowlist and per-adapter endpoints

Consumers whose signed `infra/scope.md` has schema 1, 2 or 3 can select a single
reviewer or an ordered list in it (see [prose and reviewers](usage.md#prose-and-reviewers)).
Schema 4 has no such field.
Without `reviewer.allowed` in `config/settings.json`, only the active default pairs are authorized.

Use `reviewer.allowed` to authorize additional exact `(adapter, model)` pairs,
and `reviewer.adapters` to configure per-adapter HTTPS endpoints and explicit
keyless auth so `claude` and `codex` can be wired simultaneously:

```json
{
  "reviewer": {
    "adapter": "claude",
    "model": "claude-sonnet-5-5",
    "allowed": [
      { "adapter": "codex", "model": "gpt-5.4" },
      { "adapter": "claude", "model": "claude-opus-5-5" }
    ],
    "adapters": {
      "claude": { "base_url": "https://claude.example.invalid", "auth": "none" },
      "codex": { "base_url": "https://codex.example.invalid/v1", "auth": "none" }
    }
  }
}
```

- Top-level `reviewer.base_url` and `reviewer.auth` remain supported as
  shorthand for the default adapter (and apply to all allowed models on that
  adapter); do not set both top-level `base_url`/`auth` and
  `reviewer.adapters.<default_adapter>`.
- An adapter omitted from `reviewer.adapters` (or given `{}`) uses its vendor
  endpoint and requires its credential in `config/reviewer.sops.json`. When a
  tenant mixes keyless and vendor-authenticated adapters, `reviewer.sops.json`
  is decrypted only for runs whose selected adapter uses vendor auth, and only
  that adapter's credential is passed to its step.
- **Rollout compatibility:** older workflow versions reject unknown fields in
  `config/settings.json`. Upgrade all consumers sharing the tenant's
  `config/settings.json` before enabling `defaults`, `allowed` or `adapters`.
- **Retiring an allowed pair:** because pull requests resolve the active
  reviewer from the admitted base branch's signed scope, authorize the
  replacement pair first, merge consumer `infra/scope.md` updates, and only
  then remove the retired pair from `reviewer.allowed`.
