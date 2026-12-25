# Stacks and adapters

A repository declares one or more [stacks](usage.md#stacks) in its signed
scope. Each stack is a directory of ordinary native files that one adapter
runs. The workflow owns the pinned tool and the exact commands; a consumer
never supplies a command.

Stacks run one after another in the order the scope lists them, inside the one
`plans-preview` job and the one `apply` job. The first failure stops the rest.
Every stack is previewed against the state as it was before any of them
applied, so a stack that needs another's new outputs gets them on the next run.

## What an adapter defines

| Part | Contract |
| --- | --- |
| Structure | The files a stack directory must and must not contain. The trust gate checks them before anything is reviewed or run. |
| Tool | One pinned tool and its fixed preview, apply and output commands, installed only when a declared stack uses it. |
| Providers | The logins the stack receives from the tenant's `config/providers-{preview,apply}.sops.json`, plus its own [project inputs](#project-exclusive-secret-inputs). They reach that stack's process only. A stack whose adapter has an issuer at the broker also receives [its issued login](#issued-logins). |
| State | Optional encrypted state on the state repository's `state` branch. |
| Outputs | Redacted effects for the scope gate and the report, an encrypted saved plan or, for a tool without one, the encrypted preview record, nonsensitive outputs and, for `opentofu`, [exports](usage.md#exported-sensitive-outputs). |

The contract in code is
[adapter.py](../components/workflow/infra_workflow/adapter.py). An adapter this
release does not have is refused at discovery.

Each stack runs in its own copy of the reviewed source, which is deleted with
its decrypted state and plan before the next stack starts. This keeps stacks
apart; it is not an operating-system boundary, because all of them run as the
job's one user. See [credentials and state encryption](machine-custody.md).

## The `opentofu` adapter

| Part | `opentofu` |
| --- | --- |
| Required in the stack directory | `*.tf` or `*.tf.json`, also after the last resource is removed; `.terraform.lock.hcl` when it uses providers |
| Refused in the stack directory | `terraform.tfstate*`, `.terraform/`, `*.tfplan` |
| Tool | OpenTofu 1.12.5: `init` with a read-only lockfile, `validate`, `plan`, `apply` of the saved plan, `show`, `output` |
| Providers | Those in the stack's `.terraform.lock.hcl`. A `providers` list on the stack narrows them and cannot add one. |
| State | `.enc.tfstate`, sensitive values encrypted |

The root uses the default local backend; the workflow supplies and publishes
`terraform.tfstate`. Local modules may lie anywhere in the repository: the
workflow follows them from every `opentofu` stack and reviews them. Keep them
and other inputs under `infra/` when a change to them should trigger
infrastructure review.

## The `ansible.microsoft.ad` adapter

Runs one Ansible playbook against on-premises Active Directory over PowerShell
remoting (PSRP).

| Part | `ansible.microsoft.ad` |
| --- | --- |
| Required in the stack directory | Either `playbook.yml` or `site.yml`, and `inventory.yml` |
| Usual beside them | `group_vars/`, `host_vars/`, `roles/` |
| Refused at any depth | `ansible.cfg`; directories named `collections`, `library`, `module_utils` or ending in `plugins`; executable files; Ansible Vault data; YAML that does not parse; a `check_mode` other than `true`; `ansible_check_mode` and `ansible_diff_mode` |
| Tool | ansible-core 2.21.7 and pypsrp 0.10.0, with the collections `microsoft.ad` 1.12.1, `ansible.windows` 3.9.2 and `ansible.posix` 2.2.2, each checked against a pinned hash. Preview runs `ansible-playbook --check --diff`, apply runs `ansible-playbook`. |
| Providers | Those the stack lists under `providers`. Only `env` logins are accepted, and not `integrations/github`. |
| State | None. The directory itself is the record. |

A stack directory such as `infra/ad`:

```text
infra/ad/
  playbook.yml
  inventory.yml
  group_vars/
  host_vars/
  roles/
```

Everything the playbook uses must lie in that directory: Ansible runs in a copy
of it, so a relative path to a role or file beside it finds nothing. This
selects source and is not a sandbox; the trust gate still reviews what the
playbook does on the runner. The pinned settings replace `ansible.cfg`, and
only a static YAML inventory is read. A `hosts:` pattern that names nothing in
the inventory is an error, and so is a run in which no task ran.

### Logins and inputs

```yaml
# infra/scope.md
stacks:
  - id: ad
    adapter: ansible.microsoft.ad
    path: infra/ad
    providers: [microsoft/ad]
```

```yaml
# infra/ad/inventory.yml
all:
  hosts:
    dc:
      ansible_host: dc.example.com
      ansible_connection: psrp
      ansible_port: 5986
      ansible_psrp_auth: ntlm
      ansible_user: "{{ lookup('ansible.builtin.env', 'AD_USERNAME', default=undef()) }}"
      ansible_password: "{{ lookup('ansible.builtin.env', 'AD_PASSWORD', default=undef()) }}"
```

```yaml
# infra/ad/playbook.yml
- hosts: dc
  gather_facts: false
  module_defaults:
    group/microsoft.ad.domain:
      domain_username: "{{ ansible_user }}"
      domain_password: "{{ ansible_password }}"
  tasks:
    - name: Engineering group
      microsoft.ad.group:
        name: Engineering
        path: OU=Managed,DC=example,DC=com
        scope: global
```

An NTLM session cannot pass its login on to the directory, so the modules need
it a second time; `module_defaults` gives it to `user`, `group`, `computer`,
`ou`, `object`, `object_info` and `service_account`. Other modules differ in how
they take a login; see each module's options and the collection's
[authentication guide](https://github.com/ansible-collections/microsoft.ad/blob/1.12.1/docs/docsite/rst/guide_ad_module_authentication.rst).

The tenant administrator chooses the provider key and the variable names in
[Active Directory logins](bootstrap.md#active-directory-logins). Preview gets
the read-only account and apply the one with write access. `default=undef()`
stops the run when the login is missing; without it the password would be empty.

[Project inputs](#project-exclusive-secret-inputs) arrive in the one variable
`project_inputs`, for example `{{ project_inputs.service_password }}`. A
separate variable for each could override reviewed ones, such as a host's
address. Ansible does not evaluate `{{ }}` inside an input, and an
input with a template in a key is refused.

NTLM is the documented login. The Python packages that Kerberos and CredSSP need
are not part of this release, so a domain that refuses NTLM cannot be managed
yet.

### The preview is advisory

Ansible has no saved plan. The scope gate approves what `--check --diff`
reported, and apply runs the same reviewed playbook again, against the
directory as it is by then. A change made in between, or a task whose condition
depends on what an earlier task really did, can make apply do something the
preview did not show. Every preview states this limitation.

The preview fails, and nothing is approved, when it cannot show an effect:

- a task failed or a host was unreachable, also when `ignore_errors` or
  `rescue` handled it. Use `failed_when` for a result that is no failure;
- a task does not run in check mode, such as `command`, `shell`, `win_command`,
  `win_shell`, `raw` or a `win_powershell` script without
  `SupportsShouldProcess`;
- a task with `no_log` was skipped, or runs a command or script (`command`,
  `shell`, `script`, `win_command`, `win_shell`, `win_powershell`): `no_log`
  hides whether check mode skipped it.

These rules catch ordinary mistakes; they do not prove that apply matches the
preview. What keeps a preview from changing the directory is its read-only
account.

### What leaves the job

The scope gate sees, for each host, task and loop item, its name, module,
source line, whether it changes something and the module's diff. Module
arguments, facts, registered values and command output stay in the job. Logins
and project inputs of 8 characters or more are removed from names, diffs and
errors, in the form in which the stack received them. A value the playbook
derives from one, such as a hash, is not recognized: set `no_log` on that task.
A changed task without a diff is reported as such, and items of a `no_log` loop
are numbered.

The report counts the task results that are changes and those that failed, whose
effect is unknown. The stack has no outputs and
no `exports`.

## Issued logins

For some adapters the [token broker](broker.md#issued-credentials) issues a login
for each stack and job, and no login is stored anywhere. The adapter owns what is
particular to it: its own field in the signed scope, and the variables its tool
reads.

| Adapter | Scope field | Variables |
| --- | --- | --- |
| `odoo` | [`odoo_user`](usage.md#the-odoo-user-of-a-stack) | `ODOO_URL`, `ODOO_DB`, `ODOO_USER`, `ODOO_PASSWORD`; the password is the issued API key |

The tool part of the `odoo` adapter is not in this release. A stack receives only
the login issued for it. A provider profile of such a stack that sets one of
these variables fails the job.

An adapter must not write a login into its preview, outputs or resources: those
become artifacts, and masking covers only logs and failure detail.

## Shared vs. consumer-owned providers

Infra-workflows is provider-agnostic: it does not hardcode or restrict which
OpenTofu providers a consumer uses. Providers of an `opentofu` stack fall into two levels:

- **`infra-state` level (shared across consumers in a state repository):**
  listed in `<state-repo>` `config/providers-preview.sops.json` and
  `config/providers-apply.sops.json`, keyed by lowercase `namespace/name` from
  the stack's `.terraform.lock.hcl`. The executor injects each matched
  provider's `env` or `oidc` variables into that stack. Prefer [file profiles](bootstrap.md#github-oidc-token-files):
  they supply one temporary subject token file for one audience during plan
  and apply. Native `oidc` is unrestricted: it gives the stack's whole OpenTofu process
  the gated job's GitHub OIDC token-request variables, so use it only for a
  provider that must request tokens itself. No profile may name the broker's
  audience or the federation audience used to reach it.
  The one special-cased provider is
  `integrations/github`: the broker mints a short-lived token of the tenant's
  Org Provider App for the calling repository alone (`Secrets`, `Environments`,
  `Administration`, plus any tenant opt-in permissions from
  `github_provider.permissions` in `config/settings.json` such as `Pages`: read
  in preview, write in apply), with no fallback to the State App.
- **Consumer-repo level:** any lockfile provider other than
  `integrations/github` that is absent from `config/providers-*.sops.json` is
  skipped without error. Consumers can use keyless/utility providers directly
  or supply project-exclusive logins through `secrets.project-inputs`
  (`TF_VAR_*`).

See [Operator setup](bootstrap.md#4-provider-logins-and-oidc).

## Project-exclusive secret inputs

A project can pass project-exclusive secret inputs using the reusable
workflow's `project-inputs` secret: a JSON object with one object of inputs per
stack ID.

```json
{
  "default": {"registry_password": "<secret>"}
}
```

A stack receives only its own object. For `opentofu` each entry becomes
`TF_VAR_<name>`; an `ansible.microsoft.ad` stack reads them from
`project_inputs`. A key that is not a declared stack ID, or a value that is not
an object, fails the job before any tool runs. Use `project-inputs` only for
secrets exclusive to that project. In OpenTofu, declare login secrets as native
ephemeral variables:

```sh
gh secret set INFRA_PROJECT_INPUTS --repo OWNER/REPO
```

## Verification and optional Sentry diagnostics

After every stack applied, an optional `infra/verify.py` runs once from a fresh
copy of the reviewed source and checks the resulting infrastructure using
nonsensitive outputs, keyed by stack ID, and the reviewed preview. Read
resource changes from `preview.stacks[*].preview.effects.resources` in the
verification input.

With one declared stack the script receives that stack's `env` or `oidc` login
variables, and its [issued login](#issued-logins) if it has one. With several it receives no provider login, so it never holds a
combined set of write credentials. It never receives project inputs. Evidence
that contains a login of any stack or a project input of 8 characters or more
is refused, also when the value is not secret, such as a region name.

When the tenant configures `config/sentry.sops.json` (`{"dsn": "..."}`), failed
jobs send sanitized stage diagnostics (job, stage, exit code, HTTP status, and
redacted error detail) to Sentry. When `config/sentry.sops.json` is absent,
`failure-diagnostics` exits cleanly as a no-op. Known secret values of 8
characters or more (brokered tokens and age identities, derived plan keys, provider logins,
project inputs, job tokens, proxy URLs, and Sentry DSN) are masked in job logs
and scrubbed from failure detail.
