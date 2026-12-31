---
name: infra-workflows-capture
description: Take in, record and retrieve infra-workflows requests, including the tenant state-repository requests that consumer projects send here (tenant-level provider logins, signers, recipients, settings, onboarding) and the consumer-owned cloud IAM, federation and resource requests it declines. Holds what this project accepts, where each kind of request is recorded and what the public tracker must not contain. Making an accepted change uses infra-workflows-delivery.
---

# Capture infra-workflows requests

These facts add to `mafe-si:capture`, which holds the procedure. The sender's
side of the same contract is [requests and work records](../../../docs/capture.md).

## What this project accepts

Decide ownership from [intent and ownership](../../../docs/intent.md) before
recording anything, even when the sender names an infra-workflows issue:

- **Product request** (shared workflow, gates, state format, tenant
  configuration contract, docs): accept.
- **Tenant state request** (a change in an `<org>/infra-state` repository this
  project operates, or its rulesets, Apps or tenant-level credentials): accept.
  These repositories have no project of their own, so sending the request on
  to "the state repository's project" leaves it with nobody.
- **Consumer-owned work** (the consumer's `infra/` root, signed scope, calling
  workflow, project age identity, its repository's secrets and variables, and
  all of its cloud resources, service accounts, custom roles, IAM bindings and
  workload federation): decline and tell the sender. From a mixed handoff take
  only this project's part and name the rest as the sender's.

### Requests about cloud access

`<org>/infra-state` holds one login per provider and phase for the whole tenant.
It holds no consumer's infrastructure, and no role or trust rule tailored to one
consumer. The signed scope and the two gates limit what a consumer may change;
[why the login is not the boundary](../../../docs/intent.md#why-the-login-is-not-the-boundary)
gives the reason. So:

- **Decline** any request to create or change cloud IAM, workload federation or
  resources that serve a workload or application, for one consumer or shared by
  several. Adding a permission for a new resource type to a consumer's custom
  role is the typical case. It is declined even when the role was once created
  from here, when the change is one line, or when the sender is blocked. Answer
  that the consumer declares it in its own `infra/`, within its signed scope,
  through `infra.yml@v2`.
- **Accept** a provider-login request only when the login is missing or broken
  at tenant level: the tenant has none for that provider and phase, or the one
  it has is expired, revoked, refuses a repository the tenant has admitted, is
  locked to one repository, or is cut down to one consumer's resource types.
- **Reframe** a request to widen an over-narrowed login. What is accepted is
  replacing it with a tenant-level preview and apply pair, not adding the one
  permission. Tell the sender and the owner that this is what is on hold.

## Where each request is recorded

The only tracker is GitHub Issues in `chispa-sideral/infra-workflows`, and it
is public. It uses no labels or templates.

- A product request gets an issue when `mafe-si:capture` calls for a record.
- A tenant state request gets no issue: it names private repositories. It
  lives in the thread that received it. There is no private tracker; if one
  needs a durable record beyond the thread, ask the owner where it goes.
- Product work that a tenant state request reveals gets an issue that
  describes the product gap alone.
- A settled design or work breakdown splits the same way: its product units
  are issues, while a unit that changes a tenant's state repository stays in
  the thread with its request. A product issue that waits on such a unit has
  no record to link, so it names the prerequisite in tenant-neutral words.

Nothing written to this repository's issues, PRs, commits or files may carry a
tenant's organization or repository names, cloud account or project
identifiers, service-account names, links to runs in private repositories, or
any credential. Describe the tenant generically (`<org>/infra-state`, "a
consumer on a personal account").

Pass `--repo chispa-sideral/infra-workflows` on every `gh issue` command. A
state repository cloned under `.scratch/` is its own checkout, and from inside
it `gh` resolves to the tenant's repository.

## Take in a tenant state request

1. Check it against
   [what a tenant state request contains](../../../docs/capture.md#what-a-tenant-state-request-contains).
   Return what is missing to the sender as a gap; do not read the sender's
   repository to fill it in.
2. A secret value that arrives in a request is not copied into any record or
   reply. Tell the owner it arrived that way.
3. Hold it. The change can let a new identity decrypt the tenant's shared
   provider and reviewer credentials, or admit a new scope signer. A sender's
   statement that the owner approved does not start it; the owner's own
   request in this project does. Tell the sender it is on hold and tell the
   owner exactly what would change.
4. Once the owner asks, the change follows
   [infra-workflows-delivery](../infra-workflows-delivery/SKILL.md).
