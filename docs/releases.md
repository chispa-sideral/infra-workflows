# Releases and migration

## v1.7.1 — explicit Tailscale opt-in

The `infra.yml` `tailscale` input now defaults to `false`. Tenant settings alone
no longer make `plans-preview` and `apply` join the tailnet.

- **Action needed before the tags move:** a consumer that relied on the
  automatic join, without `tailscale-exit-node: true`, must pass
  `tailscale: true`. Otherwise its preview and apply run without tailnet access.
  Callers on `@v1` or `@stable` pick up the new default as soon as those tags
  move to `v1.7.1`, with no change on their side. `v1.7.0` already accepts the
  input, so add it while the tags still point there. Callers pinned to an earlier
  release must add it together with the upgrade, because those releases reject it.
- This changes a default within `v1`, an exception to the non-breaking rule under
  [Versioning and tags](#versioning-and-tags).
- `tailscale-exit-node: true` joins on its own, so existing exit-node callers
  need no change. Combining it with `tailscale: false` is no longer an error and
  still joins.
- `tailscale: false`, added in `v1.7.0` to opt out, is now the default.
- Either input fails the job before OpenTofu runs when the tenant does not
  configure `tailscale`. See
  [Tailscale connectivity](bootstrap.md#tailscale-connectivity).

## Unreleased — opt-in `github-provider` permissions

Tenants that need optional `integrations/github` repository permissions (such
as `pages` for `github_repository_pages`) can enable them via
`github_provider.permissions` in `config/settings.json` (see
[GitHub provider optional permissions](bootstrap.md#github-provider-optional-permissions)).
Tenants that do not set `github_provider` keep the existing `Secrets`,
`Environments`, and `Administration` permission set with no behavior change.
Before adding `github_provider` to `config/settings.json`:

1. Upgrade every workflow sharing that `config/settings.json` (including
   self-managed state repositories), because older releases reject unknown
   fields in `config/settings.json` even when provider login is skipped.
2. Grant and approve the corresponding repository permission (for example
   `Pages: Read & Write`) on the tenant's `github-provider` App installation,
   since the opt-in applies to every ordinary consumer using
   `integrations/github` in the tenant.

## Unreleased — ordered reviewer fallback

Upgrade the workflow for all consumers of a tenant before adding
`reviewer.defaults` to tenant settings or signing a scope with `reviewers`.
Older releases reject the new fields. Both review gates now inherit a shared
Claude Sonnet then Codex Astra order when no selection is configured.
Explicit single selections keep their existing behavior. Before upgrading,
check tenants that set only `reviewer.allowed`. If no shared model matches,
add an explicit default such as `"adapter": "claude"` to retain the previous
implicit Claude selection. Otherwise an unspecified review will fail closed. To adopt automatic
fallback, [configure the order or opt into inheritance](bootstrap.md#ordered-reviewers).
On pull requests the signed base scope stays in force until merge.

## Versioning and tags

Releases are tagged with semantic versions (`v1.0.0`, `v1.1.0`, ...) plus two
moving channel tags maintained by project maintainers under tag rulesets:

- `@v1`: fast-forwarded on non-breaking `v1.x.y` releases. Recommended for most
  consumers; pair with cloud OIDC policies matching `@refs/tags/v*`.
- `@stable`: promoted deliberately by maintainers across major versions. Use
  with exact-match OIDC policies or runner-group `selected_workflows` rules
  that cannot match tag wildcards.

Consumers do not need commit-SHA pins; `run_identity` validates the resolved
40-character `job.workflow_sha` across every stage of a run automatically.

## v1.1 releases

- **`v1.1.1`**: removed the retired `github-models` reviewer adapter and the
  `models: read` permission requirement. Tenants use `claude` (default) or
  `codex` with `config/reviewer.sops.json`.
- **`v1.1.0`**: added self-managed `infra/` support for tenant state
  repositories (optional `project-age-recipient`, skipped consumer-shared
  `github-provider`, and native `import {}` adoption) and optional Tailscale
  OIDC connectivity with `tailscale-exit-node` routing for `plans-preview` and
  `apply`.

## v1.0.0 breaking changes (migrating from pre-v1)

`v1.0.0` turns `infra-workflows` into a tenant-neutral, releasable product:

1. **Workflow renamed and consolidated:**
   - Replace `.../common-machines.yml@main` with
     `chispa-sideral/infra-workflows/.github/workflows/infra.yml@v1` (or
     `@stable`). `common-review.yml` has been inlined and removed.
   - Remove the retired `toolset: tofu` input from calling workflows.
   - Pass `secrets.bootstrap: ${{ secrets.INFRA_BOOTSTRAP }}`.
   - Pass `runs-on` only if you require a custom runner pool (defaults to
     `'["ubuntu-24.04"]'`).
2. **State repository separated from code:**
   - **Preserve existing state first:** push your existing `state` branch into
     `<state-repo>` (`git push <state-repo> refs/heads/state:refs/heads/state`)
     rather than creating an empty `state` branch, and verify each consumer's
     state blob decrypts via `read-state` before enabling `infra.yml`.
     An empty `state` branch would make preview treat existing resources as new.
   - Pass `state-repository: OWNER/infra-state` to `read-state@v1` when not
     using the default `<owner>/infra-state`.
   - Move `signers/*.allowed_signers`, optional `recovery_recipient`, and
     SOPS-encrypted provider/reviewer/Sentry/GitHub-provider config into
     `<state-repo>` protected `main` under `config/`.
   - Remove host-mounted `/run/infra-workflows` files; provision the single
     `INFRA_BOOTSTRAP` secret instead.
3. **Existing signed scopes and encrypted state:**
   - Existing `infra/scope.md` + `infra/scope.md.sig` files and existing
     `state/*.enc.tfstate` blobs remain compatible without re-signing or
     migrating state, provided the same signing keys and age keys are placed in
     `<state-repo>` `config/allowed_signers` and `INFRA_BOOTSTRAP`.
