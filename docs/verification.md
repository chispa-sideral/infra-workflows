# Verification

Run the product check with OpenTofu 1.12.5, `actionlint`, and `age` on `PATH`:

```sh
just check
```

(`just check` runs `uv run --script scripts/verify.py`, which CI also runs on
every PR.) It runs `ruff` formatting and linting, `vulture` dead-code checks,
YAML/JSON validation and workflow linting, then `ty` type checking and the
native test suite for each component under `components/` on its own import path.
Native tests exercise bootstrap key derivation, state-repository
`config/` loading and pinning, `run_identity` provenance, the encrypted saved
plan, the state writer's read/publication/recovery behavior (with 1, 2, and 3
recipients, including self-managed state repositories), Tailscale OIDC
configuration and stage isolation, both reviewer adapters (`claude`, `codex`),
and workflow scheduling.
