# Verification

Run the product check with OpenTofu 1.12.3 and `actionlint` on `PATH`:

```sh
uv run --script scripts/verify.py
```

The source job runs it in the PR. Native tests exercise bootstrap key
derivation, state-repository `config/` loading and pinning, `run_identity`
provenance, the encrypted saved plan, the state writer's read/publication/
recovery behavior (with 2 and 3 recipients), all three reviewer adapters
(`claude`, `github-models`, `codex`), and workflow scheduling.
