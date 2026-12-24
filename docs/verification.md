# Verification

Run the product check with OpenTofu 1.12.5, `actionlint`, and `age` on `PATH`:

```sh
just check
```

(`just check` runs `uv run --script scripts/verify.py`, which CI also runs on
every PR.) It runs `ruff` formatting and linting, `vulture` dead-code checks,
YAML/JSON/TOML validation, workflow linting, and, for each component under
`components/` on its own import path, `ty` type checking and the native test
suite. `components/workflow` and `components/broker` cannot import each other:
each is type-checked and tested with only its own directory as an import root,
so an import of the other fails both. The one exception is
[`tests/contract`](../tests/contract/test_broker_wire.py), which runs with both
roots and drives the workflow's real broker client into the real broker
application, so a change to the wire contract on either side fails there.
Native tests exercise the broker (token verification, release policy,
the one-shot lease, and its Cloud KMS, Cloud Storage and GitHub requests against
a fake transport), the workflow's broker client and pinned broker location,
brokered key derivation, state-repository
`config/` loading and pinning, `run_identity` provenance, the encrypted saved
plan, the state writer's read/publication/recovery behavior (with 1, 2, and 3
recipients, including self-managed state repositories), Tailscale OIDC
configuration and stage isolation, both reviewer adapters (`claude`, `codex`)
and their filtered child environment, and workflow scheduling. The broker,
client and contract tests simulate every Google Cloud and GitHub API call;
[token broker](broker.md#staging) lists what to confirm on a staging run
before promoting a release.

CI also builds the broker image from `components/broker` on every PR and
starts it with a synthetic configuration: it must answer a junk token with
`401 invalid_token` and must refuse to start on an invalid configuration.
Nothing is pushed from a PR. With Docker installed, the same build is
`docker build components/broker`.
