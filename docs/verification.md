# Verification

Run the product check with OpenTofu 1.12.5, `actionlint`, `age`, OpenSSH
(`ssh-keygen`) and Node.js 24 on `PATH`:

```sh
just check
```

While editing, `just lint` runs the static checks alone: everything below except
the test suites. It does not replace `just check`.

(`just check` runs `uv run --script scripts/verify.py`, which CI also runs on
every PR.) It runs `ruff` formatting and linting, `vulture` dead-code checks,
YAML/JSON/TOML validation, workflow linting, and, for each component under
`components/` on its own import path, `ty` type checking and the native test
suite. `components/workflow` and `components/broker` cannot import each other:
each is type-checked and tested with only its own directory as an import root,
so an import of the other fails both. A suite's tests run in parallel, one
process per CPU, so a test cannot rely on another one having run. The one
exception is
[`tests/contract`](../tests/contract/test_broker_wire.py), which runs with both
roots and drives the workflow's real broker client into the real broker
application, so a change to the wire contract on either side fails there. The
same suite runs the `github-token` action's own code in `node` against the
broker through a loopback relay, requires the broker and the workflow to reach
the same verdict on a corpus of scope documents (each holds its own copy of
the rules), holds both to the
[closed set of scope fields](intent.md#the-signed-scope-is-closed), and requires the action to trust exactly the broker locations the
workflow release lists. It also runs the Python of the
[Odoo action and cron](../components/odoo/job-keys.mjs) behind the broker, and
runs a job's Cloudflare logins for two tenants against a stand-in for both
accounts, which cannot show that Cloudflare enforces a token's address condition or
accepts its full set of permission groups ([staging](broker.md#staging) does). The Odoo code runs
against a small stand-in for Odoo's `env`: the stand-in cannot show how Odoo
caches credentials or checks access, so after changing that module deploy it
with stateman to a disposable multi-worker Odoo 18 and confirm that a used key
stops working after a revoke and after the scheduled cron. The `github-token` action's own tests run with `node --test` on a
fake network: the requests it sends, the order in which a token is masked,
saved and returned, what it prints on a refusal, and its post-step revocation.
Native tests exercise the broker (token verification, release policy,
the one-shot lease, grants and stacks read from a signed scope with real SSH
signatures, the endorsement by a second tenant, issued credentials through stub issuers, a guard that keeps the
core free of any specific issuer, each issuer module on its own, and its Cloud KMS, Cloud Storage and GitHub requests against
a fake transport), the workflow's broker client and pinned broker location,
brokered key derivation, the adapter contract (several stacks of stub tools
through the real preview, approval and apply), the `ansible.microsoft.ad`
adapter (its pinned Ansible and collections, installed as a job installs them,
run playbooks of stub modules on the local machine; no test reaches a Windows
host or a directory), the `odoo` adapter (its pinned stateman and the workflow's
connection, installed as a job installs them, plan and apply records of a
loopback JSON-RPC stand-in; stateman's own project tests it against Odoo 18),
state-repository
`config/` loading and pinning, the refusal of
[shared logins that name one repository](bootstrap.md#a-login-names-no-single-repository),
`run_identity` provenance, the encrypted saved
plan, the state writer's read/publication/recovery behavior (with 1, 2, and 3
recipients, including self-managed state repositories), Tailscale OIDC
configuration and stage isolation, both reviewer adapters (`claude`, `codex`),
their filtered child environment and their pinned CLIs (installed as a gate
installs them and asked only for their version), and workflow scheduling. The broker,
client and contract tests simulate every Google Cloud and GitHub API call;
[token broker](broker.md#staging) lists what to confirm on a staging run
before promoting a release.

When `just check` stops on formatting or a fixable lint error, `just fmt`
applies the fixes with the same pinned `ruff`.

CI also builds the broker image from `components/broker` and starts it with a
synthetic configuration: it must answer a junk token with `401 invalid_token`,
must refuse to start on an invalid configuration, and must contain
`ssh-keygen`. This runs on every push to `main`, `broker-v*` tag and manual
run, and on each PR that changes `components/broker` or `checks.yml`.
Nothing is pushed from a PR. With Docker installed, the same build is
`docker build components/broker`.

## Focused runs

While editing, run one suite, or only the tests whose name contains a string:

```sh
just test components/broker
just test components/workflow -k state_codec
just test tests/contract
```

A run that finds no test fails, so a mistyped suite or pattern cannot pass.
`just check` remains the check to run before pushing.

## Where the check runs

Agents working in this project run `just check`, `just lint` and `just test` in
a compute sandbox through `mafe-si:use-compute`, never on the editing host.

The sandbox supplies `uv`, `just`, Git and Node.js. Put OpenTofu, `actionlint`,
`age` and `ssh-keygen` on its `PATH`, the first three at the versions [the
checks workflow](../.github/workflows/checks.yml) installs, and set
`UV_PYTHON=3.12`, the Python that workflow selects. Tests that need OpenTofu or
`age` are skipped when it is missing, so a run without them passes having
tested less; tests that sign with `ssh-keygen` fail. The Ansible tests download
their tool from PyPI and Ansible Galaxy (or its
[mirror](adapters.md#where-the-collections-come-from)), and the Odoo and
reviewer CLI tests theirs from npm, so they need the internet. Set `RUNNER_TEMP`
to a directory to keep the Ansible collections in its `infra-ansible-collections/` between runs;
CI keeps that directory in the Actions cache, so an outage of Galaxy and the
mirror fails the check only when the cache is empty. The tests check each
archive against its pinned hash either way. The check reads Git (the file list
and `git diff HEAD`), so the synced copy needs a repository of its own: a
`HEAD` snapshot with the working tree laid over it uncommitted, so that `git
diff HEAD` still sees the change.
