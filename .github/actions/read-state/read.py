# /// script
# requires-python = ">=3.12"
# dependencies = ["PyYAML==6.0.3", "simplejson==3.20.2"]
# ///
"""Read the caller's state into the current job."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory

from infra_workflow import broker_client, sops, state_codec
from infra_workflow.contracts import require
from infra_workflow.git_state import GitState, private_write
from infra_workflow.job import guarded, output
from infra_workflow.signed_scope import STACK_ID


def main():
    env = os.environ
    # The broker names the tenant's state repository and mints a read-only token for it; no age key.
    grant = broker_client.call("/v1/state-reader", broker_client.reader(env.get("INFRA_BROKER", "")), env, {})
    try:
        target, commit, blob = read(env, grant)
    finally:
        broker_client.revoke(grant["state_token"])
    output("path", str(target or ""))
    output("commit", commit)
    output("blob", blob)


def read(env, grant):
    """The decrypted state file, None without an age key, with its Git commit and blob."""
    stack = env.get("INFRA_STACK") or "default"
    require(STACK_ID.fullmatch(stack), "invalid stack ID")
    name = stack + ".enc.tfstate"
    with TemporaryDirectory(dir=env["RUNNER_TEMP"], prefix="read-state-") as workspace:
        root = Path(workspace)
        store = GitState(
            root / "git",
            env["GITHUB_REPOSITORY_ID"],
            env["GITHUB_REPOSITORY"],
            state_repository=grant["state_repository"],
            token=grant["state_token"],
        )
        snapshot = store.snapshot(env.get("INFRA_STATE_COMMIT", ""))
        if not env.get("INFRA_PROJECT_AGE_KEY"):
            return None, snapshot.commit, snapshot.state(name)
        encrypted = store.read(snapshot, name)
        if encrypted is None:
            raw = state_codec.encode({"version": 4, "serial": 0, "lineage": "", "outputs": {}, "resources": []})
        else:
            raw = state_codec.decrypt_state(sops.binary(root), encrypted, env["INFRA_PROJECT_AGE_KEY"])
        target = Path(env["RUNNER_TEMP"]) / (root.name + ".tfstate")
        private_write(target, raw)
    return target, snapshot.commit, snapshot.state(name)


if __name__ == "__main__":
    guarded(main)
