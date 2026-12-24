# /// script
# requires-python = ">=3.12"
# dependencies = ["PyYAML==6.0.3", "simplejson==3.20.2"]
# ///
"""Read the caller's state into the current job."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory

from infra_workflow import sops, state_codec
from infra_workflow.git_state import GitState, private_write
from infra_workflow.job import guarded, output


def main():
    env = os.environ
    with TemporaryDirectory(dir=env["RUNNER_TEMP"], prefix="read-state-") as workspace:
        root = Path(workspace)
        store = GitState(
            root / "git",
            env["GITHUB_REPOSITORY_ID"],
            env["GITHUB_REPOSITORY"],
            state_repository=env["INFRA_STATE_REPOSITORY"],
            token=env["INFRA_STATE_READ_TOKEN"],
        )
        snapshot = store.snapshot(env.get("INFRA_STATE_COMMIT", ""))
        encrypted = store.read(snapshot)
        if encrypted is None:
            raw = state_codec.encode({"version": 4, "serial": 0, "lineage": "", "outputs": {}, "resources": []})
        else:
            raw = state_codec.decrypt_state(sops.binary(root), encrypted, env["INFRA_PROJECT_AGE_KEY"])
        target = Path(env["RUNNER_TEMP"]) / (root.name + ".tfstate")
        private_write(target, raw)
    output("path", str(target))
    output("commit", snapshot.commit)
    output("blob", snapshot.blob)


if __name__ == "__main__":
    guarded(main)
