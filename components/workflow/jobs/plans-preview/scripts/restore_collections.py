# /// script
# requires-python = ">=3.12"
# dependencies = ["PyYAML==6.0.3"]
# ///
"""Restore the Ansible collections an earlier run kept, for preview and apply; without them, they are downloaded."""

import os
from pathlib import Path

from infra_workflow import galaxy
from infra_workflow.github import GitHub
from infra_workflow.job import output


def main(env):
    complete = False
    try:
        complete = galaxy.restore(
            GitHub(env["GH_TOKEN"]), env["GITHUB_REPOSITORY"], Path(env["RUNNER_TEMP"], galaxy.STORE)
        )
    except Exception:
        # No detail: an artifact's download URL is signed.
        print("::notice::Kept Ansible collections could not be read; they are downloaded from Galaxy.")
    output("stored", "true" if complete else "false")


if __name__ == "__main__":
    main(os.environ)
