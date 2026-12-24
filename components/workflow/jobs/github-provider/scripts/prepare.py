# /// script
# requires-python = ">=3.12"
# dependencies = ["PyYAML==6.0.3", "python-hcl2==8.1.4", "cryptography==46.0.5"]
# ///
"""The job's one broker bootstrap, and the pinned Tailscale settings for jobs that join the tailnet."""

import json
import os
from pathlib import Path
import sys
import tempfile

from infra_workflow import broker_client, runtime
from infra_workflow.config import load_config
from infra_workflow.contracts import require
from infra_workflow.git_state import GitState
from infra_workflow.job import guarded, output, pinned_config_commit
from infra_workflow.providers import GITHUB_PROVIDER
from infra_workflow.source import PROVIDER, ROOT


def uses_github_provider(consumer):
    """Whether the reviewed lockfile names the GitHub provider, as source discovery reads it."""
    lockfile = Path(consumer) / ROOT / ".terraform.lock.hcl"
    if not lockfile.is_file():
        return False
    locked = lockfile.read_text(encoding="utf-8", errors="replace")
    return GITHUB_PROVIDER in {address.lower() for address in PROVIDER.findall(locked)}


def prepare_bootstrap():
    """Call `POST /v1/bootstrap` once and hand its answer to this job's later steps.

    The values go to this step's outputs only, never to `GITHUB_ENV`, so only the steps the
    workflow names receive them. The broker decides access from the job's verified identity;
    the provider hint only says that this reviewed root would use a provider token.
    """
    env = os.environ
    location = broker_client.managed(env.get("INFRA_BROKER", ""), env.get("INFRA_WORKFLOW_REF", ""))
    wanted = env.get("INFRA_ALLOW_PROVIDER") == "true" and uses_github_provider(env.get("INFRA_CONSUMER", "_consumer"))
    grant = broker_client.call("/v1/bootstrap", location, env, {"github_provider": wanted})
    handed = {name: grant[name] for name in ("state_repository", "config_commit", "config_age_key")}
    handed |= {name: grant[name] for name in ("state_age_key", "previous_state_age_key") if name in grant}
    handed["reserved_audiences"] = list(location.reserved_audiences)
    # Refuse a malformed answer here rather than in a later step.
    runtime.bootstrap({"INFRA_BOOTSTRAP": json.dumps(handed)})
    output("state-token", grant["state_token"])
    output("token", grant.get("github_provider_token", ""))
    output("bootstrap", json.dumps(handed))


def pinned_config(root, boot):
    env = os.environ
    store = GitState(
        root / "git",
        env["GITHUB_REPOSITORY_ID"],
        env["GITHUB_REPOSITORY"],
        state_repository=boot.state_repository,
        token=env["INFRA_STATE_TOKEN"],
    )
    return load_config(store, commit=pinned_config_commit(env.get("INFRA_CONFIG_COMMIT", ""), boot))


def prepare_tailscale():
    env = os.environ
    with tempfile.TemporaryDirectory(dir=env["RUNNER_TEMP"], prefix="infra-tailscale-") as workspace:
        settings = pinned_config(Path(workspace), runtime.bootstrap(env)).tailscale
    use_exit_node = env["INFRA_TAILSCALE_EXIT_NODE"] == "true"
    require(settings is not None, "tailscale must be configured in pinned tenant settings")
    require(not use_exit_node or settings.exit_node, "tailscale.exit_node must be configured")
    output("oauth-client-id", settings.oauth_client_id)
    output("audience", settings.audience)
    output("tags", ",".join(settings.tags))
    output("args", f"--exit-node={settings.exit_node}" if use_exit_node else "")


def revoke_tokens():
    """Last step of a job: end the installation tokens it was handed."""
    for name in ("INFRA_STATE_TOKEN", "INFRA_GITHUB_PROVIDER_TOKEN"):
        if os.environ.get(name):
            broker_client.revoke(os.environ[name])


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) == 2 else ""
    if mode == "bootstrap":
        guarded(prepare_bootstrap)
    elif mode == "tailscale":
        guarded(prepare_tailscale)
    elif mode == "revoke":
        guarded(revoke_tokens)
    else:
        raise SystemExit("expected one argument: bootstrap, tailscale, or revoke")
