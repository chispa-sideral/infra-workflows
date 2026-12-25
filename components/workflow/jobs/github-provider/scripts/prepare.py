# /// script
# requires-python = ">=3.12"
# dependencies = ["PyYAML==6.0.3", "cryptography==46.0.5"]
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


def reviewed_stacks():
    """The stacks the trust gate reviewed, in a job that may hold their logins."""
    return json.loads(os.environ["INFRA_STACKS"]) if os.environ.get("INFRA_ALLOW_PROVIDER") == "true" else []


def odoo_login(grant, users):
    """The job's Odoo key as the variables an `odoo` stack receives, once it is the reviewed user's.

    The broker reads the user from the signed scope itself; this holds it to the reviewed commit.
    """
    require(
        grant.get("odoo_source_sha") == os.environ["INFRA_SOURCE_SHA"] and {grant.get("odoo_login")} == users,
        "the broker's Odoo key is not for the reviewed commit and user; re-run all jobs",
    )
    return {
        "ODOO_URL": grant["odoo_url"],
        "ODOO_DB": grant["odoo_database"],
        "ODOO_USERNAME": grant["odoo_login"],
        "ODOO_PASSWORD": grant["odoo_api_key"],
    }


def prepare_bootstrap():
    """Call `POST /v1/bootstrap` once and hand its answer to this job's later steps.

    The values go to this step's outputs only, never to `GITHUB_ENV`, so only the steps the
    workflow names receive them. The broker decides access from the job's verified identity;
    the two hints only say that a stack the trust gate reviewed would use a provider token or an
    Odoo key. `odoo` is left out when unused: a broker from before Odoo keys refuses the field.
    """
    env = os.environ
    location = broker_client.managed(env.get("INFRA_BROKER", ""), env.get("INFRA_WORKFLOW_REF", ""))
    stacks = reviewed_stacks()
    users = {stack["odoo_user"] for stack in stacks if "odoo_user" in stack}
    body = {"github_provider": any(GITHUB_PROVIDER in stack["providers"] for stack in stacks)}
    grant = broker_client.call("/v1/bootstrap", location, env, body | ({"odoo": True} if users else {}))
    handed = {name: grant[name] for name in ("state_repository", "config_commit", "config_age_key")}
    handed |= {name: grant[name] for name in ("state_age_key", "previous_state_age_key") if name in grant}
    handed["reserved_audiences"] = list(location.reserved_audiences)
    # Refuse a malformed answer here rather than in a later step.
    runtime.bootstrap({"INFRA_BOOTSTRAP": json.dumps(handed)})
    output("state-token", grant["state_token"])
    output("token", grant.get("github_provider_token", ""))
    output("bootstrap", json.dumps(handed))
    output("odoo-login", json.dumps(odoo_login(grant, users)) if users else "")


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
    """Last step of a job: end the installation tokens it was handed, and its Odoo key.

    The Odoo key is revoked whenever a reviewed stack uses one, also when this job received none:
    a bootstrap that failed or was cancelled may still have left a key behind.
    """
    for name in ("INFRA_STATE_TOKEN", "INFRA_GITHUB_PROVIDER_TOKEN"):
        if os.environ.get(name):
            broker_client.revoke(os.environ[name])
    if any("odoo_user" in stack for stack in reviewed_stacks()):
        location = broker_client.managed(os.environ.get("INFRA_BROKER", ""), os.environ.get("INFRA_WORKFLOW_REF", ""))
        broker_client.revoke_odoo_key(location, os.environ)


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
