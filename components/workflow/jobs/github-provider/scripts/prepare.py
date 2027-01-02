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
from infra_workflow.issued import STACKS, expected
from infra_workflow.job import guarded, output, pinned_config_commit
from infra_workflow.providers import GITHUB_PROVIDER, names_one_repository


def reviewed_stacks():
    """The stacks the trust gate reviewed, in a job that may hold their logins."""
    return json.loads(os.environ["INFRA_STACKS"]) if os.environ.get("INFRA_ALLOW_PROVIDER") == "true" else []


def reviewed_logins():
    """The provider logins the trust gate found this job needs issued, in a job that may hold them."""
    allowed = os.environ.get("INFRA_ALLOW_PROVIDER") == "true"
    return json.loads(os.environ.get("INFRA_LOGINS") or "[]") if allowed else []


def prepare_bootstrap():
    """Call `POST /v1/bootstrap` once and hand its answer to this job's later steps.

    The values go to this step's outputs only, never to `GITHUB_ENV`, so only the steps the
    workflow names receive them. The broker decides access from the job's verified identity;
    the hints only say that the stacks the trust gate reviewed would use a provider token or a login
    the broker issues. `issue` and `logins` are left out when unused: an older broker refuses the field.
    """
    env = os.environ
    location = broker_client.managed(env.get("INFRA_BROKER", ""), env.get("INFRA_WORKFLOW_REF", ""))
    stacks, logins = reviewed_stacks(), reviewed_logins()
    awaited = expected(stacks, logins)
    body = {"github_provider": any(GITHUB_PROVIDER in stack["providers"] for stack in stacks)}
    body |= {"issue": True} if any(stack["adapter"] in STACKS for stack in stacks) else {}
    body |= {"logins": logins} if logins else {}
    grant = broker_client.call("/v1/bootstrap", location, env, body)
    issued = grant.get("issued", {})
    # The broker reads the signed scope itself; this holds what it issued to the reviewed commit and stacks.
    require(
        issued.keys() == awaited.keys() and (not awaited or grant.get("source_sha") == env["INFRA_SOURCE_SHA"]),
        "the broker issued logins for another commit or other stacks than the reviewed ones; re-run all jobs",
    )
    handed = {name: grant[name] for name in ("state_repository", "config_commit", "config_age_key")}
    handed |= {name: grant[name] for name in ("state_age_key", "previous_state_age_key") if name in grant}
    handed["reserved_audiences"] = list(location.reserved_audiences)
    # Refuse a malformed answer here rather than in a later step.
    runtime.bootstrap({"INFRA_BOOTSTRAP": json.dumps(handed)})
    output("state-token", grant["state_token"])
    output("token", grant.get("github_provider_token", ""))
    output("bootstrap", json.dumps(handed))
    output("issued", json.dumps(issued) if issued else "")


def pinned_config(root, boot):
    env = os.environ
    store = GitState(
        root / "git",
        env["GITHUB_REPOSITORY_ID"],
        env["GITHUB_REPOSITORY"],
        state_repository=boot.state_repository,
        token=env["INFRA_STATE_TOKEN"],
    )
    if env["INFRA_REQUIRE_CONFIG_PIN"] == "false":
        # The trust gate runs before there is a pin and takes this same commit as the pin.
        commit = boot.config_commit
    else:
        commit = pinned_config_commit(env.get("INFRA_CONFIG_COMMIT", ""), boot)
    return load_config(store, commit=commit)


def prepare_tailscale():
    env = os.environ
    boot = runtime.bootstrap(env)
    with tempfile.TemporaryDirectory(dir=env["RUNNER_TEMP"], prefix="infra-tailscale-") as workspace:
        config = pinned_config(Path(workspace), boot)
    settings = config.tailscale
    use_exit_node = env["INFRA_TAILSCALE_EXIT_NODE"] == "true"
    require(settings is not None, "tailscale must be configured in pinned tenant settings")
    require(not use_exit_node or settings.exit_node, "tailscale.exit_node must be configured")
    # The join sends Tailscale a GitHub OIDC token for this audience; the broker's own must never leave for it.
    require(
        settings.audience not in boot.reserved_audiences,
        "tailscale.audience is a reserved OIDC audience; see docs/bootstrap.md#tailscale-connectivity",
    )
    require(
        not names_one_repository(settings.audience, (boot.state_repository, config.workflow_repository), oidc=True),
        "tailscale.audience names one repository, but the identity serves the whole tenant;"
        " see docs/bootstrap.md#tailscale-connectivity",
    )
    output("oauth-client-id", settings.oauth_client_id)
    output("audience", settings.audience)
    output("tags", ",".join(settings.tags))
    output("args", f"--exit-node={settings.exit_node}" if use_exit_node else "")


def revoke_tokens():
    """Last step of a job: end the installation tokens it was handed, and what the broker issued for its stacks.

    The broker is asked whenever the reviewed stacks have an issued login, also when this job received
    none: a bootstrap that failed or was cancelled may still have left one behind. Without a
    bootstrap that succeeded, only the broker knows whether it got as far as another tenant; it
    fails the request itself when it cannot end what it recorded there.
    """
    bootstrapped = bool(os.environ.get("INFRA_STATE_TOKEN"))
    for name in ("INFRA_STATE_TOKEN", "INFRA_GITHUB_PROVIDER_TOKEN"):
        if os.environ.get(name):
            broker_client.revoke(os.environ[name])
    names = set(expected(reviewed_stacks(), reviewed_logins()).values())
    if names:
        location = broker_client.managed(os.environ.get("INFRA_BROKER", ""), os.environ.get("INFRA_WORKFLOW_REF", ""))
        broker_client.revoke_issued(location, os.environ, {n for n in names if bootstrapped or "/" not in n})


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
