# /// script
# requires-python = ">=3.12"
# dependencies = ["PyYAML==6.0.3", "cryptography==46.0.5"]
# ///
"""Prepare GitHub App credentials from `INFRA_BOOTSTRAP` and optional `config/github-provider.sops.json`."""

import os
from pathlib import Path
import re
import sys
import tempfile
import uuid

from infra_workflow import redaction, runtime, sops
from infra_workflow.config import load_config
from infra_workflow.contracts import require
from infra_workflow.git_state import GitState
from infra_workflow.job import guarded, output

LOCKFILE_PATTERN = re.compile(r'^provider "registry\.(?:opentofu\.org|terraform\.io)/integrations/github"', re.I | re.M)


def _multiline_output(name, value):
    redaction.protect(value, mask=True)
    delimiter = str(uuid.uuid4())
    with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
        stream.write(f"{name}<<{delimiter}\n{value}\n{delimiter}\n")


def prepare_state():
    env = os.environ
    boot = runtime.bootstrap(env)
    owner, repo = boot.state_repository.split("/", 1)
    output("owner", owner)
    output("repo", repo)
    output("client-id", boot.app_id)
    _multiline_output("private-key", boot.app_private_key)
    lockfile = Path(env.get("INFRA_CONSUMER", "_consumer")) / "infra" / ".terraform.lock.hcl"
    needs_provider = (
        env["GITHUB_REPOSITORY"].lower() != boot.state_repository.lower()
        and lockfile.is_file()
        and bool(LOCKFILE_PATTERN.search(lockfile.read_text(encoding="utf-8", errors="replace")))
    )
    output("needs-provider", "true" if needs_provider else "false")


def pinned_config(root, boot):
    env = os.environ
    config_commit = env.get("INFRA_CONFIG_COMMIT", "")
    require(bool(re.fullmatch(r"[0-9a-f]{40}", config_commit)), "pinned config commit required")
    store = GitState(
        root / "git",
        env["GITHUB_REPOSITORY_ID"],
        env["GITHUB_REPOSITORY"],
        state_repository=boot.state_repository,
        token=env["INFRA_STATE_TOKEN"],
    )
    return load_config(store, commit=config_commit)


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


def prepare_provider():
    env = os.environ
    access = env.get("INFRA_PROVIDER_ACCESS", "")
    require(access in {"read", "write"}, "invalid provider access")
    boot = runtime.bootstrap(env)
    with tempfile.TemporaryDirectory(dir=env["RUNNER_TEMP"], prefix="infra-gh-provider-") as workspace:
        root = Path(workspace)
        config = pinned_config(root, boot)
        require(
            "github-provider.sops.json" in config.files,
            "config/github-provider.sops.json is required when using integrations/github",
        )
        executable = sops.binary(root / "tools")
        data = config.decrypt_json("github-provider.sops.json", executable, boot.state_age_key)
    require(
        isinstance(data, dict) and set(data) == {"client_id", "private_key"},
        "config/github-provider.sops.json must contain client_id and private_key",
    )
    client_id = (
        str(data["client_id"]).strip()
        if isinstance(data["client_id"], (str, int)) and type(data["client_id"]) is not bool
        else ""
    )
    require(runtime.APP_ID_PATTERN.fullmatch(client_id), "invalid client_id in config/github-provider.sops.json")
    private_key = data["private_key"]
    require(
        isinstance(private_key, str)
        and "BEGIN" in private_key
        and "PRIVATE KEY" in private_key
        and 64 <= len(private_key) <= 16384,
        "invalid private_key in config/github-provider.sops.json",
    )
    output("client-id", client_id)
    _multiline_output("private-key", private_key)
    output("permission-pages", access if "pages" in config.github_provider_permissions else "")


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) == 2 else ""
    if mode == "state":
        guarded(prepare_state)
    elif mode == "tailscale":
        guarded(prepare_tailscale)
    elif mode == "provider":
        guarded(prepare_provider)
    else:
        raise SystemExit("expected one argument: state, tailscale, or provider")
