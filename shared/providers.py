"""Select managed login variables for providers in the reviewed lockfile."""

import json
import re

from .contracts import require
from .opentofu import BASE_ENVIRONMENT


GITHUB_PROVIDER = "integrations/github"
ENV_NAME = re.compile(r"[A-Z][A-Z0-9_]*")
CONTROL_PREFIXES = (
    "TF_",
    "TOFU_",
    "INFRA_",
    "ACTIONS_",
    "RUNNER_",
    "GITHUB_",
    "GIT_",
    "LD_",
    "DYLD_",
    "PYTHON",
    "SSH_",
    "BASH",
)


def valid_value(value):
    return (
        isinstance(value, str) and 0 < len(value) <= 4096 and value.strip() and "\n" not in value and "\r" not in value
    )


def login(payload, providers, repository, state_repository, env):
    profiles = json.loads(payload)
    require(isinstance(profiles, dict) and GITHUB_PROVIDER not in profiles, "invalid managed provider profiles")
    selected = {}
    use_oidc = False
    if GITHUB_PROVIDER in providers and repository.lower() != state_repository.lower():
        token = env.get("INFRA_GITHUB_PROVIDER_TOKEN")
        require(valid_value(token), "GitHub provider token missing or malformed")
        selected.update(GITHUB_TOKEN=token, GITHUB_OWNER=repository.split("/", 1)[0])
    for provider in providers:
        if provider not in profiles:
            continue
        profile = profiles[provider]
        # Provider addresses come from the reviewed lockfile and are not secret.
        where = f" for {provider}; see docs/bootstrap.md#provider-logins"
        require(
            isinstance(profile, dict) and set(profile) in ({"env"}, {"oidc"}),
            "invalid managed provider profile" + where,
        )
        use_oidc = use_oidc or "oidc" in profile
        values = profile.get("oidc", profile.get("env"))
        require(
            isinstance(values, dict) and values and all(valid_value(value) for value in values.values()),
            "invalid managed provider credential values" + where,
        )
        require(
            not selected.keys() & values.keys()
            and all(
                ENV_NAME.fullmatch(name)
                and name not in BASE_ENVIRONMENT
                and name not in {"ENV", "SHELLOPTS", "CDPATH"}
                and not name.startswith(CONTROL_PREFIXES)
                for name in values
            ),
            "invalid or conflicting provider variables" + where,
        )
        selected.update(values)
    return selected, use_oidc
