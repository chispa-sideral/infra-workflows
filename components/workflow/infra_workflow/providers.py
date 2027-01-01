"""Select managed login variables for providers in the reviewed lockfile."""

from contextlib import contextmanager
from http.client import HTTPException
import json
from pathlib import Path
import re
import tempfile
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import Request, build_opener

from . import redaction
from .contracts import Rejected, require
from .git_state import private_write
from .github import NoRedirect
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
    "NODE_",
    "NPM_",
    "ANSIBLE_",
)
# One literal GitHub repository in lower case, with the IDs of an immutable subject. A name that a wildcard ends
# stands for several.
REPOSITORY = r"([a-z0-9-]+)(?:@[0-9]+)?/([a-z0-9_.-]+)(?![a-z0-9_.*?\[-])"
SUBJECT_REPOSITORY = re.compile(r"(?<![a-z0-9_.-])repo:" + REPOSITORY)
AUDIENCE_REPOSITORY = re.compile(r"(?<![a-z0-9_./-])https://github\.com/" + REPOSITORY)


def valid_value(value):
    return (
        isinstance(value, str) and 0 < len(value) <= 4096 and value.strip() and "\n" not in value and "\r" not in value
    )


def names_one_repository(value, tenant_repositories, *, oidc):
    """Whether a shared config value names one GitHub repository that is not the tenant's own.

    A static value (`oidc` false) may hold a repository URL; only in an OIDC setting is it an audience.
    The callers' errors never repeat the value, which may come from an encrypted file.
    """
    own = {repository.lower() for repository in tenant_repositories}
    for pattern in (SUBJECT_REPOSITORY, AUDIENCE_REPOSITORY) if oidc else (SUBJECT_REPOSITORY,):
        # JSON inside a value may escape its slashes.
        for owner, name in pattern.findall(value.replace("\\/", "/").lower()):
            # https://github.com/orgs/NAME and /enterprises/NAME are owners, not repositories.
            if owner not in {"orgs", "enterprises"} and f"{owner}/{name.removesuffix('.git')}" not in own:
                return True
    return False


def login(payload, providers, repository, state_repository, env, reserved_audiences=(), workflow_repository=""):
    """Select the login of each reviewed provider.

    `reserved_audiences` are the broker's own; no provider profile may ask for a token naming one.
    A profile serves the whole tenant, so it may name no repository but the state and workflow ones.
    """
    profiles = json.loads(payload)
    require(isinstance(profiles, dict) and GITHUB_PROVIDER not in profiles, "invalid managed provider profiles")
    selected, files = {}, {}
    use_oidc = False
    if GITHUB_PROVIDER in providers and repository.lower() != state_repository.lower():
        token = env.get("INFRA_GITHUB_PROVIDER_TOKEN")
        require(valid_value(token), "GitHub provider token missing or malformed")
        selected.update(GITHUB_TOKEN=token, GITHUB_OWNER=repository.split("/", 1)[0])
    names = set(selected)
    for provider in providers:
        if provider not in profiles:
            continue
        profile = profiles[provider]
        # Provider addresses come from the reviewed lockfile and are not secret.
        where = f" for {provider}; see docs/bootstrap.md#provider-logins"
        values, variable = validate_profile(profile, names, where)
        audiences = {profile.get("audience"), *(profile.get("oidc", {}).values())}
        require(audiences.isdisjoint(reserved_audiences), "provider profile uses a reserved OIDC audience" + where)
        oidc = "oidc" in profile
        require(
            not any(
                names_one_repository(value, (state_repository, workflow_repository), oidc=oidc)
                for value in [*values.values(), *filter(None, [profile.get("audience")])]
            ),
            f"provider profile for {provider} names one repository, but the login serves the whole tenant;"
            " see docs/bootstrap.md#a-login-names-no-single-repository",
        )
        if variable:
            files[variable] = (profile["audience"], values)
        else:
            use_oidc = use_oidc or oidc
            selected.update(values)
    return selected, use_oidc, files


def validate_profile(profile, names, where):
    require(
        isinstance(profile, dict) and set(profile) in ({"env"}, {"oidc"}, {"oidc", "audience", "token_file"}),
        "invalid managed provider profile" + where,
    )
    values = profile.get("oidc", profile.get("env"))
    require(
        isinstance(values, dict) and values and all(valid_value(value) for value in values.values()),
        "invalid managed provider credential values" + where,
    )
    variable = profile.get("token_file")
    variables = list(values)
    if "token_file" in profile:
        require(valid_value(profile["audience"]), "invalid OIDC audience" + where)
        variables.append(variable)
    for name in variables:
        require(
            isinstance(name, str)
            and ENV_NAME.fullmatch(name)
            and name not in names
            and name not in BASE_ENVIRONMENT
            and name not in {"ENV", "SHELLOPTS", "CDPATH"}
            and not name.startswith(CONTROL_PREFIXES),
            "invalid or conflicting provider variables" + where,
        )
        names.add(name)
    return values, variable


def fetch_token(url, bearer, audience):
    failure = "GitHub OIDC token request failed"
    try:
        endpoint = urlsplit(url)
        require(endpoint.scheme == "https" and endpoint.hostname and not endpoint.fragment, failure)
        require("audience" not in parse_qs(endpoint.query, keep_blank_values=True), failure)
        query = urlencode({"audience": audience})
        url = endpoint._replace(query="&".join(filter(None, (endpoint.query, query)))).geturl()
        request = Request(url, headers={"Authorization": "Bearer " + bearer})
        with build_opener(NoRedirect).open(request, timeout=30) as response:
            payload = json.load(response)
    except (OSError, ValueError, HTTPException):
        raise Rejected(failure) from None
    token = payload.get("value") if isinstance(payload, dict) else None
    require(isinstance(token, str) and re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token), failure)
    redaction.protect(token)
    return token


@contextmanager
def token_environment(files, url, bearer, scratch):
    with tempfile.TemporaryDirectory(dir=scratch) as area:
        credentials = {}
        for index, (variable, (audience, values)) in enumerate(files.items()):
            token = fetch_token(url, bearer, audience)
            path = Path(area).resolve() / str(index)
            private_write(path, token.encode())
            credentials[variable] = str(path)
            for name, value in values.items():
                credentials[name] = value.replace("${" + variable + "}", str(path))
        redaction.protect_credentials(credentials)
        yield credentials
