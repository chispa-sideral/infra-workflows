"""Broker policy, its two credential endpoints and a shallow health check.

Authority comes only from the verified token's claims, the operator's configuration and the
tenant's protected registry. Nothing in the request body can widen what a job receives.
"""

from http import HTTPStatus
import json
import re
import sys

from .auth import GITHUB_ACTIONS, GITHUB_ACTIONS_JWKS, Issuer, verify
from .transport import Denied, json_object

ID = re.compile(r"[1-9][0-9]{0,19}")
# One exact ref of the managed workflow: a single tag, never a pattern or a list.
WORKFLOW_REF = re.compile(
    r"[A-Za-z0-9-]+/(?!\.{1,2}/)[A-Za-z0-9_.-]+/\.github/workflows/infra\.yml@refs/tags/"
    # A tag Git accepts: no `..`, no trailing dot and no `.lock` ending.
    r"(?!.*\.\.)(?!.*\.lock$)[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9_-])?"
)
REPOSITORY = re.compile(r"[A-Za-z0-9-]+/(?!\.{1,2}$)[A-Za-z0-9_.-]+")
AGE_SECRET = re.compile(r"AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}")
KMS_KEY = r"projects/[A-Za-z0-9:._-]+/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]+/cryptoKeys/[A-Za-z0-9_-]+"
APP = {
    "client_id": re.compile(r"[A-Za-z0-9]{1,64}"),
    "kms_key_version": re.compile(KMS_KEY + r"/cryptoKeyVersions/[1-9][0-9]*"),
}
PLANNER, EXECUTOR = "machines-planner", "machines-executor"
MANAGED_EVENTS = {"push", "workflow_dispatch", "schedule", "pull_request"}
PROVIDER_PERMISSIONS = ("secrets", "environments", "administration")
OPTIONAL_PROVIDER_PERMISSIONS = {"pages"}


def allow(condition, category, status=403):
    if not condition:
        raise Denied(status, category)


def load(raw):
    """Parse and validate `BROKER_CONFIG`; the service does not start on an invalid one."""
    config = json_object(raw)
    fields = {"audience", "workflow_ref", "lease_bucket", "tenants"}
    valid = (
        config is not None
        and set(config) == fields
        and isinstance(config["audience"], str)
        and bool(re.fullmatch(r"[\x21-\x7e]{1,512}", config["audience"]))
        and isinstance(config["workflow_ref"], str)
        and bool(WORKFLOW_REF.fullmatch(config["workflow_ref"]))
        and isinstance(config["lease_bucket"], str)
        and bool(re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]", config["lease_bucket"]))
        and isinstance(config["tenants"], dict)
        and all(re.fullmatch(r"[1-9][0-9]{0,19}(/[1-9][0-9]{0,19})?", key) for key in config["tenants"])
        and all(valid_tenant(tenant) for tenant in config["tenants"].values())
    )
    if not valid:
        raise ValueError("invalid BROKER_CONFIG")
    return config


def valid_app(app):
    return (
        isinstance(app, dict)
        and set(app) == set(APP)
        and all(isinstance(app[name], str) and pattern.fullmatch(app[name]) for name, pattern in APP.items())
    )


def valid_tenant(tenant):
    required = {"state_repository", "kms_key", "state_app"}
    return (
        isinstance(tenant, dict)
        and required <= set(tenant) <= required | {"provider_app", "self_hosted_runners"}
        and isinstance(tenant["state_repository"], str)
        and bool(REPOSITORY.fullmatch(tenant["state_repository"]))
        and isinstance(tenant["kms_key"], str)
        and bool(re.fullmatch(KMS_KEY, tenant["kms_key"]))
        and valid_app(tenant["state_app"])
        and ("provider_app" not in tenant or valid_app(tenant["provider_app"]))
        and type(tenant.get("self_hosted_runners", False)) is bool
    )


class Broker:
    def __init__(self, config, cloud):
        self.config, self.cloud = config, cloud
        self.issuers = {GITHUB_ACTIONS: Issuer(GITHUB_ACTIONS_JWKS, config["audience"])}
        # Bootstrap admits this one ref; the reader refuses the workflow file at every ref.
        self.workflow_ref = config["workflow_ref"]
        self.workflow = self.workflow_ref.partition("@")[0] + "@"

    def _job(self, token, context):
        """The verified GitHub Actions job and the tenant its owner and repository IDs select."""
        principal = verify(token, self.issuers)
        allow(principal.issuer == GITHUB_ACTIONS, "issuer")
        claims = principal.claims
        owner, repository_id, repository = (
            claims.get(name) for name in ("repository_owner_id", "repository_id", "repository")
        )
        allow(
            all(isinstance(value, str) and ID.fullmatch(value) for value in (owner, repository_id))
            and isinstance(repository, str)
            and bool(REPOSITORY.fullmatch(repository))
            # Compared as text below; anything else is not a claim GitHub issues.
            and all(
                isinstance(claims.get(name, ""), str)
                for name in ("job_workflow_ref", "runner_environment", "event_name", "environment")
            ),
            "claims",
        )
        context.update(owner_id=owner, repository_id=repository_id)
        tenants = self.config["tenants"]
        tenant = tenants.get(f"{owner}/{repository_id}") or tenants.get(owner)
        allow(tenant is not None, "tenant")
        return claims, tenant

    def _admitted(self, tenant, repository_id):
        """A read token, the config commit and the registry, once the registry lists the repository.

        The registry on the state repository's protected `main` is the admission list: a repository
        of a known owner that the tenant administrator has not listed receives nothing.
        """
        reader = self.cloud.installation_token(tenant["state_app"], tenant["state_repository"], {"contents": "read"})
        commit, files = self.cloud.config_files(reader, tenant["state_repository"])
        registry = json_object(files.get("keys.json", b"")) or {}
        repositories = registry.get("repositories")
        allow(isinstance(repositories, dict) and repository_id in repositories, "repository")
        return reader, commit, registry, files

    def _age(self, tenant, owner, ciphertext, binding):
        """Unwrap one age identity and check it was wrapped for this purpose and repository."""
        allow(isinstance(ciphertext, str) and 0 < len(ciphertext) <= 4096, "key")
        aad = f"{owner}:{tenant['state_repository']}"
        plain = json_object(self.cloud.unwrap(tenant["kms_key"], ciphertext, aad)) or {}
        optional = {"previous_age_key"} if binding["purpose"] == "state" else set()
        allow(
            set(binding) | {"age_key"} <= set(plain) <= set(binding) | {"age_key"} | optional
            and all(plain[name] == value for name, value in binding.items())
            and all(
                isinstance(plain[name], str) and AGE_SECRET.fullmatch(plain[name]) for name in set(plain) - set(binding)
            ),
            "key",
        )
        return plain

    def bootstrap(self, token, body, context):
        allow(body == {} or (set(body) == {"github_provider"} and type(body["github_provider"]) is bool), "body", 400)
        claims, tenant = self._job(token, context)
        owner, repository_id = claims["repository_owner_id"], claims["repository_id"]
        allow(claims.get("job_workflow_ref") == self.workflow_ref, "workflow")
        runners = {"github-hosted"} | ({"self-hosted"} if tenant.get("self_hosted_runners") else set())
        allow(claims.get("runner_environment") in runners, "runner")
        event, environment = claims.get("event_name"), claims.get("environment") or None
        allow(event in MANAGED_EVENTS, "event")
        # The executor never runs for a pull request; such a token is not a managed job's.
        allow(environment in {None, PLANNER} or (environment == EXECUTOR and event != "pull_request"), "environment")
        check = claims.get("check_run_id")
        check = str(check) if type(check) is int else check
        allow(isinstance(check, str) and bool(ID.fullmatch(check)), "claims")
        context.update(check_run_id=check)

        # Nothing is signed, unwrapped or minted before this job execution's one lease is taken.
        self.cloud.lease(self.config["lease_bucket"], owner, check)
        state_repository = tenant["state_repository"]
        reader, commit, registry, files = self._admitted(tenant, repository_id)
        write = environment == EXECUTOR
        grant = {
            "state_repository": state_repository,
            "config_commit": commit,
            "config_age_key": self._age(tenant, owner, registry.get("config"), {"purpose": "config"})["age_key"],
            "state_token": (
                self.cloud.installation_token(tenant["state_app"], state_repository, {"contents": "write"})
                if write
                else reader
            ),
        }
        if environment:
            binding = {"purpose": "state", "repository_id": repository_id}
            state = self._age(tenant, owner, registry["repositories"][repository_id], binding)
            grant["state_age_key"] = state["age_key"]
            if "previous_age_key" in state:
                grant["previous_state_age_key"] = state["previous_age_key"]
        if body.get("github_provider") and environment and claims["repository"].lower() != state_repository.lower():
            allow("provider_app" in tenant, "provider")
            level = "write" if write else "read"
            settings = json_object(files["settings.json"]) if "settings.json" in files else {}
            allow(settings is not None, "settings")
            provider = settings.get("github_provider", {})
            requested = provider.get("permissions", []) if isinstance(provider, dict) else None
            if not isinstance(requested, list) or not all(isinstance(name, str) for name in requested):
                raise Denied(403, "settings")
            names = [*PROVIDER_PERMISSIONS, *sorted(OPTIONAL_PROVIDER_PERMISSIONS.intersection(requested))]
            grant["github_provider_token"] = self.cloud.installation_token(
                tenant["provider_app"],
                claims["repository"],
                dict.fromkeys(names, level),
                repository_id=repository_id,
                owner_id=owner,
            )
        return grant

    def state_reader(self, token, body, context):
        allow(body == {}, "body", 400)
        claims, tenant = self._job(token, context)
        # A managed job bootstraps instead; a token minted inside one (by OpenTofu, say) gets nothing here.
        allow(not claims.get("job_workflow_ref", "").lower().startswith(self.workflow.lower()), "workflow")
        reader, _, _, _ = self._admitted(tenant, claims["repository_id"])
        return {"state_repository": tenant["state_repository"], "state_token": reader}


ROUTES = {"/v1/bootstrap": Broker.bootstrap, "/v1/state-reader": Broker.state_reader}


def application(broker, environ, start_response):
    """WSGI entry. The log line carries the outcome and verified IDs; never a token, key or body."""
    # Health answers before anything that reads the request or reaches the broker, and logs nothing.
    if environ.get("PATH_INFO") == "/health" and environ.get("REQUEST_METHOD") == "GET":
        return respond(start_response, 200, {"status": "ok"}, separators=(",", ":"))
    handler = ROUTES.get(environ.get("PATH_INFO"))
    # A path this service does not serve is caller-chosen text and stays out of the log.
    context = {"path": environ["PATH_INFO"] if handler else "unknown"}
    try:
        if handler is None or environ.get("REQUEST_METHOD") != "POST":
            raise Denied(404, "not_found")
        length = environ.get("CONTENT_LENGTH") or "0"
        allow(length.isascii() and length.isdigit() and int(length) <= 4096, "body", 400)
        body = json_object(environ["wsgi.input"].read(int(length))) if int(length) else {}
        allow(body is not None, "body", 400)
        status, result = 200, handler(broker, environ.get("HTTP_X_GITHUB_OIDC_TOKEN", ""), body, context)
    except Denied as denied:
        status, result = denied.status, {"error": denied.category}
    except Exception as error:
        context["exception"] = type(error).__name__
        status, result = 500, {"error": "internal"}
    print(json.dumps(context | {"status": status, "error": result.get("error", "")}), file=sys.stderr, flush=True)
    return respond(start_response, status, result)


def respond(start_response, status, result, **encoding):
    payload = json.dumps(result, **encoding).encode()
    start_response(
        f"{status} {HTTPStatus(status).phrase}",
        [("Content-Type", "application/json"), ("Cache-Control", "no-store"), ("Content-Length", str(len(payload)))],
    )
    return [payload]
