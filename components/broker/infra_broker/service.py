"""Broker policy, its credential endpoints and a shallow health check.

Authority comes only from the verified token's claims, the operator's configuration, the
tenant's protected `config/` and signed scopes: the job's own for the credentials issued to it, the
target's for another repository's token. Nothing in the request body can widen what a job receives.

This core knows no target system. What is particular to one lives in its module under `issuers`.
"""

from http import HTTPStatus
import ipaddress
import json
import re
import sys

from . import grants
from .auth import GITHUB_ACTIONS, GITHUB_ACTIONS_JWKS, Issuer, verify
from .cloud import CONFIG_FILES
from .grants import RUNTIME_KEY_LIMIT
from .issuers import ISSUERS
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
# Cloud KMS ciphertext, never the secret itself.
WRAPPED = re.compile(r"[A-Za-z0-9+/]{1,4094}={0,2}")
COMMIT = re.compile(r"[0-9a-f]{40}")
PLANNER, EXECUTOR = "machines-planner", "machines-executor"
MANAGED_EVENTS = {"push", "workflow_dispatch", "schedule", "pull_request"}
PROVIDER_PERMISSIONS = ("secrets", "environments", "administration")
# Each opt-in and the highest level any job receives. `actions: write` could dispatch, rerun and cancel workflows.
OPTIONAL_PROVIDER_PERMISSIONS = {"actions": "read", "pages": "write"}
PULL_REQUEST_EVENTS = {"pull_request", "pull_request_target"}
GRANT_CLAIMS = ("ref", "event_name", "workflow_ref", "runner_environment")
# The shortest prefix by IP version: a wider block is no tenant's own egress. The workflow holds the same rule.
REQUEST_IP_PREFIX = {4: 16, 6: 32}
REQUEST_IP_LIMIT = 32
# The suffix of the lease object that says at which other tenants a job was issued something.
TENANTS = "-tenants"
# A provider's login: the calling tenant's, or with an owner ID before it that tenant's.
LOGIN = re.compile(r"(?:[1-9][0-9]{0,19}/)?" + grants.PROVIDER_KEY.pattern)
PHASES = {"preview", "apply"}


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


def valid_address(value):
    """A public CIDR block in its one canonical spelling, host addresses included."""
    try:
        network = ipaddress.ip_network(value) if isinstance(value, str) else None
    except ValueError:
        return False
    return (
        network is not None
        and str(network) == value
        and network.prefixlen >= REQUEST_IP_PREFIX[network.version]
        and network.is_global
        and not network.is_multicast
    )


def valid_app(app):
    return (
        isinstance(app, dict)
        and set(app) == set(APP)
        and all(isinstance(app[name], str) and pattern.fullmatch(app[name]) for name, pattern in APP.items())
    )


def valid_issuers(issuers):
    """Each entry is one issuer's wrapped `secret` and the settings its own module validates."""
    return (
        isinstance(issuers, dict)
        and bool(issuers)
        and all(
            issuer in ISSUERS
            and isinstance(entry, dict)
            and isinstance(entry.get("secret"), str)
            and bool(WRAPPED.fullmatch(entry["secret"]))
            and ISSUERS[issuer].valid_settings({name: entry[name] for name in entry if name != "secret"})
            for issuer, entry in issuers.items()
        )
    )


def login_issuers():
    """The issuer of each provider whose login one issues."""
    return {module.PROVIDER: name for name, module in ISSUERS.items() if hasattr(module, "PROVIDER")}


def valid_logins(logins):
    """The providers by phase whose login a tenant has issued. The workflow holds the same rule."""
    return (
        isinstance(logins, dict)
        and logins.keys() <= PHASES
        and all(names == [] or grants.strings(names, login_issuers().__contains__) for names in logins.values())
    )


def valid_bootstrap(body):
    flags = {name: value for name, value in body.items() if name != "logins"}
    return (
        set(flags) <= {"github_provider", "issue"}
        and all(type(value) is bool for value in flags.values())
        and ("logins" not in body or grants.strings(body["logins"], LOGIN.fullmatch))
    )


def valid_tenant(tenant):
    required = {"state_repository", "kms_key", "state_app"}
    return (
        isinstance(tenant, dict)
        and required <= set(tenant) <= required | {"provider_app", "self_hosted_runners", "issuers"}
        and isinstance(tenant["state_repository"], str)
        and bool(REPOSITORY.fullmatch(tenant["state_repository"]))
        and isinstance(tenant["kms_key"], str)
        and bool(re.fullmatch(KMS_KEY, tenant["kms_key"]))
        and valid_app(tenant["state_app"])
        and ("provider_app" not in tenant or valid_app(tenant["provider_app"]))
        and ("issuers" not in tenant or valid_issuers(tenant["issuers"]))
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

    def _admitted(self, tenant, repository_id, names=CONFIG_FILES):
        """A read token, the config commit and the registry, once the registry lists the repository.

        The registry on the state repository's protected `main` is the admission list: a repository
        of a known owner that the tenant administrator has not listed receives nothing.
        """
        reader = self.cloud.installation_token(tenant["state_app"], tenant["state_repository"], {"contents": "read"})
        commit, files = self.cloud.config_files(reader, tenant["state_repository"], names)
        registry = json_object(files.get("keys.json", b"")) or {}
        repositories = registry.get("repositories")
        allow(isinstance(repositories, dict) and repository_id in repositories, "repository")
        return reader, commit, registry, files

    def _unwrap(self, tenant, owner, ciphertext):
        allow(isinstance(ciphertext, str) and 0 < len(ciphertext) <= 4096, "key")
        aad = f"{owner}:{tenant['state_repository']}"
        return json_object(self.cloud.unwrap(tenant["kms_key"], ciphertext, aad)) or {}

    def _age(self, tenant, owner, ciphertext, binding):
        """Unwrap one age identity and check it was wrapped for this purpose and repository."""
        plain = self._unwrap(tenant, owner, ciphertext)
        optional = {"previous_age_key"} if binding["purpose"] == "state" else set()
        post_quantum = any(str(plain.get(name)).startswith("AGE-SECRET-KEY-PQ-1") for name in {"age_key"} | optional)
        allow(not post_quantum, "post_quantum_key_needs_classic")
        allow(
            set(binding) | {"age_key"} <= set(plain) <= set(binding) | {"age_key"} | optional
            and all(plain[name] == value for name, value in binding.items())
            and all(
                isinstance(plain[name], str) and AGE_SECRET.fullmatch(plain[name]) for name in set(plain) - set(binding)
            ),
            "key",
        )
        return plain

    def _issuer(self, tenant, owner, issuer, target=None):
        """One issuer's settings and unwrapped secret, which was wrapped for that issuer alone.

        With `target`, they are those of that other tenant, whose key and owner ID wrapped the secret.
        """
        if target:
            tenant, owner = self._issuing_tenant(target), target
        allow(issuer in tenant.get("issuers", {}), "issuer_settings")
        settings = dict(tenant["issuers"][issuer])
        secret = self._unwrap(tenant, owner, settings.pop("secret"))
        allow((secret.pop("purpose", None), secret.pop("adapter", None)) == ("issuer", issuer), "key")
        return settings, secret

    def _issuing_tenant(self, owner):
        """The entry of another tenant whose login a job uses: its owner's, never one for a single repository."""
        tenant = self.config["tenants"].get(owner)
        allow(tenant is not None, "target")
        return tenant

    def _managed(self, token, context):
        """The verified job of the managed workflow, its tenant, environment and execution ID."""
        claims, tenant = self._job(token, context)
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
        return claims, tenant, environment, check

    def bootstrap(self, token, body, context):
        allow(valid_bootstrap(body), "body", 400)
        claims, tenant, environment, check = self._managed(token, context)
        owner, repository_id = claims["repository_owner_id"], claims["repository_id"]
        # Nothing is signed, unwrapped or minted before this job execution's one lease is taken.
        self.cloud.lease(self.config["lease_bucket"], owner, check)
        state_repository = tenant["state_repository"]
        logins = body.get("logins", []) if environment else []
        issue = bool((body.get("issue") or logins) and environment)
        names = (*CONFIG_FILES, "allowed_signers") if issue else CONFIG_FILES
        reader, commit, registry, files = self._admitted(tenant, repository_id, names)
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
            permissions = self._provider_permissions(files, "write" if write else "read")
            grant["github_provider_token"] = self._own_token(claims, tenant, permissions)
        if issue:
            # Last, so that nothing else can fail and lose the answer once a credential exists.
            grant |= self._issued(claims, tenant, check, reader, files, write, bool(body.get("issue")), logins)
        return grant

    def _settings(self, files):
        settings = json_object(files["settings.json"]) if "settings.json" in files else {}
        allow(settings is not None, "settings")
        return settings

    def _opted_in(self, files, provider, write):
        """Require that the caller's tenant has the login of `provider` issued for the job's phase."""
        logins = self._settings(files).get("issued_logins", {})
        allow(valid_logins(logins), "settings")
        allow(provider in logins.get("apply" if write else "preview", []), "issued_logins")

    def _request_ip(self, files):
        """The CIDRs the tenant says its jobs come from, none when it does not say."""
        settings = self._settings(files)
        if "request_ip" not in settings:
            return []
        allow(grants.strings(settings["request_ip"], valid_address, REQUEST_IP_LIMIT), "settings")
        return settings["request_ip"]

    def _provider_permissions(self, files, level):
        provider = self._settings(files).get("github_provider", {})
        allow(isinstance(provider, dict) and set(provider) <= {"permissions"}, "settings")
        requested = provider.get("permissions", [])
        allow(isinstance(requested, list) and all(isinstance(name, str) for name in requested), "settings")
        allow(len(set(requested)) == len(requested), "settings")
        allow(set(requested) <= OPTIONAL_PROVIDER_PERMISSIONS.keys(), "settings")
        optional = {name: level if OPTIONAL_PROVIDER_PERMISSIONS[name] == "write" else "read" for name in requested}
        return dict.fromkeys(PROVIDER_PERMISSIONS, level) | optional

    def _own_token(self, claims, tenant, permissions):
        """A Provider App token for the calling repository alone."""
        return self.cloud.installation_token(
            tenant["provider_app"],
            claims["repository"],
            permissions,
            repository_id=claims["repository_id"],
            owner_id=claims["repository_owner_id"],
        )

    def _own_scope(self, claims, tenant, state_reader, files):
        """The commit whose source this job runs, the verified signed scope in it, its bytes and their reader."""
        repository, reader = claims["repository"], state_reader
        # The Provider App is never installed on the state repository; the State App reads it.
        if repository.lower() != tenant["state_repository"].lower():
            allow("provider_app" in tenant, "provider")
            reader = self._own_token(claims, tenant, {"contents": "read"})
        commit, ref, base = (claims.get(name) for name in ("sha", "ref", "base_ref"))
        allow(isinstance(commit, str) and bool(COMMIT.fullmatch(commit)), "claims")
        if claims["event_name"] == "pull_request":
            # GitHub runs a pull request at a test merge commit; the workflow runs the head it merged.
            allow(isinstance(base, str) and base, "claims")
            commit, ref = self.cloud.merged_head(reader, repository, commit), f"refs/heads/{base}"
        allow(isinstance(ref, str) and ref, "claims")
        identity = {
            "repository": repository,
            "repository_id": claims["repository_id"],
            "owner_id": claims["repository_owner_id"],
            "ref": ref,
        }
        signers = grants.signers(files.get("allowed_signers"))
        signed = self.cloud.committed_scope(reader, repository, commit)
        return commit, grants.scope(signed, signers, identity), signed, reader

    def _endorse(self, target, claims, commit, signed, reader):
        """Require the tenant `target`'s endorsement of the exact scope of this job.

        The same commit holds it in a file named after `target`. The caller's own signature never stands in for
        it: no field of the scope names `target`, so a signer of both tenants has not said so by signing the scope.
        """
        tenant = self._issuing_tenant(target)
        try:
            state_reader = self.cloud.installation_token(
                tenant["state_app"], tenant["state_repository"], {"contents": "read"}, owner_id=target
            )
        except Denied as denied:
            raise (Denied(403, "state_app") if denied.status == 403 else denied) from None
        names, refusal = ("allowed_signers",), "target_signers"
        _, config = self.cloud.config_files(state_reader, tenant["state_repository"], names, refusal)
        try:
            signers = grants.signers(config.get("allowed_signers"))
        except Denied:
            raise Denied(403, refusal) from None
        try:
            names = (f"scope.md.{target}.sig",)
            (endorsement,) = self.cloud.committed_scope(reader, claims["repository"], commit, names)
            grants.endorsed(signed[0], endorsement, signers, target)
        except Denied as denied:
            raise (Denied(403, "target_signature") if denied.status == 403 else denied) from None

    def _issued(self, claims, tenant, check, state_reader, files, write, issue, logins):
        """Credentials for each stack whose adapter an issuer serves, and the logins asked for by provider.

        That a stack uses a provider is the reviewed source's to say, so the request names the logins.
        What a job may have is decided here: by its signed scope and, for its own tenant's login, that
        tenant's settings for the phase. Another tenant's login needs that tenant's endorsement and issuer
        instead: its `issued_logins` chooses between two logins of its own repositories, and no other
        tenant's job can receive the shared one.
        """
        commit, scope, signed, reader = self._own_scope(claims, tenant, state_reader, files)
        owner, issuers = claims["repository_owner_id"], login_issuers()
        # Each entry is the tenant, None for the caller's own, the issuer, and the login or the stacks it is for.
        wanted = [(None, issuer, stacks) for issuer, stacks in grants.issuable(scope).items()] if issue else []
        foreign = {}
        for login in logins:
            *tenants, namespace, name = login.split("/")
            target, provider = tenants[0] if tenants else None, f"{namespace}/{name}"
            allow(target != owner and provider in issuers, "body", 400)
            allow(grants.can_use(scope, provider), "scope")
            if target is None:
                self._opted_in(files, provider, write)
            else:
                if target not in foreign:
                    self._endorse(target, claims, commit, signed, reader)
                foreign.setdefault(target, []).append(issuers[provider])
            wanted.append((target, issuers[provider], login))
        request_ip = self._request_ip(files)
        # Every secret is unwrapped before the first credential exists.
        unwrapped = [self._issuer(tenant, owner, issuer, target) for target, issuer, _ in wanted]
        if foreign:
            # Before anything is minted, so that cleaning up needs no scope and no answer that arrived.
            self.cloud.lease(self.config["lease_bucket"], owner, check + TENANTS, json.dumps(foreign).encode())
        issued, done = {}, []
        try:
            for (_, issuer, purpose), (own, secret) in zip(wanted, unwrapped, strict=True):
                module = ISSUERS[issuer]
                if isinstance(purpose, str):
                    issued[purpose] = module.issue_login(own, secret, check, write=write, request_ip=request_ip)
                else:
                    credentials = module.issue(own, secret, check, purpose)
                    issued |= dict(zip((stack["id"] for stack in purpose), credentials, strict=True))
                done.append((issuer, own, secret))
        except Exception:
            self._take_back(done, check)
            raise
        return {"source_sha": commit, "issued": issued}

    def _take_back(self, done, check):
        """Revoke what a bootstrap that now fails was issued. The job's cleanup and the expiry cover the rest."""
        for issuer, settings, secret in done:
            try:
                ISSUERS[issuer].revoke(settings, secret, check)
            except Exception:
                # The failure that led here is the answer.
                pass

    def runtime_keys(self, token, body, context):
        """Lasting keys for the consumer's application, by the names its own signed scope declares."""
        names = body.get("names")
        allow(set(body) == {"names"} and (names == [] or grants.strings(names, bool, RUNTIME_KEY_LIMIT)), "body", 400)
        claims, tenant, environment, check = self._managed(token, context)
        allow(environment == EXECUTOR, "environment")
        # The workflow asks once, before it runs a stack, and also when it needs none: code of a
        # stack that obtains this job's token later then finds the request used up.
        self.cloud.lease(self.config["lease_bucket"], claims["repository_owner_id"], check + "-runtime-keys")
        if not names:
            return {"runtime_keys": {}}
        reader, _, _, files = self._admitted(tenant, claims["repository_id"], (*CONFIG_FILES, "allowed_signers"))
        commit, scope, _, _ = self._own_scope(claims, tenant, reader, files)
        requested = {
            adapter: {name: user for name, user in users.items() if name in names}
            for adapter, users in grants.runtime_users(scope).items()
        }
        allow(sum(map(len, requested.values())) == len(names), "scope")
        requested = {adapter: users for adapter, users in requested.items() if users}
        allow(requested.keys() <= tenant.get("issuers", {}).keys(), "issuer_settings")
        minted = {}
        for adapter, users in requested.items():
            settings, secret = self._issuer(tenant, claims["repository_owner_id"], adapter)
            keys = ISSUERS[adapter].issue_runtime(settings, secret, check, list(users.values()))
            minted |= dict(zip(users, keys, strict=True))
        return {"source_sha": commit, "runtime_keys": minted}

    def revoke(self, token, body, context):
        """End what this job execution was issued for itself. Repeatable, and needs no proof that anything was.

        Every issuer of the job's own tenant is asked, and at other tenants only those the bootstrap
        recorded. An answer names theirs as `<owner ID>/<issuer>`.
        """
        allow(body == {}, "body", 400)
        claims, tenant, environment, check = self._managed(token, context)
        allow(environment is not None, "environment")
        owner, revoked, failure = claims["repository_owner_id"], [], None

        def end(target, issuers):
            nonlocal failure
            for issuer in issuers:
                try:
                    settings, secret = self._issuer(tenant, owner, issuer, target)
                    ISSUERS[issuer].revoke(settings, secret, check)
                except Exception as error:
                    # Every other issuer is still asked; the first failure is the answer.
                    failure = failure or error
                revoked.append(f"{target}/{issuer}" if target else issuer)

        end(None, sorted(tenant.get("issuers", {})))
        try:
            recorded = self.cloud.leased(self.config["lease_bucket"], owner, check + TENANTS) or {}
        except Denied as denied:
            recorded, failure = {}, failure or denied
        for target, issuers in sorted(recorded.items()):
            end(target, issuers)
        if failure is not None:
            raise failure
        return {"revoked": revoked}

    def state_reader(self, token, body, context):
        allow(body == {}, "body", 400)
        claims, tenant = self._job(token, context)
        # A managed job bootstraps instead; a token minted inside one (by OpenTofu, say) gets nothing here.
        allow(not claims.get("job_workflow_ref", "").lower().startswith(self.workflow.lower()), "workflow")
        reader, _, _, _ = self._admitted(tenant, claims["repository_id"])
        return {"state_repository": tenant["state_repository"], "state_token": reader}

    def github_token(self, token, body, context):
        """A token for another repository, when that repository's signed scope grants it to this job."""
        repository, permissions = body.get("repository"), body.get("permissions")
        allow(
            set(body) == {"repository", "permissions"}
            and isinstance(repository, str)
            and bool(REPOSITORY.fullmatch(repository))
            and grants.valid_permissions(permissions),
            "body",
            400,
        )
        claims, _ = self._job(token, context)
        allow(all(isinstance(claims.get(name), str) for name in GRANT_CLAIMS), "claims")
        # As for the state reader: code running inside a managed job gets nothing more from the broker.
        allow(not claims.get("job_workflow_ref", "").lower().startswith(self.workflow.lower()), "workflow")
        # No grant can release a write to a run that a pull request controls.
        allow(
            "write" not in permissions.values()
            or (claims["event_name"] not in PULL_REQUEST_EVENTS and not claims["ref"].startswith("refs/pull/")),
            "pull_request",
        )
        context.update(permissions=",".join(f"{name}:{level}" for name, level in sorted(permissions.items())))
        return {"token": self._granted(claims, repository, permissions, context)}

    def _target(self, repository):
        """The owner ID, tenant, Provider App reader and numeric ID of the repository a caller named.

        The name selects only where to look. GitHub's answer for the installation and the
        repository supplies every ID, and the IDs select the tenant exactly as a job's claims do.
        """
        tenants = self.config["tenants"]
        login = repository.split("/")[0].lower()
        entries = {
            key: entry for key, entry in tenants.items() if entry["state_repository"].lower().startswith(login + "/")
        }
        owners = {key.split("/")[0] for key in entries}
        allow(len(owners) == 1, "target")
        owner = owners.pop()
        allow(
            repository.lower() not in {entry["state_repository"].lower() for entry in entries.values()},
            "state_repository",
        )
        apps = [entry["provider_app"] for entry in entries.values() if "provider_app" in entry]
        allow(apps, "provider")
        found, refusal = None, "installation"
        for app in (app for index, app in enumerate(apps) if app not in apps[:index]):
            try:
                found = (app, *self.cloud.reader(app, repository, owner))
                break
            except Denied as denied:
                if denied.status != 403 or denied.category not in {"installation", "app_permission"}:
                    raise
                # An App that is installed but lacks the permission is the one to fix.
                if denied.category == "app_permission":
                    refusal = denied.category
        if found is None:
            raise Denied(403, refusal)
        app, reader, repository_id = found
        tenant = tenants.get(f"{owner}/{repository_id}") or tenants.get(owner)
        allow(tenant is not None, "target")
        allow("provider_app" in tenant, "provider")
        if tenant["provider_app"] != app:
            # The repository's own entry names another App: only that App reads and mints for it.
            reader, confirmed = self.cloud.reader(tenant["provider_app"], repository, owner)
            allow(confirmed == repository_id, "target")
        # No state repository of this owner is ever a target, whatever it is named now.
        states = {
            (entry["state_repository"].lower(), json.dumps(entry["state_app"], sort_keys=True)): entry
            for entry in entries.values()
        }
        readers = {}
        for key, entry in states.items():
            try:
                readers[key], state_id = self.cloud.reader(entry["state_app"], entry["state_repository"], owner)
            except Denied as denied:
                if denied.status != 403:
                    raise
                # The Provider App's refusals are about the target; this one is the tenant administrator's.
                raise Denied(403, "state_app") from None
            allow(state_id != repository_id, "state_repository")
        own = (tenant["state_repository"].lower(), json.dumps(tenant["state_app"], sort_keys=True))
        allow(own in readers, "target")
        return owner, repository_id, tenant, reader, readers[own]

    def _granted(self, claims, repository, permissions, context):
        owner, repository_id, tenant, reader, state_reader = self._target(repository)
        facts = self.cloud.repository(reader, repository)
        allow((facts["id"], facts["owner_id"]) == (repository_id, owner), "target")
        context.update(target_owner_id=owner, target_repository_id=repository_id)
        _, config = self.cloud.config_files(state_reader, tenant["state_repository"], ("allowed_signers",), "signers")
        signers = grants.signers(config.get("allowed_signers"))
        identity = {"repository": facts["full_name"], "repository_id": repository_id, "owner_id": owner}
        # The default branch's signed scope names the admitted branch; that branch's own signed
        # scope, naming itself, holds the grants. Neither read takes a ref from the caller.
        default = self.cloud.scope_files(reader, repository, facts["default_branch"])
        admitted = grants.scope(default, signers, identity)
        if admitted["ref"] != "refs/heads/" + facts["default_branch"]:
            branch = self.cloud.scope_files(reader, repository, admitted["ref"].removeprefix("refs/heads/"))
            admitted = grants.scope(branch, signers, identity | {"ref": admitted["ref"]})
        allow(any(grants.covers(grant, claims, permissions) for grant in admitted.get("grants", [])), "not_granted")
        return self.cloud.installation_token(
            tenant["provider_app"], facts["full_name"], permissions, repository_id=repository_id, owner_id=owner
        )


ROUTES = {
    "/v1/bootstrap": Broker.bootstrap,
    "/v1/state-reader": Broker.state_reader,
    "/v1/github-token": Broker.github_token,
    "/v1/revoke": Broker.revoke,
    "/v1/runtime-keys": Broker.runtime_keys,
}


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
