"""Client of the operator's token broker: the job's GitHub OIDC identity for its short-lived credentials."""

from dataclasses import dataclass
import hashlib
from http.client import HTTPException
import json
import re
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import Request, build_opener

from . import redaction
from .contracts import Rejected, require
from .github import NoRedirect
from .providers import fetch_token, valid_value

# SHA-256 of each exact `INFRA_BROKER` value this release trusts, by the workflow ref a managed
# job runs at. A caller passes the broker's location, but cannot choose it: a broker decides the
# state repository and its scope signers, so a value that is not listed for the job's own ref is
# refused before any token is requested, and a production job never accepts the staging broker.
# The digests keep the operator's cloud identifiers out of this public repository. A ref's set
# is empty until the operator deploys that broker and commits its digest; see
# docs/broker.md#publish-the-broker-location. The `github-token` action holds a copy of every
# digest listed here (.github/actions/github-token/lib.mjs); the contract suite keeps them equal.
TRUSTED_BROKERS = {
    # The staging broker, which serves test tenants only.
    "refs/tags/v2-rc": frozenset({"57f28ee62d44067a152599121f01c0f98460eb4827f91781e75faaa12f679a89"}),
    # The production broker.
    "refs/tags/v2": frozenset({"b02e053d5382e4756837dc97a676cf6704925d12fd30737545a5bd384b8cb55d"}),
}
# `job.workflow_ref` of a managed job: owner, repository, this workflow file, then the ref.
WORKFLOW_REF = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+/\.github/workflows/infra\.yml@(.+)")
FIELDS = {"url", "audience", "workload_identity_provider", "service_account", "nonce"}
PROVIDER = re.compile(r"projects/[0-9]+/locations/global/workloadIdentityPools/[a-z0-9-]+/providers/[a-z0-9-]+")
SERVICE_ACCOUNT = re.compile(r"[a-z0-9-]+@[a-z0-9.-]+\.iam\.gserviceaccount\.com")
STS = "https://sts.googleapis.com/v1/token"
IAM_CREDENTIALS = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"
CREDENTIALS = (
    "state_token",
    "config_age_key",
    "state_age_key",
    "previous_state_age_key",
    "github_provider_token",
)
UNAVAILABLE = "broker login failed"


@dataclass(frozen=True)
class Broker:
    url: str
    audience: str
    workload_identity_provider: str
    service_account: str

    @property
    def federation_audience(self):
        return "https://iam.googleapis.com/" + self.workload_identity_provider

    @property
    def reserved_audiences(self):
        """Audiences only this client may request; a provider profile naming one is refused."""
        return (self.audience, self.federation_audience, "//iam.googleapis.com/" + self.workload_identity_provider)


def managed(raw, workflow_ref):
    """The broker a job of `infra.yml` uses: one listed for the exact ref the workflow was called at."""
    match = WORKFLOW_REF.fullmatch(workflow_ref) if isinstance(workflow_ref, str) else None
    ref = match[1] if match else ""
    require(ref in TRUSTED_BROKERS, "no broker is trusted for this workflow ref; call infra.yml@v2")
    return configuration(raw, TRUSTED_BROKERS[ref])


def reader(raw):
    """The broker `read-state` uses. It runs in a consumer's own job, so every listed broker serves it."""
    return configuration(raw, frozenset().union(*TRUSTED_BROKERS.values()))


def configuration(raw, trusted):
    """The broker location from the caller-supplied `INFRA_BROKER` value, when `trusted` lists its digest."""
    require(
        isinstance(raw, str) and 0 < len(raw.encode()) <= 4096, "broker configuration missing; pass the broker input"
    )
    require(
        hashlib.sha256(raw.encode()).hexdigest() in trusted,
        "broker configuration is not trusted by this workflow release",
    )
    try:
        data = json.loads(raw)
    except ValueError:
        data = None
    if not isinstance(data, dict) or set(data) != FIELDS or not all(valid_value(value) for value in data.values()):
        raise Rejected("invalid broker configuration")
    url = urlsplit(data["url"])
    require(
        url.scheme == "https"
        and bool(url.hostname)
        and url.netloc == url.hostname
        and url.path in {"", "/"}
        and not url.query
        and not url.fragment
        and bool(PROVIDER.fullmatch(data["workload_identity_provider"]))
        and bool(SERVICE_ACCOUNT.fullmatch(data["service_account"]))
        and len(data["nonce"]) >= 32,
        "invalid broker configuration",
    )
    return Broker(
        "https://" + url.hostname, data["audience"], data["workload_identity_provider"], data["service_account"]
    )


def post(url, headers, body):
    """POST JSON to a fixed HTTPS URL; returns the JSON object, or the broker's refusal category."""
    request = Request(
        url,
        data=json.dumps(body).encode(),
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "infra-workflows/2.0", **headers},
    )
    try:
        with build_opener(NoRedirect).open(request, timeout=60) as response:
            payload = json.loads(response.read(65537)[:65536])
    except HTTPError as error:
        with error:
            try:
                category = json.loads(error.read(1025)[:1024]).get("error")
            except (OSError, ValueError, AttributeError):
                category = None
        if isinstance(category, str) and re.fullmatch(r"[a-z_]{1,32}", category):
            raise Rejected(f"{UNAVAILABLE} (HTTP {error.code}: {category})") from None
        raise Rejected(f"{UNAVAILABLE} (HTTP {error.code})") from None
    except (OSError, ValueError, HTTPException):
        raise Rejected(UNAVAILABLE) from None
    require(isinstance(payload, dict), UNAVAILABLE)
    return payload


def request(path, broker, env, body):
    """One broker request: Google admits the caller at the edge, the broker verifies the raw job token."""
    url, bearer = env.get("ACTIONS_ID_TOKEN_REQUEST_URL"), env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    require(url and bearer, "GitHub OIDC capability required for the broker; grant id-token: write to the job")
    exchange = {
        "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
        "audience": "//iam.googleapis.com/" + broker.workload_identity_provider,
        "scope": "https://www.googleapis.com/auth/cloud-platform",
        "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
        "subjectTokenType": "urn:ietf:params:oauth:token-type:jwt",
        "subjectToken": fetch_token(url, bearer, broker.federation_audience),
    }
    federated = post(STS, {}, exchange).get("access_token")
    require(valid_value(federated), UNAVAILABLE)
    redaction.protect(federated)
    identity = post(
        IAM_CREDENTIALS + quote(broker.service_account, safe="@") + ":generateIdToken",
        {"Authorization": "Bearer " + federated},
        {"audience": broker.url, "includeEmail": True},
    ).get("token")
    require(valid_value(identity), UNAVAILABLE)
    redaction.protect(identity)
    headers = {"Authorization": "Bearer " + identity, "X-GitHub-OIDC-Token": fetch_token(url, bearer, broker.audience)}
    return post(broker.url + path, headers, body)


def call(path, broker, env, body):
    """Request this job's credentials. `issued` holds a map of them per stack ID; every other field is one value."""
    grant = request(path, broker, env, body)
    # Registered before anything else looks at the answer, so no later failure can print one.
    for name in CREDENTIALS:
        redaction.protect(grant.get(name))
    issued = grant.get("issued", {})
    redaction.protect_tree(issued)
    single = {name: value for name, value in grant.items() if name != "issued"}
    require(
        all(valid_value(single.get(name)) for name in ("state_repository", "state_token"))
        and all(valid_value(value) for value in single.values())
        and isinstance(issued, dict)
        and all(isinstance(entry, dict) and all(map(valid_value, entry.values())) for entry in issued.values()),
        UNAVAILABLE,
    )
    return grant


def runtime_keys(broker, env, names, source_sha):
    """Lasting keys by name, as the signed scope at `source_sha` declares them. A job can ask once, also for none."""
    answer = request("/v1/runtime-keys", broker, env, {"names": names})
    keys = answer.get("runtime_keys")
    # Masked by hand: the consumer chose the names, and masking otherwise goes by a name that looks secret.
    for key in keys.values() if isinstance(keys, dict) else ():
        redaction.protect(key)
    require(isinstance(keys, dict) and keys.keys() == set(names) and all(map(valid_value, keys.values())), UNAVAILABLE)
    require(not names or answer.get("source_sha") == source_sha, "the broker read the scope of another commit")
    return keys


def revoke_issued(broker, env, adapters):
    """End everything the broker issued to this job, which the broker identifies by the verified job alone."""
    try:
        revoked = request("/v1/revoke", broker, env, {}).get("revoked")
        # An issuer the broker no longer knows would otherwise pass for one that was asked.
        require(isinstance(revoked, list) and adapters <= set(map(str, revoked)), "issuer missing at the broker")
    except Rejected as error:
        raise Rejected(
            f"revoking the credentials issued to this job was not confirmed ({error}); "
            "some may stay valid until they expire"
        ) from None


def revoke(token):
    """Best effort: end an installation token's life now instead of at its one-hour expiry."""
    request = Request(
        "https://api.github.com/installation/token",
        method="DELETE",
        headers={"Authorization": "Bearer " + token, "User-Agent": "infra-workflows/2.0"},
    )
    try:
        build_opener(NoRedirect).open(request, timeout=30).close()
    except (OSError, HTTPException):
        pass
