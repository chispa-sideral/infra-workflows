"""Wire contract between the two components: the workflow's broker client against the broker itself.

This is the only file that imports both `infra_workflow` and `infra_broker`. The client's HTTP
request is handed to the broker's WSGI application as it was sent, and the broker's answer goes
back as the client would receive it, so a change to a path, header, body or answer field on one
side fails here. Google, GitHub and the Actions token endpoint are faked at each side's transport;
what each request must look like is asserted in the components' own tests, not again here.
"""

import base64
from email.message import Message
from importlib import import_module
from io import BytesIO
import json
import os
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from infra_broker import auth, cloud, service
from infra_workflow import broker_client, providers, runtime
from infra_workflow.contracts import Rejected

prepare = import_module("jobs.github-provider.scripts.prepare")


def load_read_state():
    """The `read-state` action's script; it lives beside its action, outside both components."""
    path = Path(__file__).resolve().parents[2] / ".github/actions/read-state/read.py"
    spec = spec_from_file_location("read_state", path)
    assert spec is not None and spec.loader is not None
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


read_state = load_read_state()

OWNER, REPOSITORY_ID, REPOSITORY, STATE_REPOSITORY = "456", "123", "tenant/project", "tenant/infra-state"
WORKFLOW_REF = "product/infra-workflows/.github/workflows/infra.yml@refs/tags/v2"
KMS_KEY = "projects/example/locations/global/keyRings/ring/cryptoKeys/tenant"
COMMIT, CONFIG_TREE, REGISTRY_BLOB = "c" * 40, "d" * 40, "e" * 40
LOCATION = json.dumps(
    {
        "url": "https://broker.example.invalid",
        "audience": "broker-audience",
        "workload_identity_provider": "projects/1/locations/global/workloadIdentityPools/pool/providers/github",
        "service_account": "invoker@example-project.iam.gserviceaccount.com",
        "nonce": "n" * 32,
    }
)
REQUEST = {
    "ACTIONS_ID_TOKEN_REQUEST_URL": "https://actions.example.invalid/token",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "request-bearer",
}


def b64(data):
    return base64.b64encode(data).decode()


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def age_identity():
    lines = subprocess.check_output(["age-keygen"], stderr=subprocess.DEVNULL, text=True).splitlines()
    return next(line for line in lines if line.startswith("AGE-SECRET-KEY-"))


class World:
    """The parties around the two components: GitHub's token service, Google, and GitHub's API."""

    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.config_identity, self.state_identity = age_identity(), age_identity()
        self.wrapped = {
            "wrapped-config": {"purpose": "config", "age_key": self.config_identity},
            "wrapped-state": {"purpose": "state", "repository_id": REPOSITORY_ID, "age_key": self.state_identity},
        }
        registry = {"config": "wrapped-config", "repositories": {REPOSITORY_ID: "wrapped-state"}}
        self.registry = json.dumps(registry).encode()
        self.leases, self.tokens, self.job = set(), {}, {}
        tenant = {
            "state_repository": STATE_REPOSITORY,
            "kms_key": KMS_KEY,
            "state_app": {"client_id": "IvState", "kms_key_version": KMS_KEY + "/cryptoKeyVersions/1"},
            "provider_app": {"client_id": "IvProvider", "kms_key_version": KMS_KEY + "/cryptoKeyVersions/2"},
        }
        configuration = {
            "audience": "broker-audience",
            "workflow_ref": WORKFLOW_REF,
            "lease_bucket": "lease-bucket",
            "tenants": {OWNER: tenant},
        }
        self.broker = service.Broker(service.load(json.dumps(configuration)), cloud.Cloud())

    def job_token(self, audience):
        """What GitHub would issue to the running job for `audience`."""
        now = int(time.time())
        claims = {
            "iss": auth.GITHUB_ACTIONS,
            "aud": audience,
            "sub": "repo:" + REPOSITORY,
            "iat": now,
            "nbf": now,
            "exp": now + 300,
            "repository_owner_id": OWNER,
            "repository_id": REPOSITORY_ID,
            "repository": REPOSITORY,
            "runner_environment": "github-hosted",
        } | self.job
        unsigned = (
            b64url(json.dumps({"alg": "RS256", "kid": "key"}).encode()) + "." + b64url(json.dumps(claims).encode())
        )
        return unsigned + "." + b64url(self.key.sign(unsigned.encode(), padding.PKCS1v15(), hashes.SHA256()))

    def opener(self, *handlers):
        """Stands in for `urllib.request.build_opener` on the workflow side."""
        del handlers
        return self

    def open(self, request, timeout=None):
        """The workflow side's outbound HTTP. A broker request becomes a WSGI call, as sent."""
        del timeout
        url = urlsplit(request.full_url)
        if url.hostname == "actions.example.invalid":
            return BytesIO(json.dumps({"value": self.job_token(parse_qs(url.query)["audience"][0])}).encode())
        if url.hostname == "sts.googleapis.com":
            return BytesIO(b'{"access_token": "federated-access"}')
        if url.hostname == "iamcredentials.googleapis.com":
            return BytesIO(b'{"token": "google-identity"}')
        if request.get_header("Authorization") != "Bearer google-identity":
            # Cloud Run refuses a caller without the invoker's identity before the broker runs.
            raise HTTPError(request.full_url, 401, "Unauthorized", Message(), BytesIO(b""))
        body = request.data or b""
        environ = {
            "REQUEST_METHOD": request.get_method(),
            "PATH_INFO": url.path,
            "CONTENT_LENGTH": str(len(body)),
            "wsgi.input": BytesIO(body),
        } | {"HTTP_" + name.upper().replace("-", "_"): value for name, value in request.header_items()}
        answered = []
        with patch("sys.stderr"):
            payload = b"".join(
                service.application(self.broker, environ, lambda status, headers: answered.append(status))
            )
        status = int(answered[0].split()[0])
        if status >= 400:
            raise HTTPError(request.full_url, status, answered[0], Message(), BytesIO(payload))
        return BytesIO(payload)

    def upstream(self, method, url, headers=None, body=None, limit=None):
        """The broker side's outbound HTTP: GitHub's keys and API, Cloud KMS and Cloud Storage."""
        del headers, limit
        body = body if isinstance(body, dict) else {}
        if url == auth.GITHUB_ACTIONS_JWKS:
            numbers = self.key.public_key().public_numbers()
            encode = lambda number: b64url(number.to_bytes((number.bit_length() + 7) // 8))  # noqa: E731
            return 200, json.dumps(
                {"keys": [{"kty": "RSA", "kid": "key", "n": encode(numbers.n), "e": encode(numbers.e)}]}
            ).encode()
        if url == cloud.METADATA_TOKEN:
            return 200, b'{"access_token": "runtime-access", "expires_in": 3600}'
        if url.startswith(cloud.STORAGE):
            taken = url in self.leases
            self.leases.add(url)
            return (412 if taken else 200), b""
        if url.endswith(":asymmetricSign"):
            return 200, json.dumps({"signature": b64(b"signature")}).encode()
        if url.endswith(":decrypt"):
            bound = body["additionalAuthenticatedData"] == b64(f"{OWNER}:{STATE_REPOSITORY}".encode())
            plaintext = json.dumps(self.wrapped[body["ciphertext"]]).encode()
            return (200, json.dumps({"plaintext": b64(plaintext)}).encode()) if bound else (400, b"")
        return self.github(method, url.removeprefix(cloud.GITHUB), body)

    def github(self, method, path, body):
        git = f"repos/{STATE_REPOSITORY}/git/"
        answers = {
            git + "ref/heads/main": {"ref": "refs/heads/main", "object": {"type": "commit", "sha": COMMIT}},
            git + "trees/" + COMMIT: {
                "truncated": False,
                "tree": [{"path": "config", "mode": "040000", "type": "tree", "sha": CONFIG_TREE}],
            },
            git + "trees/" + CONFIG_TREE: {
                "truncated": False,
                "tree": [
                    {
                        "path": "keys.json",
                        "mode": "100644",
                        "type": "blob",
                        "size": len(self.registry),
                        "sha": REGISTRY_BLOB,
                    }
                ],
            },
            git + "blobs/" + REGISTRY_BLOB: {"encoding": "base64", "content": b64(self.registry)},
            f"repos/{STATE_REPOSITORY}/installation": {"id": 1, "account": {"id": int(OWNER)}},
            f"repos/{REPOSITORY}/installation": {"id": 2, "account": {"id": int(OWNER)}},
        }
        if method == "POST":
            state = path == "app/installations/1/access_tokens"
            repository = {"id": 900, "full_name": STATE_REPOSITORY} if state else {"id": int(REPOSITORY_ID)}
            token = f"installation-token-{len(self.tokens)}"
            self.tokens[token] = (repository["id"], body["permissions"])
            return 201, json.dumps(
                {"token": token, "permissions": body["permissions"], "repositories": [repository]}
            ).encode()
        return 200, json.dumps(answers[path]).encode()


@unittest.skipUnless(shutil.which("age-keygen"), "age required")
class BrokerWireTests(unittest.TestCase):
    def setUp(self):
        self.world = World()
        self.area = Path(self.enterContext(tempfile.TemporaryDirectory()))
        lockfile = self.area / "infra/.terraform.lock.hcl"
        lockfile.parent.mkdir()
        lockfile.write_text('provider "registry.opentofu.org/integrations/github" {}\n')
        digest = broker_client.hashlib.sha256(LOCATION.encode()).hexdigest()
        for target, name, replacement in [
            (broker_client, "TRUSTED_BROKERS", {"refs/tags/v2": frozenset({digest})}),
            (broker_client, "build_opener", self.world.opener),
            (providers, "build_opener", self.world.opener),
            (auth, "fetch", self.world.upstream),
            (cloud, "fetch", self.world.upstream),
        ]:
            self.enterContext(patch.object(target, name, replacement))
        self.enterContext(patch("builtins.print"))

    def bootstrap(self, **job):
        """Run the job's bootstrap step as the workflow does and return its step outputs."""
        self.world.job = {"job_workflow_ref": WORKFLOW_REF, "event_name": "pull_request", "check_run_id": "9001"} | job
        outputs = self.area / "outputs"
        outputs.unlink(missing_ok=True)
        env = REQUEST | {
            "INFRA_BROKER": LOCATION,
            "INFRA_WORKFLOW_REF": WORKFLOW_REF,
            "INFRA_ALLOW_PROVIDER": "true",
            "INFRA_CONSUMER": str(self.area),
            "GITHUB_OUTPUT": str(outputs),
            "GITHUB_REPOSITORY": REPOSITORY,
        }
        with patch.dict(os.environ, env, clear=True):
            prepare.prepare_bootstrap()
        return dict(line.split("=", 1) for line in outputs.read_text().splitlines())

    def test_a_planner_job_receives_what_the_broker_released_in_the_form_later_steps_parse(self):
        outputs = self.bootstrap(environment="machines-planner")
        boot = runtime.bootstrap({"INFRA_BOOTSTRAP": outputs["bootstrap"]})
        self.assertEqual((boot.state_repository, boot.config_commit), (STATE_REPOSITORY, COMMIT))
        self.assertEqual(boot.config_age_key, self.world.config_identity)
        self.assertEqual((boot.state_age_key, boot.state_identities), (self.world.state_identity,) * 2)
        self.assertIn("broker-audience", boot.reserved_audiences)
        self.assertEqual(self.world.tokens[outputs["state-token"]], (900, {"contents": "read"}))
        self.assertEqual(
            self.world.tokens[outputs["token"]],
            (int(REPOSITORY_ID), dict.fromkeys(["secrets", "environments", "administration"], "read")),
        )

    def test_a_gate_job_receives_no_state_identity_and_no_provider_token(self):
        outputs = self.bootstrap()
        boot = runtime.bootstrap({"INFRA_BOOTSTRAP": outputs["bootstrap"]})
        self.assertEqual((boot.config_age_key, boot.state_age_key), (self.world.config_identity, None))
        self.assertEqual(outputs["token"], "")

    def test_the_client_reports_the_broker_refusal_of_a_second_bootstrap(self):
        self.bootstrap(environment="machines-planner")
        with self.assertRaisesRegex(Rejected, r"broker login failed \(HTTP 409: replayed\)"):
            self.bootstrap(environment="machines-planner")

    def test_read_state_reads_with_the_repository_and_token_the_broker_named(self):
        self.world.job = {
            "job_workflow_ref": REPOSITORY + "/.github/workflows/release.yml@refs/heads/main",
            "event_name": "release",
        }
        snapshot = SimpleNamespace(commit="1" * 40, blob="2" * 40)
        outputs = self.area / "outputs"
        env = REQUEST | {"INFRA_BROKER": LOCATION, "GITHUB_OUTPUT": str(outputs)}
        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(read_state, "read", return_value=(self.area / "state.tfstate", snapshot)) as read,
            patch.object(read_state.broker_client, "revoke") as revoke,
        ):
            read_state.main()
        grant = read.call_args.args[1]
        self.assertEqual(set(grant), {"state_repository", "state_token"})
        self.assertEqual(grant["state_repository"], STATE_REPOSITORY)
        self.assertEqual(self.world.tokens[grant["state_token"]], (900, {"contents": "read"}))
        revoke.assert_called_once_with(grant["state_token"])
        self.assertIn("commit=" + "1" * 40, outputs.read_text())
