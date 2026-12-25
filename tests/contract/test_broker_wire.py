"""Wire contract between the two components: the workflow's broker clients against the broker itself.

This is the only file that imports both `infra_workflow` and `infra_broker`. A client's HTTP
request is handed to the broker's WSGI application as it was sent, and the broker's answer goes
back as the client would receive it, so a change to a path, header, body or answer field on one
side fails here. Google, GitHub and the Actions token endpoint are faked at each side's transport;
what each request must look like is asserted in the components' own tests, not again here.

The `github-token` action is a client too: its own code runs in `node` and its requests reach the
same broker through a loopback relay. Two more things both sides must agree on are held here: the
verdict on a signed scope document, and the broker locations a release trusts.
"""

import base64
from email.message import Message
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import import_module
from io import BytesIO
import json
import os
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import yaml

from infra_broker import auth, cloud, grants, service
from infra_workflow import broker_client, providers, runtime, signed_scope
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
# Another organization, whose repository grants the caller's release job a read.
TARGET_OWNER, TARGET_ID, TARGET, TARGET_STATE = "777", "789", "other/shared", "other/infra-state"
TARGET_COMMIT, TARGET_INFRA = "a" * 40, "b" * 40
CALLER_WORKFLOW = REPOSITORY + "/.github/workflows/release.yml@refs/heads/main"
ROOT = Path(__file__).resolve().parents[2]
ACTION = ROOT / ".github/actions/github-token"
# Read before any test replaces it: the broker locations this release really trusts.
RELEASE_TRUST = frozenset().union(*broker_client.TRUSTED_BROKERS.values())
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


def blob_id(raw):
    return hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()


def scope_document(**changes):
    """The target repository's scope with one grant for the caller's release workflow."""
    grant = {
        "caller_owner_id": OWNER,
        "caller_repository_id": REPOSITORY_ID,
        "refs": ["refs/heads/main"],
        "events": ["push"],
        "workflows": [CALLER_WORKFLOW],
        "runner_environment": "github-hosted",
        "permissions": {"contents": "read"},
    }
    header = {
        "schema_version": 3,
        "repository": TARGET,
        "repository_id": TARGET_ID,
        "owner_id": TARGET_OWNER,
        "ref": "refs/heads/main",
        "environment": "default",
        "infrastructure_path": "infra",
        "grants": [grant],
    } | changes
    header = {name: value for name, value in header.items() if value is not None}
    return ("---\n" + yaml.safe_dump(header) + "---\nShared configuration for release jobs.\n").encode()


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
        self.leases, self.tokens, self.job, self.revoked = set(), {}, {}, []
        self.files = {}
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
            "tenants": {
                OWNER: tenant,
                TARGET_OWNER: {
                    "state_repository": TARGET_STATE,
                    "kms_key": KMS_KEY,
                    "state_app": {"client_id": "IvOtherState", "kms_key_version": KMS_KEY + "/cryptoKeyVersions/3"},
                    "provider_app": {"client_id": "IvOther", "kms_key_version": KMS_KEY + "/cryptoKeyVersions/4"},
                },
            },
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
        if url.hostname == "api.github.com":
            self.revoked.append((request.get_method(), url.path, request.get_header("Authorization")))
            return BytesIO(b"")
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
            f"repos/{TARGET_STATE}/installation": {"id": 3, "account": {"id": int(TARGET_OWNER)}},
            f"repos/{TARGET}/installation": {"id": 4, "account": {"id": int(TARGET_OWNER)}},
        } | self.files
        if method == "POST":
            repository = {
                "app/installations/1/access_tokens": {"id": 900, "full_name": STATE_REPOSITORY},
                "app/installations/2/access_tokens": {"id": int(REPOSITORY_ID)},
                "app/installations/3/access_tokens": {"id": 901, "full_name": TARGET_STATE},
                "app/installations/4/access_tokens": {"id": int(TARGET_ID), "full_name": TARGET},
            }[path]
            token = f"installation-token-{len(self.tokens)}"
            self.tokens[token] = (repository["id"], body["permissions"])
            return 201, json.dumps(
                {"token": token, "permissions": body["permissions"], "repositories": [repository]}
            ).encode()
        return 200, json.dumps(answers[path]).encode()

    def publish(self, scope, signature, signers):
        """Put a signed scope on the target's default branch and its signers in the target's state repository."""
        entry = lambda name, raw: {  # noqa: E731
            "path": name,
            "mode": "100644",
            "type": "blob",
            "size": len(raw),
            "sha": blob_id(raw),
        }
        blob = lambda raw: {"encoding": "base64", "content": base64.encodebytes(raw).decode()}  # noqa: E731
        tree = lambda *entries: {"truncated": False, "tree": list(entries)}  # noqa: E731
        git, state = f"repos/{TARGET}/git/", f"repos/{TARGET_STATE}/git/"
        self.files = {
            f"repos/{TARGET}": {
                "id": int(TARGET_ID),
                "full_name": TARGET,
                "default_branch": "main",
                "owner": {"id": int(TARGET_OWNER)},
            },
            git + "ref/heads/main": {"ref": "refs/heads/main", "object": {"type": "commit", "sha": TARGET_COMMIT}},
            git + "trees/" + TARGET_COMMIT: tree(
                {"path": "infra", "mode": "040000", "type": "tree", "sha": TARGET_INFRA}
            ),
            git + "trees/" + TARGET_INFRA: tree(entry("scope.md", scope), entry("scope.md.sig", signature)),
            git + "blobs/" + blob_id(scope): blob(scope),
            git + "blobs/" + blob_id(signature): blob(signature),
            state + "ref/heads/main": {"ref": "refs/heads/main", "object": {"type": "commit", "sha": COMMIT}},
            state + "trees/" + COMMIT: tree({"path": "config", "mode": "040000", "type": "tree", "sha": CONFIG_TREE}),
            state + "trees/" + CONFIG_TREE: tree(entry("allowed_signers", signers)),
            state + "blobs/" + blob_id(signers): blob(signers),
        }


def relay(world):
    """Loopback stand-in for the network of the `github-token` action: each request names its real URL."""

    def answer(handler):
        body = handler.rfile.read(int(handler.headers.get("Content-Length") or 0)) or None
        names = ("Authorization", "X-GitHub-OIDC-Token")
        headers = {name: handler.headers[name] for name in names if name in handler.headers}
        request = Request(handler.headers["X-Contract-Url"], data=body, headers=headers, method=handler.command)
        try:
            status, payload = 200, world.open(request).read()
        except HTTPError as error:
            status, payload = error.code, error.read()
        if urlsplit(request.full_url).hostname == "api.github.com":
            status = 204
        handler.send_response(status)
        handler.send_header("Content-Length", str(len(payload)))
        handler.end_headers()
        handler.wfile.write(payload)

    methods = dict.fromkeys(("do_GET", "do_POST", "do_DELETE"), answer) | {"log_message": lambda *arguments: None}
    return ThreadingHTTPServer(("127.0.0.1", 0), type("Relay", (BaseHTTPRequestHandler,), methods))


@unittest.skipUnless(shutil.which("age-keygen"), "age required")
class BrokerWireTests(unittest.TestCase):
    def setUp(self):
        self.world = World()
        self.area = Path(self.enterContext(tempfile.TemporaryDirectory()))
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
            "INFRA_STACKS": '[{"id":"default","providers":["integrations/github"]}]',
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
        outputs = self.area / "outputs"
        env = REQUEST | {"INFRA_BROKER": LOCATION, "GITHUB_OUTPUT": str(outputs)}
        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(read_state, "read", return_value=(None, "1" * 40, "2" * 40)) as read,
            patch.object(read_state.broker_client, "revoke") as revoke,
        ):
            read_state.main()
        grant = read.call_args.args[1]
        self.assertEqual(set(grant), {"state_repository", "state_token"})
        self.assertEqual(grant["state_repository"], STATE_REPOSITORY)
        self.assertEqual(self.world.tokens[grant["state_token"]], (900, {"contents": "read"}))
        revoke.assert_called_once_with(grant["state_token"])
        self.assertEqual(outputs.read_text(), f"path=\ncommit={'1' * 40}\nblob={'2' * 40}\n")


@unittest.skipUnless(shutil.which("age-keygen"), "age required")
class GithubTokenActionTests(unittest.TestCase):
    """The `github-token` action's own code, in `node`, against the broker."""

    def setUp(self):
        self.world = World()
        self.area = Path(self.enterContext(tempfile.TemporaryDirectory()))
        key = self.area / "signer"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        signers = b'owner namespaces="infra-workflows-scope" ' + key.with_suffix(".pub").read_bytes()
        scope = scope_document()
        sign = ["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", "infra-workflows-scope"]
        self.world.publish(scope, subprocess.run(sign, input=scope, capture_output=True, check=True).stdout, signers)
        for target in (auth, cloud):
            self.enterContext(patch.object(target, "fetch", self.world.upstream))
        server = relay(self.world)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.relay = f"http://127.0.0.1:{server.server_address[1]}/"

    def action(self, step, **env):
        state, output = self.area / "state", self.area / "output"
        environment = REQUEST | {
            "PATH": os.environ["PATH"],
            "CONTRACT_RELAY": self.relay,
            "CONTRACT_TRUSTED": hashlib.sha256(LOCATION.encode()).hexdigest(),
            "INPUT_BROKER": LOCATION,
            "INPUT_REPOSITORY": TARGET,
            "INPUT_PERMISSIONS": "contents: read",
            "GITHUB_STATE": str(state),
            "GITHUB_OUTPUT": str(output),
        }
        command = ["node", str(Path(__file__).with_name("github_token_action.mjs")), step]
        run = subprocess.run(command, env=environment | env, capture_output=True, text=True, timeout=120)
        return run, (state.read_text() if state.exists() else ""), (output.read_text() if output.exists() else "")

    def release_job(self, **claims):
        self.world.job = {
            "ref": "refs/heads/main",
            "event_name": "push",
            "workflow_ref": CALLER_WORKFLOW,
            "job_workflow_ref": CALLER_WORKFLOW,
        } | claims

    def test_a_granted_job_receives_a_read_token_for_the_target_alone_and_revokes_it(self):
        self.release_job()
        run, state, output = self.action("main")
        self.assertEqual((run.returncode, run.stderr), (0, ""))
        token = output.strip().removeprefix("token=")
        self.assertEqual(self.world.tokens[token], (int(TARGET_ID), {"contents": "read"}))
        self.assertEqual(state, output)
        self.assertIn("::add-mask::" + token, run.stdout.splitlines())
        self.assertEqual([line for line in run.stdout.splitlines() if not line.startswith("::add-mask::")], [])
        run, _, _ = self.action("post", STATE_token=token)
        self.assertEqual((run.returncode, run.stdout, run.stderr), (0, "", ""))
        self.assertEqual(self.world.revoked, [("DELETE", "/installation/token", "Bearer " + token)])

    def test_a_job_the_scope_does_not_grant_is_told_only_that_it_was_denied(self):
        self.release_job(event_name="workflow_dispatch")
        run, state, output = self.action("main")
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout.splitlines()[-1], "::error::GitHub token request failed (HTTP 403: denied)")
        self.assertEqual((state, output), ("", ""))


class SharedRuleTests(unittest.TestCase):
    """Rules each component holds its own copy of, because they share no code."""

    def test_the_action_trusts_exactly_the_broker_locations_the_workflow_release_lists(self):
        script = "import(process.argv[1]).then((action) => console.log(JSON.stringify([...action.TRUSTED_BROKERS])))"
        listed = subprocess.check_output(["node", "-e", script, (ACTION / "lib.mjs").as_uri()], text=True, timeout=60)
        self.assertEqual(frozenset(json.loads(listed)), RELEASE_TRUST)

    def test_the_broker_and_the_workflow_reach_the_same_verdict_on_a_scope_document(self):
        self.assertEqual(grants.FIELDS, signed_scope.FIELDS)
        self.assertEqual(grants.OPTIONAL_FIELDS, signed_scope.OPTIONAL_FIELDS)
        self.assertEqual(grants.NAMESPACE, signed_scope.NAMESPACE)
        identity = {"repository": TARGET, "repository_id": TARGET_ID, "owner_id": TARGET_OWNER}
        grant = yaml.safe_load(scope_document().split(b"---\n")[1])["grants"][0]
        recipient = "age1" + "q" * 58
        stack = {"id": "default", "adapter": "opentofu", "path": "infra"}
        accepted = {
            "one grant": {},
            "no grants": {"grants": None},
            "every optional field": {
                "exports": {"credentials": [recipient], "defaults": []},
                "reviewers": ["claude/sonnet:medium"],
            },
            "single reviewer": {"reviewer": {"adapter": "codex", "model": "model-1"}},
            "older schema": {"schema_version": 1},
            "several grants": {"grants": [grant, grant | {"permissions": {"contents": "write", "packages": "read"}}]},
            "tag, pull and self-hosted": {
                "grants": [grant | {"refs": ["refs/tags/v1", "refs/pull/7/merge"], "runner_environment": "self-hosted"}]
            },
            "an event named on": {"grants": [grant | {"events": ["on"]}]},
            "one stack": {"stacks": [stack]},
            "several stacks": {
                "stacks": [
                    stack | {"providers": ["example/dns", "example.cloud/prod_1"]},
                    # A later workflow release may add an adapter without a new broker.
                    {"id": "erp-2", "adapter": "vendor.tool-x", "path": "infra/erp/prod.eu"},
                ]
            },
            "sixteen stacks": {"stacks": [stack | {"id": f"s{n}", "path": f"infra/s{n}"} for n in range(16)]},
        }
        refused = {
            "unknown schema": {"schema_version": 4},
            "text schema": {"schema_version": "3"},
            "unknown field": {"issuer": "https://issuer.example"},
            "missing field": {"environment": None},
            "another root": {"infrastructure_path": "."},
            "tag ref": {"ref": "refs/tags/v1"},
            "ref with a dot segment": {"ref": "refs/heads/../main"},
            "lock ref": {"ref": "refs/heads/main.lock"},
            "numeric environment": {"environment": 1},
            "both reviewer forms": {"reviewer": {"adapter": "codex", "model": "m"}, "reviewers": ["codex/m:low"]},
            "unknown adapter": {"reviewer": {"adapter": "other", "model": "m"}},
            "repeated reviewer": {"reviewers": ["codex/m:low", "codex/m:low"]},
            "no reviewers": {"reviewers": []},
            "export recipient": {"exports": {"credentials": ["not-age"]}},
            "export name": {"exports": {"../escape": []}},
            "exports list": {"exports": []},
            "grants mapping": {"grants": grant},
            "no grants listed": {"grants": []},
            "too many grants": {"grants": [grant] * 33},
            "unknown grant field": {"grants": [grant | {"environment": "production"}]},
            "missing grant field": {"grants": [{name: value for name, value in grant.items() if name != "events"}]},
            "numeric caller": {"grants": [grant | {"caller_owner_id": 456}]},
            "ref pattern": {"grants": [grant | {"refs": ["refs/heads/*"]}]},
            "ref with an empty segment": {"grants": [grant | {"refs": ["refs/heads//main"]}]},
            "repeated ref": {"grants": [grant | {"refs": ["refs/heads/main", "refs/heads/main"]}]},
            "too many refs": {"grants": [grant | {"refs": [f"refs/heads/b{index}" for index in range(33)]}]},
            "event list of lists": {"grants": [grant | {"events": [["push"]]}]},
            "boolean event": {"grants": [grant | {"events": [True]}]},
            "workflow without a ref": {"grants": [grant | {"workflows": [CALLER_WORKFLOW.split("@")[0]]}]},
            "workflow at a commit": {"grants": [grant | {"workflows": [CALLER_WORKFLOW.split("@")[0] + "@" + COMMIT]}]},
            "workflow outside workflows": {
                "grants": [grant | {"workflows": ["tenant/project/ci.yml@refs/heads/main"]}]
            },
            "runner list": {"grants": [grant | {"runner_environment": ["github-hosted"]}]},
            "unknown runner": {"grants": [grant | {"runner_environment": "any"}]},
            "no permissions": {"grants": [grant | {"permissions": {}}]},
            "permission list": {"grants": [grant | {"permissions": ["contents"]}]},
            "administration": {"grants": [grant | {"permissions": {"administration": "read"}}]},
            "secrets": {"grants": [grant | {"permissions": {"contents": "read", "secrets": "read"}}]},
            "workflows permission": {"grants": [grant | {"permissions": {"workflows": "write"}}]},
            "organization permission": {"grants": [grant | {"permissions": {"organization_secrets": "read"}}]},
            "admin level": {"grants": [grant | {"permissions": {"contents": "admin"}}]},
            "no stacks listed": {"stacks": []},
            "stacks mapping": {"stacks": stack},
            "stack text": {"stacks": ["opentofu"]},
            "too many stacks": {"stacks": [stack | {"id": f"s{n}", "path": f"infra/s{n}"} for n in range(17)]},
            "unknown stack field": {"stacks": [stack | {"command": "make"}]},
            "missing stack field": {"stacks": [{name: value for name, value in stack.items() if name != "adapter"}]},
            "repeated stack id": {"stacks": [stack, stack | {"path": "infra/other"}]},
            "repeated stack path": {"stacks": [stack, stack | {"id": "other"}]},
            **{
                f"stack {field} {value!r}": {"stacks": [stack | {field: value}]}
                for field, values in {
                    "id": ["", "Default", "a_b", "-a", "a-", "a.b", "../a", "a\n", "a" * 33, 1, None],
                    "adapter": ["", "OpenTofu", "../x", "a b", "a/b", ["opentofu"]],
                    "path": [
                        "",
                        ".",
                        "other",
                        "/infra",
                        "infra/",
                        "infra//a",
                        "infra/../x",
                        "infra/.x",
                        "infrax",
                        "infra/a\n",
                    ],
                    "providers": [[], None, "example/dns", ["dns"], ["Example/dns"], ["a/b/c"], ["a/b", "a/b"], [1]],
                }.items()
                for value in values
            },
            "level list": {"grants": [grant | {"permissions": {"contents": ["read"]}}]},
        }
        documents = {name: (scope_document(**changes), True) for name, changes in accepted.items()}
        # The workflow's prose limit belongs to run admission, never to the document rules both sides share.
        documents["prose over the workflow's limit"] = (scope_document() + b"x" * signed_scope.PROSE_LIMIT, True)
        documents |= {name: (scope_document(**changes), False) for name, changes in refused.items()}
        valid = scope_document()
        documents |= {
            "duplicate key": (valid.replace(b"---\n", b"---\nref: refs/heads/main\n", 1), False),
            "no prose": (valid.split(b"---\n")[1].join([b"---\n", b"---\n \n"]), False),
            "no frontmatter": (b"Shared configuration.\n", False),
            "not UTF-8": (valid + b"\xff", False),
            "not YAML": (valid.replace(b"---\n", b"---\n{\n", 1), False),
            "a date for a ref": (valid.replace(b"- refs/heads/main", b"- 2001-01-01"), False),
            "an impossible date": (valid.replace(b"- refs/heads/main", b"- 2001-99-99"), False),
            "oversized": (valid + b"x" * 16384, False),
            "empty": (b"", False),
        }
        for name, (raw, expected) in documents.items():
            for context in (identity, identity | {"ref": "refs/heads/main"}, identity | {"repository_id": "790"}):
                # Acceptance is what is compared: each side refuses in its own way (the workflow
                # may raise something other than `Rejected`), and a refusal on either side grants nothing.
                verdicts = []
                for validate in (lambda: signed_scope.document(raw, context)[0], lambda: grants.document(raw, context)):
                    try:
                        header = validate()
                        verdicts.append((header.get("grants"), header.get("stacks")))
                    except Exception:
                        verdicts.append("refused")
                with self.subTest(name, context=context):
                    self.assertEqual(verdicts[0], verdicts[1])
                    if context.get("repository_id") == TARGET_ID:
                        self.assertEqual(verdicts[0] != "refused", expected)
                    else:
                        self.assertEqual(verdicts[0], "refused")
