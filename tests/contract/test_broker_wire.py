"""Wire contract between the two components: the workflow's broker clients against the broker itself.

This is the only file that imports both `infra_workflow` and `infra_broker`. A client's HTTP
request is handed to the broker's WSGI application as it was sent, and the broker's answer goes
back as the client would receive it, so a change to a path, header, body or answer field on one
side fails here. Google, GitHub and the Actions token endpoint are faked at each side's transport;
what each request must look like is asserted in the components' own tests, not again here.

The `github-token` action is a client too: its own code runs in `node` and its requests reach the
same broker through a loopback relay. The Odoo action the broker calls ships as a stateman module:
its own Python runs here against a small stand-in for Odoo's `env`. Three more things both sides must
agree on are held here: the verdict on a signed scope document and its closed set of fields, the broker
locations a release trusts, and what a tenant can opt in to in its settings.
"""

import base64
import datetime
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
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import yaml

from infra_broker import auth, cloud, grants, service
from infra_broker.issuers import cloudflare, odoo
from infra_workflow import broker_client, config, issued as issued_logins, providers, runtime, signed_scope, source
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
# The caller's own Odoo: the broker's service user, two users a scope before schema 4 names, an archived one,
# and an active user 1, whom a boolean `true` would otherwise select.
ODOO_URL, ODOO_ACTION = "https://odoo.example.invalid", 89
ODOO_USERS = {1: "first", 6: "broker", 7: "erp", 8: "crm", 9: "archived"}
ODOO_STACK = {"id": "erp", "adapter": "odoo", "path": "infra/erp", "odoo_user": 7}
# One Cloudflare account per tenant, and the addresses the caller's jobs come from.
ACCOUNTS = {OWNER: "a" * 32, TARGET_OWNER: "b" * 32}
ADDRESSES = ["93.184.216.34/32", "2606:2800:220:1::/64"]
CLOUDFLARE, THEIRS = "cloudflare/cloudflare", f"{TARGET_OWNER}/cloudflare/cloudflare"
OPTED_IN = {"preview": [CLOUDFLARE], "apply": [CLOUDFLARE]}
# What the schemas before 4 require besides.
LEGACY = {"environment": "default", "infrastructure_path": "infra"}
MERGE, HEAD, HEAD_INFRA = "1" * 40, "2" * 40, "3" * 40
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


def tree_entry(name, raw):
    return {"path": name, "mode": "100644", "type": "blob", "size": len(raw), "sha": blob_id(raw)}


def tree(*entries):
    return {"truncated": False, "tree": list(entries)}


def blob(raw):
    return {"encoding": "base64", "content": base64.encodebytes(raw).decode()}


def signer(area):
    """A new scope signer: the `allowed_signers` bytes that admit it, and its signature over a document."""
    key = Path(area) / "signer"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    command = ["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", "infra-workflows-scope"]
    signers = b'owner namespaces="infra-workflows-scope" ' + key.with_suffix(".pub").read_bytes()
    return signers, lambda raw: subprocess.run(command, input=raw, capture_output=True, check=True).stdout


def job_keys_module():
    """The code of the shipped action and cron, as stateman would deploy them for broker user 6."""
    script = """
    import { registerHooks } from 'node:module';
    const stub = 'export const lookup = (model, domain) => ({ model, domain });'
      + 'export const resource = (model, id, values) => ({ model, id, ...values });';
    const url = 'data:text/javascript,' + encodeURIComponent(stub);
    registerHooks({
      resolve: (name, context, next) =>
        name === '@godoo-dev/stateman' ? { url, shortCircuit: true } : next(name, context),
    });
    const { jobKeys } = await import(process.argv[1]);
    console.log(JSON.stringify(jobKeys({ brokerUserId: 6 })));
    """
    module = (ROOT / "components/odoo/job-keys.mjs").as_uri()
    command = ["node", "--input-type=module", "-e", script, module]
    action, cron = json.loads(subprocess.check_output(command, text=True, timeout=60))
    return action, cron


class OdooRows(list):
    """A recordset of the stand-in: a list of rows of one table."""

    def __init__(self, rows, table):
        super().__init__(rows)
        self.table = table

    @property
    def id(self):
        (row,) = self
        return row["id"]

    @property
    def login(self):
        (row,) = self
        return row["login"]

    def unlink(self):
        for row in list(self):
            self.table.remove(row)


class OdooEnvironment(dict):
    """`env`: the models by name, with the caller's `uid`, `context` and `registry` as attributes."""


def odoo_model(table, user):
    """The few ORM calls the action and the cron make, for one environment user."""

    def search(domain):
        compare = {
            "=": lambda left, right: left == right,
            "<": lambda left, right: left < right,
            "=like": lambda left, right: left.startswith(right.removesuffix("%")),
        }
        rows = (row for row in table if all(compare[op](row[name], value) for name, op, value in domain))
        return OdooRows(rows, table)

    def generate(scope, name, expiration_date):
        key = f"odoo-api-key-{len(table):027d}"
        row = {"id": len(table), "name": name, "scope": scope, "user_id": user, "key": key}
        table.append(row | {"expiration_date": expiration_date})
        return key

    return SimpleNamespace(
        sudo=lambda: odoo_model(table, user),
        with_user=lambda rows: odoo_model(table, rows.id),
        search=search,
        _generate=generate,
    )


class Odoo:
    """Odoo's JSON-RPC endpoint with the shipped action installed."""

    def __init__(self):
        self.action, self.cron = job_keys_module()
        self.users = [{"id": user, "login": login, "active": login != "archived"} for user, login in ODOO_USERS.items()]
        self.keys, self.cleared = [], 0

    def login(self, user, secret):
        password = user == 6 and secret == "service-password"
        return password or any(row["user_id"] == user and row["key"] == secret for row in self.keys)

    def run(self, code, user, context):
        def clear_cache():
            self.cleared += 1

        env = OdooEnvironment(
            {"res.users": odoo_model(self.users, user), "res.users.apikeys": odoo_model(self.keys, user)}
        )
        vars(env).update(uid=user, context=context, registry=SimpleNamespace(clear_cache=clear_cache))
        scope = {"env": env, "datetime": datetime, "UserError": RuntimeError}
        before = list(self.keys)
        try:
            exec(code, scope)
        except RuntimeError:
            # A failed call is rolled back as a whole.
            self.keys[:] = before
            raise
        return scope.get("action", False)

    def answer(self, body):
        """What Odoo answers: a failure is a `200` with an `error` that quotes the request."""
        params = json.loads(json.dumps(body["params"]))
        arguments = params["args"]
        if params["method"] == "authenticate":
            _, login, secret, _ = arguments
            user = next(row["id"] for row in self.users if row["login"] == login)
            return {"result": user if self.login(user, secret) else False}
        _, user, secret, model, method, records, options = arguments
        try:
            assert self.login(user, secret) and (model, method, records) == (
                "ir.actions.server",
                "run",
                [[ODOO_ACTION]],
            )
            return {"result": self.run(self.action["code"], user, options["context"])}
        except (AssertionError, RuntimeError):
            return {"error": {"message": "Odoo Server Error", "data": {"debug": json.dumps(params)}}}


class CloudflareAccounts:
    """Both tenants' accounts, each of which accepts only its own minter token."""

    def __init__(self):
        self.tokens = {account: [] for account in ACCOUNTS.values()}

    def answer(self, method, url, headers, body):
        account, _, path = url.removeprefix(cloudflare.ACCOUNTS).partition("/")
        if headers["Authorization"] != "Bearer minter-token-" + account:
            return 403, b""
        tokens = self.tokens[account]
        if method == "DELETE":
            tokens[:] = [token for token in tokens if "tokens/" + token["id"] != path]
            result = {}
        elif method == "POST":
            tokens.append({"id": f"t{len(tokens)}"} | body)
            result = tokens[-1] | {"value": f"cloudflare-token-{account[0]}-{len(tokens)}"}
        elif parse_qs(urlsplit(url).query)["page"] != ["1"]:
            result = []
        elif path.startswith("tokens/permission_groups"):
            names = {"Account Settings Read": "account", "DNS Read": "account.zone", "DNS Write": "account.zone"}
            result = [
                {"id": name.replace(" ", "-"), "name": name, "scopes": ["com.cloudflare.api." + level]}
                for name, level in names.items()
            ]
        else:
            result = tokens
        return 200, json.dumps({"success": True, "result": result}).encode()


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
        **LEGACY,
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
            "wrappedOdoo": {
                "purpose": "issuer",
                "adapter": "odoo",
                "url": ODOO_URL,
                "password": "service-password",
            },
        } | {
            "wrappedCloudflare" + owner: {
                "purpose": "issuer",
                "adapter": "cloudflare",
                "account_id": account,
                "api_token": "minter-token-" + account,
            }
            for owner, account in ACCOUNTS.items()
        }
        registry = {"config": "wrapped-config", "repositories": {REPOSITORY_ID: "wrapped-state"}}
        self.registry = json.dumps(registry).encode()
        self.leases, self.tokens, self.job, self.revoked = {}, {}, {}, []
        self.files, self.odoo, self.cloudflare = {}, None, CloudflareAccounts()
        self.settings = {"request_ip": ADDRESSES, "issued_logins": OPTED_IN}
        self.target_settings = {"issued_logins": OPTED_IN}
        tenant = {
            "state_repository": STATE_REPOSITORY,
            "kms_key": KMS_KEY,
            "state_app": {"client_id": "IvState", "kms_key_version": KMS_KEY + "/cryptoKeyVersions/1"},
            "provider_app": {"client_id": "IvProvider", "kms_key_version": KMS_KEY + "/cryptoKeyVersions/2"},
            "issuers": {
                "odoo": {
                    "secret": "wrappedOdoo",
                    "url": ODOO_URL,
                    "database": "example",
                    "login": "broker",
                    "action_id": ODOO_ACTION,
                },
                "cloudflare": {"secret": "wrappedCloudflare" + OWNER, "account_id": ACCOUNTS[OWNER]},
            },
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
                    "issuers": {
                        "cloudflare": {
                            "secret": "wrappedCloudflare" + TARGET_OWNER,
                            "account_id": ACCOUNTS[TARGET_OWNER],
                        }
                    },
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
        del limit
        content, body = body, body if isinstance(body, dict) else {}
        if url == auth.GITHUB_ACTIONS_JWKS:
            numbers = self.key.public_key().public_numbers()
            encode = lambda number: b64url(number.to_bytes((number.bit_length() + 7) // 8))  # noqa: E731
            return 200, json.dumps(
                {"keys": [{"kty": "RSA", "kid": "key", "n": encode(numbers.n), "e": encode(numbers.e)}]}
            ).encode()
        if url == cloud.METADATA_TOKEN:
            return 200, b'{"access_token": "runtime-access", "expires_in": 3600}'
        if url.startswith(cloud.STORAGE):
            if method == "GET":
                return (200, self.leases[url]) if url in self.leases else (404, b"")
            taken = url in self.leases
            self.leases.setdefault(url, content)
            return (412 if taken else 200), b""
        if url.endswith(":asymmetricSign"):
            return 200, json.dumps({"signature": b64(b"signature")}).encode()
        if url.endswith(":decrypt"):
            foreign = body["ciphertext"] == "wrappedCloudflare" + TARGET_OWNER
            holder = f"{TARGET_OWNER}:{TARGET_STATE}" if foreign else f"{OWNER}:{STATE_REPOSITORY}"
            bound = body["additionalAuthenticatedData"] == b64(holder.encode())
            plaintext = json.dumps(self.wrapped[body["ciphertext"]]).encode()
            return (200, json.dumps({"plaintext": b64(plaintext)}).encode()) if bound else (400, b"")
        if url == ODOO_URL + "/jsonrpc" and self.odoo is not None:
            return 200, json.dumps({"jsonrpc": "2.0", "id": body["id"]} | self.odoo.answer(body)).encode()
        if url.startswith(cloudflare.ACCOUNTS):
            return self.cloudflare.answer(method, url, headers, body)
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
            git + "trees/" + TARGET_INFRA: tree(tree_entry("scope.md", scope), tree_entry("scope.md.sig", signature)),
            git + "blobs/" + blob_id(scope): blob(scope),
            git + "blobs/" + blob_id(signature): blob(signature),
            state + "ref/heads/main": {"ref": "refs/heads/main", "object": {"type": "commit", "sha": COMMIT}},
            state + "trees/" + COMMIT: tree({"path": "config", "mode": "040000", "type": "tree", "sha": CONFIG_TREE}),
            state + "trees/" + CONFIG_TREE: tree(tree_entry("allowed_signers", signers)),
            state + "blobs/" + blob_id(signers): blob(signers),
        }

    def propose(self, scope, signature, signers, endorsement=None, target_signers=None):
        """Put a signed scope on the head of the caller's own pull request, whose merge commit the job runs at.

        `endorsement` is the other tenant's signature beside it, by a signer among `target_signers`.
        """
        git, state = f"repos/{REPOSITORY}/git/", f"repos/{STATE_REPOSITORY}/git/"
        signed = [tree_entry("scope.md", scope), tree_entry("scope.md.sig", signature)]
        if endorsement:
            signed.append(tree_entry(f"scope.md.{TARGET_OWNER}.sig", endorsement))
        settings = json.dumps(self.settings).encode()
        config = [
            tree_entry("allowed_signers", signers),
            tree_entry("keys.json", self.registry),
            tree_entry("settings.json", settings),
        ]
        self.files = {
            git + "commits/" + MERGE: {"sha": MERGE, "parents": [{"sha": "4" * 40}, {"sha": HEAD}]},
            git + "trees/" + HEAD: tree({"path": "infra", "mode": "040000", "type": "tree", "sha": HEAD_INFRA}),
            git + "trees/" + HEAD_INFRA: tree(*signed),
            git + "blobs/" + blob_id(scope): blob(scope),
            git + "blobs/" + blob_id(signature): blob(signature),
            state + "trees/" + CONFIG_TREE: tree(*config),
            state + "blobs/" + blob_id(signers): blob(signers),
            state + "blobs/" + blob_id(self.registry): blob(self.registry),
            state + "blobs/" + blob_id(settings): blob(settings),
        }
        if endorsement:
            target, theirs = f"repos/{TARGET_STATE}/git/", json.dumps(self.target_settings).encode()
            self.files |= {
                git + "blobs/" + blob_id(endorsement): blob(endorsement),
                target + "ref/heads/main": {"ref": "refs/heads/main", "object": {"type": "commit", "sha": COMMIT}},
                target + "trees/" + COMMIT: tree(
                    {"path": "config", "mode": "040000", "type": "tree", "sha": CONFIG_TREE}
                ),
                target + "trees/" + CONFIG_TREE: tree(
                    tree_entry("allowed_signers", target_signers), tree_entry("settings.json", theirs)
                ),
                target + "blobs/" + blob_id(target_signers): blob(target_signers),
                target + "blobs/" + blob_id(theirs): blob(theirs),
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


def connect(test, world):
    """Join the workflow's transport to the broker and the broker's to the faked world."""
    digest = hashlib.sha256(LOCATION.encode()).hexdigest()
    for target, name, replacement in [
        (broker_client, "TRUSTED_BROKERS", {"refs/tags/v2": frozenset({digest})}),
        (broker_client, "build_opener", world.opener),
        (providers, "build_opener", world.opener),
        (auth, "fetch", world.upstream),
        (cloud, "fetch", world.upstream),
        (odoo, "fetch", world.upstream),
        (cloudflare, "fetch", world.upstream),
    ]:
        test.enterContext(patch.object(target, name, replacement))
    test.enterContext(patch("builtins.print"))


@unittest.skipUnless(shutil.which("age-keygen"), "age required")
class BrokerWireTests(unittest.TestCase):
    def setUp(self):
        self.world = World()
        self.area = Path(self.enterContext(tempfile.TemporaryDirectory()))
        connect(self, self.world)

    def bootstrap(self, **job):
        """Run the job's bootstrap step as the workflow does and return its step outputs."""
        self.world.job = {"job_workflow_ref": WORKFLOW_REF, "event_name": "pull_request", "check_run_id": "9001"} | job
        outputs = self.area / "outputs"
        outputs.unlink(missing_ok=True)
        env = REQUEST | {
            "INFRA_BROKER": LOCATION,
            "INFRA_WORKFLOW_REF": WORKFLOW_REF,
            "INFRA_ALLOW_PROVIDER": "true",
            "INFRA_STACKS": '[{"id":"default","adapter":"opentofu","providers":["integrations/github"]}]',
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


class JobSteps(unittest.TestCase):
    """A managed job's bootstrap and cleanup steps, run as the workflow runs them."""

    world: World
    outputs: Path
    stacks: list

    def step(self, operation, check="9001", providers=(), job=None, **env):
        """Run the job's bootstrap or cleanup step; returns its outputs."""
        self.world.job = {
            "job_workflow_ref": WORKFLOW_REF,
            "event_name": "pull_request",
            "environment": "machines-planner",
            "check_run_id": check,
            "ref": "refs/pull/7/merge",
            "base_ref": "main",
            "sha": MERGE,
        } | (job or {})
        self.outputs.write_text("")
        environment = REQUEST | {
            "INFRA_BROKER": LOCATION,
            "INFRA_WORKFLOW_REF": WORKFLOW_REF,
            "INFRA_ALLOW_PROVIDER": "true",
            "INFRA_STACKS": json.dumps([stack | {"providers": list(providers)} for stack in self.stacks]),
            "INFRA_SOURCE_SHA": HEAD,
            "GITHUB_OUTPUT": str(self.outputs),
        }
        with patch.dict(os.environ, environment | env, clear=True):
            operation()
        return dict(line.split("=", 1) for line in self.outputs.read_text().splitlines())


@unittest.skipUnless(shutil.which("age-keygen"), "age required")
class CloudflareTokenTests(JobSteps):
    """One job's Cloudflare tokens for the accounts of two tenants, from the reviewed source to the cleanup."""

    def setUp(self):
        self.world = World()
        self.outputs = Path(self.enterContext(tempfile.TemporaryDirectory())) / "outputs"
        for name in ("own", "target"):
            (self.outputs.parent / name).mkdir()
        self.signers, self.sign = signer(self.outputs.parent / "own")
        self.target_signers, self.countersign = signer(self.outputs.parent / "target")
        # This tenant has no Odoo.
        del self.world.broker.config["tenants"][OWNER]["issuers"]["odoo"]
        self.propose()
        connect(self, self.world)

    def propose(self, endorsement=None):
        """Sign a scope of schema 4, which names neither a provider's permissions nor the other tenant."""
        own = {"repository": REPOSITORY, "repository_id": REPOSITORY_ID, "owner_id": OWNER}
        signed = [{"id": "edge", "adapter": "opentofu", "path": "infra"}]
        raw = scope_document(**own, schema_version=4, **dict.fromkeys(LEGACY), grants=None, stacks=signed)
        endorsement = endorsement or self.countersign(f"infra-workflows endorsement {TARGET_OWNER}\n".encode() + raw)
        self.world.propose(raw, self.sign(raw), self.signers, endorsement, self.target_signers)
        self.stacks = self.reviewed(signed)

    def reviewed(self, signed):
        """The stacks as the trust gate finds them in a root with an alias for the other tenant's account."""
        root = self.outputs.parent / "consumer"
        (root / "infra").mkdir(parents=True, exist_ok=True)
        (root / "infra/.terraform.lock.hcl").write_text(f'provider "registry.opentofu.org/{CLOUDFLARE}" {{}}\n')
        (root / "infra/main.tf").write_text(
            f"""
            variable "cloudflare_api_token_{TARGET_OWNER}" {{
              type      = string
              ephemeral = true
              sensitive = true
            }}
            provider "cloudflare" {{}}
            provider "cloudflare" {{
              alias     = "partner"
              api_token = var.cloudflare_api_token_{TARGET_OWNER}
            }}
            """
        )
        return source.discover(root, signed, OWNER)["stacks"]

    def run_step(self, operation, phase="preview", **env):
        """A step of the job for `phase`, with the logins the trust gate lists for it."""
        opted_in = config.parse_settings(json.dumps(self.world.settings)).issued_logins
        names = issued_logins.login_names(self.stacks, opted_in.get(phase, ()))
        push = {"event_name": "push", "environment": "machines-executor", "ref": "refs/heads/main", "sha": HEAD}
        job = push if phase == "apply" else None
        return self.step(operation, providers=[CLOUDFLARE], job=job, INFRA_LOGINS=json.dumps(names), **env)

    def held(self):
        return [[token["name"] for token in tokens] for tokens in self.world.cloudflare.tokens.values()]

    def test_each_tenants_account_issues_one_token_and_the_cleanup_ends_both(self):
        for phase, groups in {
            "preview": ["Account-Settings-Read", "DNS-Read"],
            "apply": ["Account-Settings-Read", "DNS-Read", "DNS-Write"],
        }.items():
            with self.subTest(phase=phase):
                check = {"preview": "9001", "apply": "9002"}[phase]
                outputs = self.run_step(prepare.prepare_bootstrap, phase, check=check)
                issued = json.loads(outputs["issued"])
                self.assertEqual(
                    issued,
                    {CLOUDFLARE: {"api_token": "cloudflare-token-a-1"}, THEIRS: {"api_token": "cloudflare-token-b-1"}},
                )
                module = issued_logins.LOGINS[CLOUDFLARE]
                self.assertEqual(
                    module.environment(issued[CLOUDFLARE]), {"CLOUDFLARE_API_TOKEN": "cloudflare-token-a-1"}
                )
                self.assertEqual(module.tenant_value(issued[THEIRS]), "cloudflare-token-b-1")
                self.assertEqual(self.held(), [[f"infra-workflows job {check} {phase}"]] * 2)
                for (token,) in self.world.cloudflare.tokens.values():
                    # Of the phase, for all the account's zones, and only from the caller's addresses.
                    found = [group["id"] for policy in token["policies"] for group in policy["permission_groups"]]
                    self.assertEqual(found, groups)
                    self.assertEqual(token["condition"], {"request.ip": {"in": ADDRESSES}})
                self.run_step(prepare.revoke_tokens, phase, check="900", INFRA_STATE_TOKEN="")
                self.assertEqual([len(names) for names in self.held()], [1, 1])
                # The branch and its scope may be gone by now.
                files, self.world.files = self.world.files, {}
                self.run_step(prepare.revoke_tokens, phase, check=check, INFRA_STATE_TOKEN=outputs["state-token"])
                self.assertEqual(self.held(), [[], []])
                self.world.files = files

    def test_a_phase_the_tenant_did_not_opt_in_to_asks_for_no_token_of_its_own(self):
        self.world.settings["issued_logins"] = {"preview": [CLOUDFLARE]}
        self.propose()
        outputs = self.run_step(prepare.prepare_bootstrap, "apply")
        self.assertEqual(list(json.loads(outputs["issued"])), [THEIRS])

    def test_a_refusal_by_the_other_tenant_is_named_and_leaves_a_clean_cleanup(self):
        self.propose(self.countersign(scope_document()))
        with self.assertRaisesRegex(Rejected, r"HTTP 403: target_signature"):
            self.run_step(prepare.prepare_bootstrap)
        self.assertEqual(self.held(), [[], []])
        self.run_step(prepare.revoke_tokens, INFRA_STATE_TOKEN="")
        self.world.target_settings = {"issued_logins": {"preview": [CLOUDFLARE]}}
        self.propose()
        with self.assertRaisesRegex(Rejected, r"HTTP 403: issued_logins"):
            self.run_step(prepare.prepare_bootstrap, "apply", check="9002")
        self.assertEqual(self.held(), [[], []])


@unittest.skipUnless(shutil.which("age-keygen"), "age required")
class OdooKeyTests(JobSteps):
    """One job's Odoo keys, from the reviewed stacks through the broker to the shipped action and back."""

    def setUp(self):
        self.world = World()
        self.world.odoo = self.odoo = Odoo()
        self.outputs = Path(self.enterContext(tempfile.TemporaryDirectory())) / "outputs"
        self.signers, self.sign = signer(self.outputs.parent)
        self.propose(ODOO_STACK, ODOO_STACK | {"id": "crm", "path": "infra/crm", "odoo_user": 8})
        connect(self, self.world)

    def propose(self, *stacks, **changes):
        """Sign a scope with these stacks onto the pull request's head."""
        own = {"repository": REPOSITORY, "repository_id": REPOSITORY_ID, "owner_id": OWNER}
        self.stacks = list(stacks)
        raw = scope_document(**own, grants=None, stacks=self.stacks, **changes)
        self.world.propose(raw, self.sign(raw), self.signers)

    def names(self):
        return [row["name"] for row in self.odoo.keys]

    def test_each_stack_receives_a_key_of_its_signed_user_and_the_cleanup_ends_the_jobs_keys_alone(self):
        issued = json.loads(self.step(prepare.prepare_bootstrap)["issued"])
        environments = {name: issued_logins.STACKS["odoo"].environment(login) for name, login in issued.items()}
        self.assertEqual(
            environments,
            {
                login: {"ODOO_URL": ODOO_URL, "ODOO_DB": "example", "ODOO_USER": login, "ODOO_PASSWORD": key["key"]}
                for login, key in zip(("erp", "crm"), self.odoo.keys, strict=True)
            },
        )
        self.assertEqual([(key["user_id"], key["scope"]) for key in self.odoo.keys], [(7, None), (8, None)])
        self.assertEqual({key["name"].split()[-1] for key in self.odoo.keys}, {"9001"})
        key = self.odoo.keys[0]
        remaining = key["expiration_date"] - datetime.datetime.now(datetime.UTC).replace(tzinfo=None)
        # Longer than the longest managed job. With the cron's interval, and what Odoo's scheduler may
        # be late (it polls every 60 to 69 seconds), at most an hour.
        self.assertGreater(remaining, datetime.timedelta(minutes=45))
        self.assertEqual((self.odoo.cron["interval_type"], self.odoo.cron["active"]), ("minutes", True))
        late = datetime.timedelta(minutes=self.odoo.cron["interval_number"] + 2)
        self.assertLessEqual(remaining + late, datetime.timedelta(hours=1))
        self.step(prepare.prepare_bootstrap, check="90010")
        self.step(prepare.revoke_tokens)
        self.assertEqual([name.split()[-1] for name in self.names()], ["90010"] * 2)
        self.assertEqual(self.odoo.cleared, 1)
        # A second cleanup finds nothing and is no failure.
        self.step(prepare.revoke_tokens)

    def test_a_scope_of_schema_4_runs_as_the_user_its_tenant_sets(self):
        stack = {name: value for name, value in ODOO_STACK.items() if name != "odoo_user"}
        self.propose(stack, schema_version=4, **dict.fromkeys(LEGACY))
        with self.assertRaisesRegex(Rejected, "HTTP 403: issuer_settings"):
            self.step(prepare.prepare_bootstrap)
        self.world.broker.config["tenants"][OWNER]["issuers"]["odoo"]["job_user"] = 8
        self.assertEqual(
            json.loads(self.step(prepare.prepare_bootstrap, check="9002")["issued"])["erp"]["login"], "crm"
        )
        self.assertEqual([key["user_id"] for key in self.odoo.keys], [8])

    def test_sixteen_stacks_of_one_user_get_a_key_each_in_two_calls_and_one_bad_id_leaves_none(self):
        stacks = [ODOO_STACK | {"id": f"s{n}", "path": f"infra/s{n}"} for n in range(16)]
        self.propose(*stacks)
        with patch.object(self.odoo, "answer", side_effect=self.odoo.answer) as answer:
            issued = json.loads(self.step(prepare.prepare_bootstrap)["issued"])
        self.assertEqual(answer.call_count, 2)
        self.assertEqual(len({login["api_key"] for login in issued.values()}), 16)
        self.step(prepare.revoke_tokens)
        self.assertEqual(self.odoo.keys, [])
        # An unknown user, an archived one, and the broker's own: with its key a job could mint more.
        for user in (99, 9, 6):
            self.propose(*stacks[:3], stacks[3] | {"odoo_user": user})
            with self.subTest(user=user), self.assertRaisesRegex(Rejected, "HTTP 502: odoo"):
                self.step(prepare.prepare_bootstrap, check=f"90{user}")
            self.assertEqual(self.odoo.keys, [])

    def test_a_key_whose_answer_was_lost_is_revoked_and_one_minted_after_the_cleanup_is_left_to_the_cron(self):
        deliver = self.world.open

        def lose(request, timeout=None):
            answer = deliver(request, timeout)
            if request.full_url.endswith("/v1/bootstrap"):
                raise TimeoutError
            return answer

        with patch.object(self.world, "open", lose), self.assertRaisesRegex(Rejected, "broker login failed"):
            self.step(prepare.prepare_bootstrap)
        self.assertEqual(len(self.odoo.keys), 2)
        self.step(prepare.revoke_tokens)
        self.assertEqual(self.odoo.keys, [])

        self.propose(ODOO_STACK)
        self.step(prepare.revoke_tokens, check="9002")
        self.step(prepare.prepare_bootstrap, check="9002")
        self.step(prepare.prepare_bootstrap, check="9003")
        past = datetime.datetime(2000, 1, 1)
        self.odoo.keys[0]["expiration_date"] = past
        self.odoo.keys.append(
            {"id": 99, "name": "someone's own key", "user_id": 7, "key": "x", "expiration_date": past}
        )
        cleared = self.odoo.cleared
        for _ in range(2):
            self.odoo.run(self.odoo.cron["code"], 1, {})
        self.assertEqual([name.split()[-1] for name in self.names()], ["9003", "key"])
        # Every run, because Odoo's own cleanup may have deleted the row without clearing its cache.
        self.assertEqual(self.odoo.cleared, cleared + 2)

    def ask(self, *names, check="9001", **job):
        """Ask for runtime keys as `apply` does, in a push run of the commit the signed scope is on."""
        self.world.job = {
            "job_workflow_ref": WORKFLOW_REF,
            "event_name": "push",
            "environment": "machines-executor",
            "check_run_id": check,
            "ref": "refs/heads/main",
            "sha": HEAD,
        } | job
        location = broker_client.managed(LOCATION, WORKFLOW_REF)
        return broker_client.runtime_keys(location, REQUEST, list(names), HEAD)

    def test_a_runtime_key_has_no_expiry_and_outlives_the_cleanup_of_its_job_and_the_cron(self):
        self.propose(ODOO_STACK | {"runtime_keys": {"app_odoo": 8, "other": 7}}, exports={"app_odoo": [], "other": []})
        self.step(prepare.prepare_bootstrap)
        keys = self.ask("app_odoo")
        _, row = self.odoo.keys
        self.assertEqual(keys, {"app_odoo": row["key"]})
        self.assertEqual((row["user_id"], row["scope"], row["expiration_date"]), (8, None, None))
        self.step(prepare.revoke_tokens)
        self.odoo.run(self.odoo.cron["code"], 1, {})
        self.assertEqual(self.odoo.keys, [row])

    def test_a_job_asks_once_for_runtime_keys_also_when_it_needed_none(self):
        self.propose(ODOO_STACK | {"runtime_keys": {"app_odoo": 8}}, exports={"app_odoo": []})
        self.assertEqual(self.ask(), {})
        with self.assertRaisesRegex(Rejected, "HTTP 409: replayed"):
            self.ask("app_odoo")
        with self.assertRaisesRegex(Rejected, "HTTP 403: environment"):
            self.ask("app_odoo", check="9002", environment="machines-planner")
        # As for a job's own key: with one of the broker's user, its holder could mint more.
        self.propose(ODOO_STACK | {"runtime_keys": {"app_odoo": 6}}, exports={"app_odoo": []})
        with self.assertRaisesRegex(Rejected, "HTTP 502: odoo"):
            self.ask("app_odoo", check="9003")
        self.assertEqual(self.odoo.keys, [])

    def test_the_action_serves_the_broker_alone_and_only_its_own_kind_of_job_name(self):
        settings = dict(self.world.broker.config["tenants"][OWNER]["issuers"]["odoo"])
        del settings["secret"]
        secret = {"url": ODOO_URL, "password": "service-password"}
        (key,) = odoo.issue(settings, secret, "1", [{"odoo_user": 7}])
        with self.subTest("a job with its key"), self.assertRaises(odoo.Denied) as denied:
            odoo.issue(settings | {"login": "erp"}, secret | {"password": key["api_key"]}, "2", [{"odoo_user": 8}])
        self.assertEqual(denied.exception.category, "odoo")
        # The action holds to one user per ID by itself, whatever the broker sends.
        for user in ([7], [7, 8], "7", 7.0, True, False, None):
            with self.subTest(user=user), self.assertRaises(odoo.Denied):
                odoo.issue(settings, secret, "3", [{"odoo_user": user}])
        for check in ("", "1%", "1' or", "٣"):
            with self.subTest(check=check), self.assertRaises(odoo.Denied):
                odoo.revoke(settings, secret, check)
        self.assertEqual([row["key"] for row in self.odoo.keys], [key["api_key"]])


@unittest.skipUnless(shutil.which("age-keygen"), "age required")
class GithubTokenActionTests(unittest.TestCase):
    """The `github-token` action's own code, in `node`, against the broker."""

    def setUp(self):
        self.world = World()
        self.area = Path(self.enterContext(tempfile.TemporaryDirectory()))
        signers, sign = signer(self.area)
        scope = scope_document()
        self.world.publish(scope, sign(scope), signers)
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

    def test_a_job_the_scope_does_not_grant_is_told_so(self):
        self.release_job(event_name="workflow_dispatch")
        run, state, output = self.action("main")
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout.splitlines()[-1], "::error::GitHub token request failed (HTTP 403: not_granted)")
        self.assertEqual((state, output), ("", ""))


class SharedRuleTests(unittest.TestCase):
    """Rules each component holds its own copy of, because they share no code."""

    def test_the_action_trusts_exactly_the_broker_locations_the_workflow_release_lists(self):
        script = "import(process.argv[1]).then((action) => console.log(JSON.stringify([...action.TRUSTED_BROKERS])))"
        listed = subprocess.check_output(["node", "-e", script, (ACTION / "lib.mjs").as_uri()], text=True, timeout=60)
        self.assertEqual(frozenset(json.loads(listed)), RELEASE_TRUST)

    def test_the_broker_and_the_workflow_accept_the_same_optional_provider_permissions(self):
        self.assertEqual(service.OPTIONAL_PROVIDER_PERMISSIONS.keys(), config.OPTIONAL_GITHUB_PROVIDER_PERMISSIONS)

    def test_the_broker_and_the_workflow_have_the_same_logins_issued(self):
        self.assertEqual(service.login_issuers().keys(), issued_logins.LOGINS.keys())
        accepted = [{}, OPTED_IN, {"preview": [CLOUDFLARE]}, {"preview": [CLOUDFLARE], "apply": []}]
        refused = [
            *(None, [], CLOUDFLARE, [CLOUDFLARE], {"plan": [CLOUDFLARE]}, OPTED_IN | {"other": []}),
            *(
                {"apply": value}
                for value in (None, CLOUDFLARE, [CLOUDFLARE] * 2, ["example/dns"], [THEIRS], [[]], [7], {})
            ),
        ]
        for value, expected in [*((value, True) for value in accepted), *((value, False) for value in refused)]:
            with self.subTest(value=value):
                try:
                    workflow = bool(config.parse_settings(json.dumps({"issued_logins": value})))
                except Rejected:
                    workflow = False
                self.assertEqual((service.valid_logins(value), workflow), (expected, expected))

    def test_the_broker_and_the_workflow_accept_the_same_request_addresses(self):
        accepted = [*ADDRESSES, "93.184.0.0/16", "2606:2800::/32", "93.184.216.0/24"]
        refused = [
            "0.0.0.0/0",
            "::/0",
            "93.0.0.0/8",
            "93.184.0.0/15",
            "2606:2800::/31",
            # Another spelling of a block, or one with host bits.
            "93.184.216.34",
            "93.184.216.34/24",
            "93.184.216.0/255.255.255.0",
            "2606:2800:0220:1::/64",
            "2606:2800:220:1:0::/64",
            " 93.184.216.34/32",
            # Not public.
            "10.1.0.0/16",
            "100.64.0.0/16",
            "127.0.0.1/32",
            "192.0.2.1/32",
            "224.0.1.0/24",
            "fd00::/64",
            "ff0e::/64",
            "address",
            "",
            34,
            True,
            None,
            ["93.184.216.34/32"],
        ]
        for value, expected in [*((value, True) for value in accepted), *((value, False) for value in refused)]:
            with self.subTest(value=value):
                self.assertEqual((service.valid_address(value), config.valid_address(value)), (expected, expected))
        files = {"settings.json": json.dumps({"request_ip": accepted}).encode()}
        self.assertEqual(self.addresses(files), [accepted, None])
        many = [f"93.184.216.{n}/32" for n in range(33)]
        self.assertEqual(
            self.addresses({"settings.json": json.dumps({"request_ip": many[:32]}).encode()})[0], many[:32]
        )
        for value in (many, [], None, accepted[:1] * 2, accepted[0], {"in": accepted}, [*accepted, "::/0"]):
            with self.subTest(value=value):
                files = {"settings.json": json.dumps({"request_ip": value}).encode()}
                self.assertEqual(self.addresses(files), ["refused", "refused"])
        self.assertEqual(self.addresses({"settings.json": b"{}"}), [[], None])

    @staticmethod
    def addresses(files):
        """What the broker reads as the caller's addresses, and the workflow's verdict on the same settings."""
        verdicts = []
        for read in (
            lambda: service.Broker({"audience": "x", "workflow_ref": WORKFLOW_REF}, None)._request_ip(files),
            lambda: config.parse_settings(files["settings.json"]) and None,
        ):
            try:
                verdicts.append(read())
            except (service.Denied, Rejected):
                verdicts.append("refused")
        return verdicts

    def verdicts(self, raw, context=None):
        """What each side accepts of a document, `refused` when it does not accept it."""
        context = context or {"repository": TARGET, "repository_id": TARGET_ID, "owner_id": TARGET_OWNER}
        found = []
        for validate in (lambda: signed_scope.document(raw, context)[0], lambda: grants.document(raw, context)):
            # Acceptance is what is compared: each side refuses in its own way (the workflow may raise
            # something other than `Rejected`), and a refusal on either side grants nothing.
            try:
                header = validate()
                found.append((header.get("grants"), header.get("stacks")))
            except Exception:
                found.append("refused")
        return found

    def test_the_frontmatter_is_closed(self):
        """docs/intent.md#the-signed-scope-is-closed. A provider, adapter or issuer never adds a field: change these
        sets only with the owner's decision to change the scope's own schema."""
        fields = {"schema_version", "repository", "repository_id", "owner_id", "ref", "stacks", "exports", "grants"}
        stack_fields = {"id", "adapter", "path", "providers"}
        for side in (grants, signed_scope):
            self.assertEqual(side.FIELDS | side.OPTIONAL_FIELDS, fields)
            self.assertEqual(side.STACK_FIELDS | side.OPTIONAL_STACK_FIELDS, stack_fields)

        recipient = "age1" + "q" * 58
        stacks = [
            {"id": "default", "adapter": "opentofu", "path": "infra", "providers": [CLOUDFLARE]},
            {"id": "erp", "adapter": "odoo", "path": "infra/erp"},
        ]
        closed = {"schema_version": 4, "stacks": stacks, "exports": {"out": [recipient]}} | dict.fromkeys(LEGACY)
        self.assertEqual(set(yaml.safe_load(scope_document(**closed).split(b"---\n")[1])), fields)
        accepted = [{}, {"exports": None}, {"grants": None}, {"stacks": None}]
        refused = [
            *({name: value} for name, value in LEGACY.items()),
            LEGACY,
            {"reviewer": {"adapter": "codex", "model": "model-1"}},
            {"reviewers": ["claude/sonnet:medium"]},
            *({name: "x"} for name in ("tenant", "tenants", "cloudflare", "issuers", "verification")),
            *(
                {"stacks": [stack | field, other]}
                for stack, other in (stacks, stacks[::-1])
                for field in (
                    {"odoo_user": 7},
                    {"odoo_user": 7, "runtime_keys": {"out": 57}},
                    {"runtime_keys": {"out": 57}},
                    {
                        "cloudflare": {
                            "preview": {"zone": ["DNS Read"]},
                            "apply": {"zone": ["DNS Write"]},
                            "zones": ["*"],
                        }
                    },
                    {"tenant": OWNER},
                    {"tenant": TARGET_OWNER},
                    {"reviewer": "codex"},
                    {"tenant_logins": [THEIRS]},
                )
            ),
            *({name: None} for name in ("repository", "repository_id", "owner_id", "ref")),
        ]
        for changes, expected in [*((value, True) for value in accepted), *((value, False) for value in refused)]:
            with self.subTest(changes=changes):
                workflow, broker = self.verdicts(scope_document(**closed | changes))
                self.assertEqual(workflow, broker)
                self.assertEqual(workflow != "refused", expected)

    def test_the_broker_and_the_workflow_reach_the_same_verdict_on_a_scope_document(self):
        for name in ("FIELDS", "OPTIONAL_FIELDS", "LEGACY_SCHEMAS", "LEGACY_FIELDS", "LEGACY_OPTIONAL_FIELDS"):
            self.assertEqual(getattr(grants, name), getattr(signed_scope, name))
        self.assertEqual(grants.NAMESPACE, signed_scope.NAMESPACE)
        self.assertEqual(grants.PERMISSIONS, signed_scope.GRANT_PERMISSIONS)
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
            "workflows at write": {"grants": [grant | {"permissions": {"contents": "write", "workflows": "write"}}]},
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
            "odoo stacks of one user and of two": {
                "stacks": [
                    stack,
                    ODOO_STACK,
                    ODOO_STACK | {"id": "erp-2", "path": "infra/erp-2", "providers": ["a/b"]},
                    ODOO_STACK | {"id": "crm", "path": "infra/crm", "odoo_user": 2147483647},
                ]
            },
            "schema 4": {"schema_version": 4, **dict.fromkeys(LEGACY), "stacks": [stack], "exports": {"out": []}},
            "sixteen stacks": {"stacks": [stack | {"id": f"s{n}", "path": f"infra/s{n}"} for n in range(16)]},
            "runtime keys of two stacks": {
                "stacks": [
                    ODOO_STACK | {"runtime_keys": {"app": 57, "web": 57}},
                    ODOO_STACK | {"id": "crm", "path": "infra/crm", "runtime_keys": {"batch": 7}},
                ],
                "exports": {"app": [recipient], "web": [], "batch": None, "an_output": []},
            },
            "sixteen runtime keys": {
                "stacks": [ODOO_STACK | {"runtime_keys": {f"k{n}": 7 for n in range(16)}}],
                "exports": {f"k{n}": [] for n in range(16)},
            },
        }
        refused = {
            "unknown schema": {"schema_version": 5},
            "schema 4 with the fields of an earlier one": {"schema_version": 4},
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
            "workflows at read": {"grants": [grant | {"permissions": {"contents": "write", "workflows": "read"}}]},
            "organization permission": {"grants": [grant | {"permissions": {"organization_secrets": "read"}}]},
            "admin level": {"grants": [grant | {"permissions": {"contents": "admin"}}]},
            "no stacks listed": {"stacks": []},
            "stacks mapping": {"stacks": stack},
            "stack text": {"stacks": ["opentofu"]},
            "too many stacks": {"stacks": [stack | {"id": f"s{n}", "path": f"infra/s{n}"} for n in range(17)]},
            "unknown stack field": {"stacks": [stack | {"command": "make"}]},
            "missing stack field": {"stacks": [{name: value for name, value in stack.items() if name != "adapter"}]},
            "odoo stack without a user": {"stacks": [stack | {"adapter": "odoo"}]},
            "odoo stack with another field": {"stacks": [ODOO_STACK | {"odoo_login": "erp"}]},
            "another adapter with a user": {"stacks": [stack | {"odoo_user": 7}]},
            "an adapter no module serves with a user": {"stacks": [stack | {"adapter": "odoo.next", "odoo_user": 7}]},
            **{
                f"odoo user {value!r}": {"stacks": [ODOO_STACK | {"odoo_user": value}]}
                for value in [0, -7, 1 << 31, 7.0, "7", "erp@example.invalid", True, None, [7]]
            },
            **{
                f"runtime keys {value!r}": {"stacks": [ODOO_STACK | {"runtime_keys": value}], "exports": {"app": []}}
                for value in [None, {}, [], ["app"], "app", 57]
                + [{"app": user} for user in [0, -7, 1 << 31, 7.0, "57", True, None, [57], {"user": 57}]]
            },
            **{
                f"{name} on an {base['adapter']} stack": {"stacks": [base | {name: value}]}
                # Both as the schemas before 4 once had them.
                for name, value in {
                    "cloudflare": {"preview": {"zone": ["DNS Read"]}, "apply": {"zone": ["DNS Write"]}, "zones": ["*"]},
                    "tenant": OWNER,
                }.items()
                for base in (stack, ODOO_STACK)
            },
            "its own tenant on a stack": {"stacks": [stack | {"tenant": TARGET_OWNER}]},
            "runtime key without exports": {"stacks": [ODOO_STACK | {"runtime_keys": {"app": 57}}]},
            "runtime key without its export": {
                "stacks": [ODOO_STACK | {"runtime_keys": {"app": 57, "web": 57}}],
                "exports": {"app": []},
            },
            "one runtime key of two stacks": {
                "stacks": [
                    ODOO_STACK | {"runtime_keys": {"app": 57}},
                    ODOO_STACK | {"id": "crm", "path": "infra/crm", "runtime_keys": {"app": 57}},
                ],
                "exports": {"app": []},
            },
            "too many runtime keys": {
                "stacks": [ODOO_STACK | {"runtime_keys": {f"k{n}": 7 for n in range(17)}}],
                "exports": {f"k{n}": [] for n in range(17)},
            },
            "another adapter with runtime keys": {
                "stacks": [stack | {"runtime_keys": {"app": 57}}],
                "exports": {"app": []},
            },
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
            **{
                # As a signer would write it. YAML 1.1 reads several of these as a number that differs from the text.
                f"odoo user spelled {text}": (
                    scope_document(stacks=[ODOO_STACK]).replace(b"odoo_user: 7\n", f"odoo_user: {text}\n".encode()),
                    accepted,
                )
                for text, accepted in {
                    "34": True,
                    "34  # admin@example.com": True,
                    "034": False,
                    "0x22": False,
                    "0b11": False,
                    "3_4": False,
                    "1:30": False,
                    "+34": False,
                    "'34'": False,
                    "true": False,
                    "34.0": False,
                }.items()
            },
            "a schema version spelled another way": (valid.replace(b"schema_version: 3", b"schema_version: 0x3"), True),
            "a boolean schema version": (valid.replace(b"schema_version: 3", b"schema_version: true"), False),
            "a date for a ref": (valid.replace(b"- refs/heads/main", b"- 2001-01-01"), False),
            "an impossible date": (valid.replace(b"- refs/heads/main", b"- 2001-99-99"), False),
            "oversized": (valid + b"x" * 16384, False),
            "empty": (b"", False),
        }
        for name, (raw, expected) in documents.items():
            for context in (identity, identity | {"ref": "refs/heads/main"}, identity | {"repository_id": "790"}):
                verdicts = self.verdicts(raw, context)
                with self.subTest(name, context=context):
                    self.assertEqual(verdicts[0], verdicts[1])
                    if context.get("repository_id") == TARGET_ID:
                        self.assertEqual(verdicts[0] != "refused", expected)
                    else:
                        self.assertEqual(verdicts[0], "refused")
