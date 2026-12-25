"""Per-job Odoo keys: who gets one, for which user of which commit's signed scope, and what reaches Odoo."""

from io import BytesIO, StringIO
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import yaml

from infra_broker import odoo, service
from infra_broker.auth import GITHUB_ACTIONS, Principal
from infra_broker.transport import Denied

KMS_KEY = "projects/example/locations/global/keyRings/ring/cryptoKeys/tenant"
WORKFLOW = "product/infra-workflows/.github/workflows/infra.yml@refs/tags/v2"
CONFIG_COMMIT, PUSHED, MERGE, HEAD = "c" * 40, "a" * 40, "b" * 40, "d" * 40
SETTINGS: dict = {
    "url": "https://odoo.example.invalid",
    "database": "example",
    "login": "broker@example.invalid",
    "password": "wrappedOdoo",
    "action_id": 89,
}
PASSWORD, KEY = "service-password", "0123456789abcdef" * 2
ASK = {"odoo": True}


def app(client_id, version):
    return {"client_id": client_id, "kms_key_version": f"{KMS_KEY}/cryptoKeyVersions/{version}"}


def configuration(**changes):
    tenant = {
        "state_repository": "tenant/infra-state",
        "kms_key": KMS_KEY,
        "state_app": app("IvState", 1),
        "provider_app": app("IvProvider", 2),
        "odoo": SETTINGS,
    } | changes
    return {
        "audience": "broker",
        "workflow_ref": WORKFLOW,
        "lease_bucket": "lease-bucket",
        "tenants": {"456": {name: value for name, value in tenant.items() if value is not None}},
    }


def job(**changes):
    claims = {
        "repository_owner_id": "456",
        "repository_id": "123",
        "repository": "tenant/project",
        "job_workflow_ref": WORKFLOW,
        "runner_environment": "github-hosted",
        "environment": service.EXECUTOR,
        "event_name": "push",
        "ref": "refs/heads/main",
        "sha": PUSHED,
        "check_run_id": "9001",
    }
    return {name: value for name, value in (claims | changes).items() if value is not None}


PULL_REQUEST = {
    "event_name": "pull_request",
    "environment": service.PLANNER,
    "ref": "refs/pull/7/merge",
    "base_ref": "main",
    "sha": MERGE,
}


def scope(user="erp@example.invalid", **changes):
    stacks = [{"id": "default", "adapter": "opentofu", "path": "infra"}]
    if user:
        stacks.append({"id": "erp", "adapter": "odoo", "path": "infra/erp", "odoo_user": user})
    header = {
        "schema_version": 3,
        "repository": "tenant/project",
        "repository_id": "123",
        "owner_id": "456",
        "ref": "refs/heads/main",
        "environment": "default",
        "infrastructure_path": "infra",
        "stacks": stacks,
    } | changes
    return ("---\n" + yaml.safe_dump(header) + "---\nLimits.\n").encode()


class FakeCloud:
    def __init__(self):
        age = "AGE-SECRET-KEY-1" + "Q" * 58
        self.calls, self.scopes, self.signers = [], {}, b""
        self.wrapped = {
            "config": {"purpose": "config", "age_key": age},
            "state": {"purpose": "state", "repository_id": "123", "age_key": age},
            "own": {"purpose": "state", "repository_id": "900", "age_key": age},
            "wrappedOdoo": {"purpose": "odoo", "url": SETTINGS["url"], "password": PASSWORD},
        }

    def lease(self, bucket, owner_id, check_run_id):
        self.calls.append(("lease", bucket, owner_id, check_run_id))

    def installation_token(self, app, repository, permissions, *, repository_id=None, owner_id=None):
        del owner_id
        self.calls.append(("mint", app["client_id"], repository, permissions, repository_id))
        return f"{app['client_id']}-token"

    def config_files(self, token, repository, names):
        del token, repository
        registry = {"config": "config", "repositories": {"123": "state", "900": "own"}}
        files = {"keys.json": json.dumps(registry).encode(), "allowed_signers": self.signers}
        return CONFIG_COMMIT, {name: files[name] for name in names if name in files}

    def unwrap(self, key, ciphertext, aad):
        self.calls.append(("unwrap", key, ciphertext, aad))
        return json.dumps(self.wrapped[ciphertext]).encode()

    def merged_head(self, token, repository, commit):
        self.calls.append(("merge", token, repository, commit))
        return HEAD

    def committed_scope(self, token, repository, commit):
        self.calls.append(("scope", token, repository, commit))
        return self.scopes[commit]


class OdooTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.area = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        for name in ("owner", "stranger"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(cls.area / name)], check=True)
        cls.signers = b'owner namespaces="infra-workflows-scope" ' + (cls.area / "owner.pub").read_bytes()

    def sign(self, raw, name="owner"):
        command = ["ssh-keygen", "-Y", "sign", "-f", str(self.area / name), "-n", "infra-workflows-scope"]
        return raw, subprocess.run(command, input=raw, capture_output=True, check=True).stdout

    def setUp(self):
        self.cloud = FakeCloud()
        self.cloud.signers = self.signers
        self.cloud.scopes = {PUSHED: self.sign(scope()), HEAD: self.sign(scope("proposed@example.invalid"))}
        self.broker = service.Broker(configuration(), self.cloud)
        self.claims = job()
        self.requests = []
        self.answers: dict = {"authenticate": 6, "mint": {"api_key": KEY}, "revoke": {"revoked": 1}}
        self.enterContext(
            patch.object(service, "verify", side_effect=lambda *_: Principal(GITHUB_ACTIONS, "subject", self.claims))
        )
        self.enterContext(patch.object(odoo, "fetch", side_effect=self.fetch))

    def fetch(self, method, url, headers, body):
        self.requests.append((method, url, headers, body))
        call = body["params"]
        name = call["method"]
        if name == "execute_kw":
            name = call["args"][-1]["context"]["infra_workflows"]["operation"]
        answer = self.answers[name]
        if isinstance(answer, tuple):
            return answer
        return 200, json.dumps({"jsonrpc": "2.0", "id": 1, "result": answer}).encode()

    def bootstrap(self, body=None, **claims):
        self.claims = job(**claims)
        return self.broker.bootstrap("token", ASK if body is None else body, {})

    def refused(self, category, status=403, call=None, **claims):
        self.requests.clear()
        with self.assertRaises(Denied) as denied:
            (call or self.bootstrap)(**claims)
        self.assertEqual((denied.exception.status, denied.exception.category), (status, category))

    def revoke(self, body=None, **claims):
        self.claims = job(**claims)
        return self.broker.odoo_revoke("token", {} if body is None else body, {})

    def context(self):
        """What the action was asked in the last request."""
        return self.requests[-1][3]["params"]["args"][-1]["context"]["infra_workflows"]

    def test_a_pushed_commits_signed_scope_names_the_user_and_the_verified_job_names_the_key(self):
        grant = self.bootstrap()
        self.assertEqual(
            {name: value for name, value in grant.items() if name.startswith("odoo_")},
            {
                "odoo_url": SETTINGS["url"],
                "odoo_database": "example",
                "odoo_login": "erp@example.invalid",
                "odoo_source_sha": PUSHED,
                "odoo_api_key": KEY,
            },
        )
        self.assertIn(("mint", "IvProvider", "tenant/project", {"contents": "read"}, "123"), self.cloud.calls)
        self.assertIn(("scope", "IvProvider-token", "tenant/project", PUSHED), self.cloud.calls)
        self.assertIn(("unwrap", KMS_KEY, "wrappedOdoo", "456:tenant/infra-state"), self.cloud.calls)
        login, action = [request[3]["params"] for request in self.requests]
        self.assertEqual({request[1] for request in self.requests}, {SETTINGS["url"] + "/jsonrpc"})
        self.assertEqual(
            login,
            {"service": "common", "method": "authenticate", "args": ("example", SETTINGS["login"], PASSWORD, {})},
        )
        self.assertEqual(action["service"], "object")
        self.assertEqual(action["args"][:6], ("example", 6, PASSWORD, "ir.actions.server", "run", [[89]]))
        self.assertEqual(self.context(), {"operation": "mint", "check_run_id": "9001", "login": "erp@example.invalid"})

    def test_a_pull_request_uses_the_scope_of_the_head_that_its_merge_commit_was_made_from(self):
        grant = self.bootstrap(**PULL_REQUEST)
        self.assertEqual((grant["odoo_login"], grant["odoo_source_sha"]), ("proposed@example.invalid", HEAD))
        self.assertIn(("merge", "IvProvider-token", "tenant/project", MERGE), self.cloud.calls)

    def test_the_state_repository_reads_its_own_scope_with_the_state_app(self):
        own = {"repository": "tenant/infra-state", "repository_id": "900"}
        self.cloud.scopes[PUSHED] = self.sign(scope(**own))
        self.assertEqual(self.bootstrap(**own)["odoo_api_key"], KEY)
        self.assertIn(("scope", "IvState-token", "tenant/infra-state", PUSHED), self.cloud.calls)
        self.assertNotIn("IvProvider", str(self.cloud.calls))

    def test_no_key_without_a_request_from_a_planner_or_executor(self):
        self.assertNotIn("odoo_api_key", self.bootstrap({"github_provider": False}))
        self.assertNotIn("odoo_api_key", self.bootstrap(environment=None))
        for body in ({"odoo": "true"}, {"odoo": 1}, {"odoo": True, "login": "admin"}, {"odoo_user": "admin"}):
            with self.subTest(body=body):
                self.refused("body", 400, body=body)
        self.assertEqual(self.requests, [])

    def test_no_scope_that_is_not_this_jobs_reaches_odoo(self):
        valid = scope()
        for name, (signed, category, claims) in {
            "unsigned change": ((scope("admin"), self.sign(valid)[1]), "signature", {}),
            "stranger's signature": (self.sign(valid, "stranger"), "signature", {}),
            "another repository's scope": (self.sign(scope(repository_id="124")), "context", {}),
            "no odoo stack": (self.sign(scope(None)), "scope", {}),
            "two users": (
                self.sign(
                    scope(
                        stacks=[
                            {"id": user, "adapter": "odoo", "path": "infra/" + user, "odoo_user": user}
                            for user in ("one", "two")
                        ]
                    )
                ),
                "scope",
                {},
            ),
            "a branch the scope does not admit": (self.sign(valid), "context", {"ref": "refs/heads/other"}),
            "no commit claim": (self.sign(valid), "claims", {"sha": None}),
            "a commit that is no object ID": (self.sign(valid), "claims", {"sha": "main"}),
        }.items():
            with self.subTest(name):
                self.cloud.scopes[PUSHED] = signed
                self.refused(category, **claims)
                self.assertEqual(self.requests, [])
        self.refused("context", **PULL_REQUEST | {"base_ref": "other"})
        self.refused("claims", **PULL_REQUEST | {"base_ref": None})

    def test_the_password_is_sent_only_to_the_host_it_was_wrapped_for(self):
        good = self.cloud.wrapped["wrappedOdoo"]
        for name, plaintext in {
            "another host": good | {"url": "https://other.example.invalid"},
            "another purpose": good | {"purpose": "state"},
            "no password": {"purpose": "odoo", "url": SETTINGS["url"]},
            "unknown member": good | {"extra": "x"},
        }.items():
            self.cloud.wrapped["wrappedOdoo"] = plaintext
            for call in (self.bootstrap, self.revoke):
                with self.subTest(name, call=call.__name__):
                    self.refused("key", call=call)
                    self.assertEqual(self.requests, [])

    def test_a_tenant_needs_odoo_settings_and_the_provider_app(self):
        self.broker = service.Broker(configuration(odoo=None), self.cloud)
        self.refused("odoo")
        self.refused("odoo", call=self.revoke)
        self.broker = service.Broker(configuration(provider_app=None), self.cloud)
        self.refused("provider")

    def test_a_job_revokes_the_key_of_its_own_execution_and_nothing_it_names(self):
        for claims in ({}, PULL_REQUEST, {"check_run_id": 9002}):
            with self.subTest(claims=claims):
                self.assertEqual(self.revoke(**claims), {"revoked": 1})
                check = str(claims.get("check_run_id", "9001"))
                self.assertEqual(self.context(), {"operation": "revoke", "check_run_id": check})
        # Neither a consumed lease nor a missing scope keeps a job from cleaning up.
        self.assertEqual({call[0] for call in self.cloud.calls}, {"unwrap"})
        self.refused("body", 400, call=lambda: self.revoke({"check_run_id": "9003"}))
        self.refused("environment", call=self.revoke, environment=None)
        other = "tenant/project/.github/workflows/release.yml@refs/heads/main"
        self.refused("workflow", call=self.revoke, job_workflow_ref=other)

    def test_odoos_failures_become_fixed_categories(self):
        error = (200, json.dumps({"error": {"data": {"debug": PASSWORD + KEY}}}).encode())
        for step, answer, category in [
            ("authenticate", False, "odoo_login"),
            ("authenticate", error, "odoo"),
            ("mint", error, "odoo"),
            ("mint", (500, b""), "odoo"),
            ("mint", (200, b"<html>"), "odoo"),
            ("mint", False, "odoo"),
            ("mint", {"api_key": "short"}, "odoo"),
            ("mint", {"api_key": KEY + "\n"}, "odoo"),
        ]:
            with self.subTest(step=step, answer=answer), patch.dict(self.answers, {step: answer}):
                self.refused(category, 502)
        with patch.dict(self.answers, {"revoke": {"revoked": KEY}}):
            self.refused("odoo", 502, call=self.revoke)

    def test_the_log_names_the_job_and_never_the_key_the_password_or_odoos_text(self):
        def call(path, body):
            environ = {
                "PATH_INFO": path,
                "REQUEST_METHOD": "POST",
                "CONTENT_LENGTH": str(len(body)),
                "wsgi.input": BytesIO(body),
            }
            with patch("sys.stderr", new=StringIO()) as log:
                payload = service.application(self.broker, environ, lambda status, headers: None)
            return json.loads(b"".join(payload)), log.getvalue()

        job_ids = {"owner_id": "456", "repository_id": "123", "check_run_id": "9001"}
        _, log = call("/v1/bootstrap", b'{"odoo": true}')
        self.assertEqual(json.loads(log), {"path": "/v1/bootstrap", "status": 200, "error": ""} | job_ids)
        self.answers["revoke"] = (200, json.dumps({"error": {"message": PASSWORD}}).encode())
        answer, log = call("/v1/odoo-revoke", b"{}")
        self.assertEqual(answer, {"error": "odoo"})
        self.assertEqual(json.loads(log), {"path": "/v1/odoo-revoke", "status": 502, "error": "odoo"} | job_ids)

    def test_settings_are_validated_before_the_service_starts(self):
        for settings in (SETTINGS, SETTINGS | {"url": "https://odoo.example.invalid:8443"}):
            service.load(json.dumps(configuration(odoo=settings)))
        for change in [
            {"url": "http://odoo.example.invalid"},
            {"url": "https://odoo.example.invalid/"},
            {"url": "https://user@odoo.example.invalid"},
            {"url": "https://odoo.example.invalid?x"},
            {"database": ""},
            {"login": "a b"},
            {"password": "plain password"},
            {"action_id": "89"},
            {"action_id": True},
            {"action_id": 0},
            {"extra": 1},
        ]:
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "invalid BROKER_CONFIG"):
                service.load(json.dumps(configuration(odoo=SETTINGS | change)))
