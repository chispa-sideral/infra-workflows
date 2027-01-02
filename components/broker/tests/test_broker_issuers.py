"""The core's side of issued credentials: which job gets them, for which stacks of which commit's signed
scope or for which provider, and what an issuer module is given. Stub modules stand in for every real one.
"""

from io import BytesIO, StringIO
import ast
import json
import re
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import yaml

from infra_broker import service
from infra_broker.auth import GITHUB_ACTIONS, Principal
from infra_broker.issuers import ISSUERS
from infra_broker.transport import Denied

KMS_KEY = "projects/example/locations/global/keyRings/ring/cryptoKeys/tenant"
WORKFLOW = "product/infra-workflows/.github/workflows/infra.yml@refs/tags/v2"
CONFIG_COMMIT, PUSHED, MERGE, HEAD = "c" * 40, "a" * 40, "b" * 40, "d" * 40
SECRET, CREDENTIAL, LASTING = "target-secret", "issued-credential", "lasting-key"
# Another tenant, and the addresses the caller's own settings name.
OTHER, ADDRESSES = "777", ["93.184.216.34/32"]
SETTINGS = {"host": "target.example.invalid"}
ISSUERS_CONFIG = {"stub": SETTINGS | {"secret": "wrappedStub"}, "edge": SETTINGS | {"secret": "wrappedEdge"}}
ASK = {"issue": True}
EDGE, THEIRS = "example/edge", "777/example/edge"
OPTED_IN = {"preview": [EDGE], "apply": [EDGE]}
PACKAGE = Path(service.__file__).parent


class Stub:
    """An issuer module for the stacks of the adapter it is registered under; `calls` is all it was given."""

    def __init__(self):
        self.calls, self.failure = [], None

    def valid_settings(self, settings):
        return settings == SETTINGS

    def issue(self, settings, secret, job, stacks):
        self.calls.append(("issue", settings, secret, job, stacks))
        if self.failure:
            raise self.failure
        return [{"key": f"{CREDENTIAL}-{stack['id']}"} for stack in stacks]

    def issue_runtime(self, settings, secret, job, users):
        self.calls.append(("issue_runtime", settings, secret, job, users))
        return [f"{LASTING}-{user}" for user in users]

    def revoke(self, settings, secret, job):
        self.calls.append(("revoke", settings, secret, job))
        if self.failure:
            raise self.failure


class LoginStub:
    """An issuer module for the login of one OpenTofu provider."""

    PROVIDER = "example/edge"

    def __init__(self):
        self.calls, self.failure = [], None

    def valid_settings(self, settings):
        return settings == SETTINGS

    def issue_login(self, settings, secret, job, *, write, request_ip):
        self.calls.append(("issue_login", settings, secret, job, write, request_ip))
        if self.failure:
            raise self.failure
        return {"token": f"{CREDENTIAL}-of-{secret['token']}"}

    def revoke(self, settings, secret, job):
        self.calls.append(("revoke", settings, secret, job))


def app(client_id, version):
    return {"client_id": client_id, "kms_key_version": f"{KMS_KEY}/cryptoKeyVersions/{version}"}


def configuration(**changes):
    tenant = {
        "state_repository": "tenant/infra-state",
        "kms_key": KMS_KEY,
        "state_app": app("IvState", 1),
        "provider_app": app("IvProvider", 2),
        "issuers": ISSUERS_CONFIG,
    } | changes
    return {
        "audience": "broker",
        "workflow_ref": WORKFLOW,
        "lease_bucket": "lease-bucket",
        "tenants": {"456": {name: value for name, value in tenant.items() if value is not None}},
    }


def foreign_configuration(**changes):
    """The caller's tenant, and another one that serves only as the target of its jobs."""
    config = configuration()
    other = {
        "state_repository": "other/infra-state",
        "kms_key": KMS_KEY + "-other",
        "state_app": app("IvOther", 3),
        "issuers": {"edge": SETTINGS | {"secret": "wrappedForeign"}},
    } | changes
    config["tenants"][OTHER] = {name: value for name, value in other.items() if value is not None}
    return config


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


def scope(names="reader", **changes):
    """A scope with one `opentofu` stack and one stack of the stub's adapter per name."""
    stacks: list[dict] = [{"id": "default", "adapter": "opentofu", "path": "infra"}]
    stacks += [{"id": name, "adapter": "stub", "path": "infra/" + name} for name in filter(None, names.split(","))]
    header = {
        "schema_version": 4,
        "repository": "tenant/project",
        "repository_id": "123",
        "owner_id": "456",
        "ref": "refs/heads/main",
        "stacks": stacks,
    } | changes
    return ("---\n" + yaml.safe_dump(header) + "---\nLimits.\n").encode()


class FakeCloud:
    def __init__(self):
        age = "AGE-SECRET-KEY-1" + "Q" * 58
        self.calls, self.scopes, self.signers = [], {}, b""
        self.settings, self.signatures, self.other_signers, self.records = None, {}, None, {}
        self.other_settings: dict | None = None
        self.wrapped = {
            "config": {"purpose": "config", "age_key": age},
            "state": {"purpose": "state", "repository_id": "123", "age_key": age},
            "own": {"purpose": "state", "repository_id": "900", "age_key": age},
            "wrappedStub": {"purpose": "issuer", "adapter": "stub", "token": SECRET},
            "wrappedOther": {"purpose": "issuer", "adapter": "other", "token": SECRET},
            "wrappedEdge": {"purpose": "issuer", "adapter": "edge", "token": SECRET},
            "wrappedForeign": {"purpose": "issuer", "adapter": "edge", "token": "foreign-" + SECRET},
            "wrappedLegacy": {"purpose": "issuer", "adapter": "odoo", "token": SECRET},
        }

    def lease(self, bucket, owner_id, check_run_id, content=b""):
        self.calls.append(("lease", bucket, owner_id, check_run_id, *([content] if content else [])))
        self.records[check_run_id] = content

    def leased(self, bucket, owner_id, check_run_id):
        self.calls.append(("leased", bucket, owner_id, check_run_id))
        content = self.records.get(check_run_id)
        if isinstance(content, Denied):
            raise content
        return json.loads(content) if content else None

    def installation_token(self, app, repository, permissions, *, repository_id=None, owner_id=None):
        if repository == "other/infra-state":
            assert owner_id == OTHER
        self.calls.append(("mint", app["client_id"], repository, permissions, repository_id))
        return f"{app['client_id']}-token"

    def config_files(self, token, repository, names, refusal=None):
        if repository == "other/infra-state":
            assert (token, refusal) == ("IvOther-token", "target_signers")
            files = {"allowed_signers": self.other_signers}
            files["settings.json"] = self.other_settings and json.dumps(self.other_settings).encode()
            return CONFIG_COMMIT, {name: files[name] for name in names if files[name] is not None}
        registry = {"config": "config", "repositories": {"123": "state", "900": "own"}}
        files = {"keys.json": json.dumps(registry).encode(), "allowed_signers": self.signers}
        if self.settings is not None:
            files["settings.json"] = json.dumps(self.settings).encode()
        return CONFIG_COMMIT, {name: files[name] for name in names if name in files}

    def unwrap(self, key, ciphertext, aad):
        self.calls.append(("unwrap", key, ciphertext, aad))
        return json.dumps(self.wrapped[ciphertext]).encode()

    def merged_head(self, token, repository, commit):
        self.calls.append(("merge", token, repository, commit))
        return HEAD

    def committed_scope(self, token, repository, commit, names=()):
        self.calls.append(("scope", token, repository, commit, *names))
        if not names:
            return self.scopes[commit]
        if names[0] not in self.signatures:
            raise Denied(403, "scope")
        return (self.signatures[names[0]],)


class IssuedCredentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.area = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        for name in ("owner", "stranger", "other"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(cls.area / name)], check=True)
        cls.signers, cls.other_signers = (
            b'owner namespaces="infra-workflows-scope" ' + (cls.area / name).read_bytes()
            for name in ("owner.pub", "other.pub")
        )

    def sign(self, raw, name="owner"):
        command = ["ssh-keygen", "-Y", "sign", "-f", str(self.area / name), "-n", "infra-workflows-scope"]
        return raw, subprocess.run(command, input=raw, capture_output=True, check=True).stdout

    def setUp(self):
        self.cloud = FakeCloud()
        self.cloud.signers = self.signers
        self.cloud.scopes = {PUSHED: self.sign(scope()), HEAD: self.sign(scope("proposed"))}
        self.broker = service.Broker(configuration(), self.cloud)
        self.claims = job()
        self.stub, self.edge = Stub(), LoginStub()
        self.enterContext(patch.dict(ISSUERS, {"stub": self.stub, "edge": self.edge}, clear=True))
        self.enterContext(
            patch.object(service, "verify", side_effect=lambda *_: Principal(GITHUB_ACTIONS, "subject", self.claims))
        )

    def bootstrap(self, body=None, **claims):
        self.claims = job(**claims)
        return self.broker.bootstrap("token", ASK if body is None else body, {})

    def refused(self, category, status=403, call=None, **claims):
        with self.assertRaises(Denied) as denied:
            (call or self.bootstrap)(**claims)
        self.assertEqual((denied.exception.status, denied.exception.category), (status, category))

    def revoke(self, body=None, **claims):
        self.claims = job(**claims)
        return self.broker.revoke("token", {} if body is None else body, {})

    def test_each_stack_gets_its_own_credentials_and_the_module_only_what_is_its_business(self):
        self.cloud.scopes[PUSHED] = self.sign(scope("reader,writer"))
        grant = self.bootstrap()
        self.assertEqual(grant["source_sha"], PUSHED)
        self.assertEqual(
            grant["issued"], {"reader": {"key": CREDENTIAL + "-reader"}, "writer": {"key": CREDENTIAL + "-writer"}}
        )
        stacks = [{"id": name, "adapter": "stub", "path": "infra/" + name} for name in ("reader", "writer")]
        self.assertEqual(self.stub.calls, [("issue", SETTINGS, {"token": SECRET}, "9001", stacks)])
        self.assertIn(("mint", "IvProvider", "tenant/project", {"contents": "read"}, "123"), self.cloud.calls)
        self.assertIn(("scope", "IvProvider-token", "tenant/project", PUSHED), self.cloud.calls)
        self.assertEqual(self.cloud.calls[-1], ("unwrap", KMS_KEY, "wrappedStub", "456:tenant/infra-state"))

    def test_a_pull_request_uses_the_scope_of_the_head_that_its_merge_commit_was_made_from(self):
        grant = self.bootstrap(**PULL_REQUEST)
        self.assertEqual((list(grant["issued"]), grant["source_sha"]), (["proposed"], HEAD))
        self.assertIn(("merge", "IvProvider-token", "tenant/project", MERGE), self.cloud.calls)

    def test_the_state_repository_reads_its_own_scope_with_the_state_app(self):
        own = {"repository": "tenant/infra-state", "repository_id": "900"}
        self.cloud.scopes[PUSHED] = self.sign(scope(**own))
        self.assertEqual(list(self.bootstrap(**own)["issued"]), ["reader"])
        self.assertIn(("scope", "IvState-token", "tenant/infra-state", PUSHED), self.cloud.calls)
        self.assertNotIn("IvProvider", str(self.cloud.calls))

    def test_nothing_is_issued_without_a_request_from_a_planner_or_executor(self):
        gate = {"environment": None}
        for body, claims in [
            ({"github_provider": False}, {}),
            ({"issue": False}, {}),
            (ASK | {"logins": [EDGE]}, gate),
        ]:
            with self.subTest(body=body, claims=claims):
                # An earlier workflow release accepts an answer of plain strings only.
                self.assertEqual({type(value) for value in self.bootstrap(body, **claims).values()}, {str})
        for body in (
            *({"issue": "true"}, {"issue": 1}, {"issue": True, "stub_role": "admin"}, {"issue": ["stub"]}),
            *({"logins": value} for value in (EDGE, [], [EDGE, EDGE], ["edge"], ["0777/example/edge"], ["a/b/c"], [7])),
        ):
            with self.subTest(body=body):
                self.refused("body", 400, body=body)
        self.assertEqual((self.stub.calls, self.edge.calls), ([], []))

    def test_no_scope_that_is_not_this_jobs_reaches_an_issuer(self):
        valid = scope()
        for name, (signed, category, claims) in {
            "unsigned change": ((scope("admin"), self.sign(valid)[1]), "signature", {}),
            "stranger's signature": (self.sign(valid, "stranger"), "signature", {}),
            "another repository's scope": (self.sign(scope(repository_id="124")), "context", {}),
            "no stack with an issuer": (self.sign(scope("")), "scope", {}),
            "a field for the issuer": (
                self.sign(scope(stacks=[{"id": "a", "adapter": "stub", "path": "infra", "stub_role": "x"}])),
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
                self.assertEqual(self.stub.calls, [])
        self.refused("context", **PULL_REQUEST | {"base_ref": "other"})
        self.refused("claims", **PULL_REQUEST | {"base_ref": None})

    def runtime_scope(self):
        """Two stacks with three runtime keys, as only the schemas before 4 have them, signed onto the pushed commit."""
        stacks = [
            {"id": name, "adapter": "odoo", "path": "infra/" + name, "odoo_user": 7, "runtime_keys": keys}
            for name, keys in {"reader": {"app": 57, "web": 58}, "writer": {"batch": 57}}.items()
        ]
        exports: dict[str, list] = {"app": [], "web": [], "batch": []}
        legacy = {"schema_version": 3, "environment": "default", "infrastructure_path": "infra"}
        self.cloud.scopes[PUSHED] = self.sign(scope(stacks=stacks, exports=exports, **legacy))
        self.broker = service.Broker(
            configuration(issuers={"odoo": SETTINGS | {"secret": "wrappedLegacy"}}), self.cloud
        )
        self.enterContext(patch.dict(ISSUERS, {"odoo": self.stub}))

    def runtime_keys(self, *names, body=None, **claims):
        self.claims = job(**claims)
        return self.broker.runtime_keys("token", {"names": list(names)} if body is None else body, {})

    def test_apply_receives_the_runtime_keys_it_names_for_the_users_its_signed_scope_declares(self):
        self.runtime_scope()
        self.assertEqual(
            self.runtime_keys("batch", "app"),
            {"source_sha": PUSHED, "runtime_keys": {"app": LASTING + "-57", "batch": LASTING + "-57"}},
        )
        self.assertEqual(self.stub.calls, [("issue_runtime", SETTINGS, {"token": SECRET}, "9001", [57, 57])])
        # One request per job, on a lease of its own that is taken first.
        self.assertEqual(self.cloud.calls[0], ("lease", "lease-bucket", "456", "9001-runtime-keys"))

    def test_a_job_that_needs_no_runtime_key_still_uses_up_its_one_request(self):
        self.assertEqual(self.runtime_keys(), {"runtime_keys": {}})
        self.assertEqual(self.cloud.calls, [("lease", "lease-bucket", "456", "9001-runtime-keys")])

    def test_no_other_job_or_name_gets_a_runtime_key(self):
        self.runtime_scope()
        other = "tenant/project/.github/workflows/release.yml@refs/heads/main"
        for category, claims in [
            ("environment", {"environment": service.PLANNER}),
            ("environment", {"environment": None}),
            ("environment", PULL_REQUEST),
            ("environment", PULL_REQUEST | {"environment": service.EXECUTOR}),
            ("workflow", {"job_workflow_ref": other}),
            ("context", {"ref": "refs/heads/other"}),
        ]:
            with self.subTest(claims=claims):
                self.refused(category, call=lambda: self.runtime_keys("app", **claims))
        self.refused("scope", call=lambda: self.runtime_keys("app", "other"))
        for body in ({}, {"names": "app"}, {"names": [57]}, {"names": ["app", "app"]}, {"names": ["app"], "user": 1}):
            with self.subTest(body=body):
                self.refused("body", 400, call=lambda: self.runtime_keys(body=body))
        self.refused("body", 400, call=lambda: self.runtime_keys(*map(str, range(17))))
        raw, _ = self.cloud.scopes[PUSHED]
        self.cloud.scopes[PUSHED] = self.sign(raw, "stranger")
        self.refused("signature", call=lambda: self.runtime_keys("app"))
        self.assertEqual(self.stub.calls, [])

    def test_a_secret_serves_only_the_issuer_and_purpose_it_was_wrapped_for(self):
        for name, plaintext in {
            "another issuer": self.cloud.wrapped["wrappedOther"],
            "an age identity": self.cloud.wrapped["state"],
            "no purpose": {"adapter": "stub", "token": SECRET},
        }.items():
            self.cloud.wrapped["wrappedStub"] = plaintext
            for call in (self.bootstrap, self.revoke):
                with self.subTest(name, call=call.__name__):
                    self.refused("key", call=call)
        self.assertEqual(self.stub.calls, [])

    def test_a_tenant_needs_settings_for_the_issuer_and_the_provider_app(self):
        self.broker = service.Broker(configuration(issuers=None), self.cloud)
        self.refused("issuer_settings")
        self.assertEqual(self.revoke(), {"revoked": []})
        self.broker = service.Broker(configuration(provider_app=None), self.cloud)
        self.refused("provider")

    def test_a_job_revokes_what_its_own_execution_was_issued_and_nothing_it_names(self):
        for claims in ({}, PULL_REQUEST, {"check_run_id": 9002}):
            with self.subTest(claims=claims):
                self.assertEqual(self.revoke(**claims), {"revoked": ["edge", "stub"]})
                check = str(claims.get("check_run_id", "9001"))
                self.assertEqual(self.stub.calls[-1], ("revoke", SETTINGS, {"token": SECRET}, check))
        # Neither a consumed lease nor a missing scope keeps a job from cleaning up.
        self.assertEqual({call[0] for call in self.cloud.calls}, {"unwrap", "leased"})
        self.refused("body", 400, call=lambda: self.revoke({"check_run_id": "9003"}))
        self.refused("environment", call=self.revoke, environment=None)
        other = "tenant/project/.github/workflows/release.yml@refs/heads/main"
        self.refused("workflow", call=self.revoke, job_workflow_ref=other)

    def test_every_issuer_is_asked_to_revoke_whatever_another_one_does(self):
        failing = Stub()
        both = {"another": SETTINGS | {"secret": "wrappedOther"}, "stub": ISSUERS_CONFIG["stub"]}
        self.broker = service.Broker(configuration(issuers=both), self.cloud)
        with patch.dict(ISSUERS, {"another": failing}):
            # `another` comes first: its secret names a different issuer, so unwrapping it already fails.
            self.refused("key", call=self.revoke)
            self.assertEqual(self.stub.calls[-1][0], "revoke")
            self.cloud.wrapped["wrappedOther"] |= {"adapter": "another"}
            for failure in (Denied(502, "target"), RuntimeError(SECRET)):
                failing.failure = failure
                self.stub.calls.clear()
                with self.subTest(failure=failure), self.assertRaises(type(failure)):
                    self.revoke()
                self.assertEqual(self.stub.calls[-1][0], "revoke")
            failing.failure = None
            self.assertEqual(self.revoke(), {"revoked": ["another", "stub"]})

    def logins(self, *names, **claims):
        return self.bootstrap({"logins": list(names)}, **claims)

    def test_a_provider_login_is_issued_once_for_the_phase_the_token_proves_and_the_tenant_opted_in_to(self):
        for opted_in, claims, write in (
            ({"preview": [EDGE]}, PULL_REQUEST, False),
            ({"preview": [EDGE], "apply": []}, {"environment": service.PLANNER}, False),
            ({"apply": [EDGE]}, {}, True),
        ):
            self.cloud.settings = {"request_ip": ADDRESSES, "issued_logins": opted_in}
            with self.subTest(claims=claims):
                self.assertEqual(self.logins(EDGE, **claims)["issued"], {EDGE: {"token": f"{CREDENTIAL}-of-{SECRET}"}})
                call = ("issue_login", SETTINGS, {"token": SECRET}, "9001", write, ADDRESSES)
                self.assertEqual(self.edge.calls, [call])
                self.edge.calls.clear()
                # The other phase, which the same settings leave to the shared login.
                other = {} if claims else PULL_REQUEST
                self.refused("issued_logins", body={"logins": [EDGE]}, **other)
        for settings in (None, {}, {"issued_logins": {}}):
            self.cloud.settings = settings
            with self.subTest(settings=settings):
                self.refused("issued_logins", body={"logins": [EDGE]})
        for opted_in in (None, [], [EDGE], {"apply": EDGE}, {"apply": [EDGE, EDGE]}, {"apply": ["a/b"]}, {"plan": []}):
            self.cloud.settings = {"issued_logins": opted_in}
            with self.subTest(opted_in=opted_in):
                self.refused("settings", body={"logins": [EDGE]})
        for value in (None, [], ADDRESSES[0], ADDRESSES * 2, ["0.0.0.0/0"]):
            self.cloud.settings = {"issued_logins": OPTED_IN, "request_ip": value}
            with self.subTest(value=value):
                self.refused("settings", body={"logins": [EDGE]})
        self.assertEqual(self.edge.calls, [])

    def test_a_login_needs_a_signed_stack_that_may_use_its_provider(self):
        self.cloud.settings = {"issued_logins": OPTED_IN}
        stack = {"id": "default", "adapter": "opentofu", "path": "infra"}
        for name, stacks in {
            "stacks of another adapter": [
                stack | {"adapter": "stub"},
                stack | {"id": "b", "path": "infra/b", "adapter": "x"},
            ],
            "a stack narrowed to other providers": [stack | {"providers": ["example/dns"]}],
        }.items():
            with self.subTest(name):
                self.cloud.scopes[PUSHED] = self.sign(scope(stacks=stacks))
                self.refused("scope", body={"logins": [EDGE]})
        self.cloud.scopes[PUSHED] = self.sign(scope(stacks=[stack | {"providers": ["example/dns", EDGE]}]))
        self.assertEqual(list(self.logins(EDGE)["issued"]), [EDGE])
        # A provider no issuer serves, and a scope that is not this job's.
        self.refused("body", 400, body={"logins": ["example/dns"]})
        self.cloud.scopes[PUSHED] = self.sign(scope(), "stranger")
        self.refused("signature", body={"logins": [EDGE]})

    def test_what_one_issuer_gave_is_taken_back_when_the_next_one_fails(self):
        self.cloud.settings = {"issued_logins": OPTED_IN}
        both = {"issue": True, "logins": [EDGE]}
        self.assertEqual(list(self.bootstrap(both)["issued"]), ["reader", EDGE])
        self.edge.failure = Denied(502, "target")
        self.stub.calls.clear()
        self.refused("target", 502, body=both)
        self.assertEqual([call[0] for call in self.stub.calls], ["issue", "revoke"])
        with patch.object(Stub, "revoke", side_effect=RuntimeError(SECRET)):
            self.refused("target", 502, body=both)

    def endorse(self, raw, name="other", owner=OTHER):
        return self.sign(f"infra-workflows endorsement {owner}\n".encode() + raw, name)[1]

    def foreign_scope(self, signer="owner"):
        """A signed scope and the other tenant's endorsement of it, both on the pushed commit."""
        raw = scope()
        self.broker = service.Broker(foreign_configuration(), self.cloud)
        self.cloud.scopes[PUSHED] = self.sign(raw, signer)
        self.cloud.other_signers, self.cloud.other_settings = self.other_signers, {"issued_logins": OPTED_IN}
        self.cloud.signatures = {f"scope.md.{OTHER}.sig": self.endorse(raw)}
        return raw

    def test_another_tenants_login_comes_from_its_own_issuer_once_it_endorsed_the_scope(self):
        self.cloud.settings = {"request_ip": ADDRESSES, "issued_logins": OPTED_IN}
        self.foreign_scope()
        self.cloud.other_settings = {"issued_logins": OPTED_IN, "request_ip": ["93.184.216.99/32"]}
        grant = self.logins(EDGE, THEIRS)
        own, theirs = f"{CREDENTIAL}-of-{SECRET}", f"{CREDENTIAL}-of-foreign-{SECRET}"
        self.assertEqual(grant["issued"], {EDGE: {"token": own}, THEIRS: {"token": theirs}})
        # The caller's state and addresses, the other tenant's secret under its own key and owner ID.
        self.assertEqual(grant["state_repository"], "tenant/infra-state")
        self.assertEqual([call[-1] for call in self.edge.calls], [ADDRESSES] * 2)
        self.assertIn(("unwrap", KMS_KEY + "-other", "wrappedForeign", "777:other/infra-state"), self.cloud.calls)
        endorsement = ("scope", "IvProvider-token", "tenant/project", PUSHED, "scope.md.777.sig")
        self.assertIn(endorsement, self.cloud.calls)
        # The record is the last thing before the first credential.
        self.assertEqual(self.cloud.calls[-1], ("lease", "lease-bucket", "456", "9001-tenants", b'{"777": ["edge"]}'))

    def test_only_an_endorsement_that_names_the_tenant_opens_it(self):
        raw = self.foreign_scope()
        # Also where both tenants admit the same key, whose signature of the scope says nothing of the other one.
        self.cloud.other_signers = self.other_signers + self.signers
        for name, signature in {
            "none": None,
            "the scope's own signature, copied": self.cloud.scopes[PUSHED][1],
            "another signature of the plain scope": self.sign(raw, "other")[1],
            "an endorsement by another tenant": self.endorse(raw, owner="778"),
            "an endorsement of another scope": self.endorse(scope("admin")),
            "a stranger's": self.endorse(raw, "stranger"),
        }.items():
            with self.subTest(name):
                self.cloud.signatures = {} if signature is None else {f"scope.md.{OTHER}.sig": signature}
                self.refused("target_signature", body={"logins": [THEIRS]})
        for name in ("owner", "other"):
            with self.subTest(signer=name):
                self.cloud.signatures = {f"scope.md.{OTHER}.sig": self.endorse(raw, name)}
                self.assertEqual(list(self.logins(THEIRS)["issued"]), [THEIRS])
        # An endorsement is no signature of the scope, whoever made it.
        self.cloud.scopes[PUSHED] = raw, self.endorse(raw, "owner")
        self.refused("signature", body={"logins": [THEIRS]})
        for signers in (None, b"", b"* ssh-ed25519 AAAA\n"):
            with self.subTest(signers=signers):
                self.foreign_scope()
                self.cloud.other_signers = signers
                self.refused("target_signers", body={"logins": [THEIRS]})

    def test_the_largest_scope_can_be_endorsed(self):
        raw = scope()
        raw += b"x" * (16384 - len(raw))
        self.foreign_scope()
        self.cloud.scopes[PUSHED] = self.sign(raw)
        self.cloud.signatures = {f"scope.md.{OTHER}.sig": self.endorse(raw)}
        self.assertEqual(list(self.logins(THEIRS)["issued"]), [THEIRS])

    def test_an_endorsed_login_is_issued_whatever_the_other_tenant_opted_its_own_repositories_in_to(self):
        self.foreign_scope()
        self.cloud.settings = {"request_ip": ADDRESSES}
        issued = {THEIRS: {"token": f"{CREDENTIAL}-of-foreign-{SECRET}"}}
        for settings in ({"issued_logins": {"preview": [EDGE], "apply": []}}, {"issued_logins": {}}, {}, None):
            self.cloud.other_settings = settings
            for environment, write in ((service.PLANNER, False), (service.EXECUTOR, True)):
                with self.subTest(settings=settings, environment=environment):
                    self.edge.calls.clear()
                    self.cloud.records.clear()
                    self.assertEqual(self.logins(THEIRS, environment=environment)["issued"], issued)
                    call = ("issue_login", SETTINGS, {"token": "foreign-" + SECRET}, "9001", write, ADDRESSES)
                    self.assertEqual(self.edge.calls, [call])
                    self.assertEqual(self.cloud.records["9001-tenants"], b'{"777": ["edge"]}')

    def test_an_endorsement_replaces_neither_the_other_tenants_issuer_nor_the_callers_own_opt_in(self):
        raw = self.foreign_scope()
        self.cloud.other_settings = {"issued_logins": {"preview": [EDGE], "apply": []}}
        for signature in (None, self.endorse(raw, "stranger")):
            self.cloud.signatures = {} if signature is None else {f"scope.md.{OTHER}.sig": signature}
            self.refused("target_signature", body={"logins": [THEIRS]})
        self.foreign_scope()
        # The caller's own login, also beside one of the other tenant that it may have.
        self.cloud.settings = {"issued_logins": {"preview": [EDGE], "apply": []}}
        for logins in ([EDGE], [THEIRS, EDGE]):
            self.refused("issued_logins", body={"logins": logins})
        self.refused("body", 400, body={"logins": ["456/example/edge"]})
        self.broker = service.Broker(foreign_configuration(issuers=None), self.cloud)
        for environment in (service.PLANNER, service.EXECUTOR):
            self.refused("issuer_settings", body={"logins": [THEIRS]}, environment=environment)
        tenants = self.broker.config["tenants"]
        # An entry for one repository of that owner is not the tenant a login names.
        tenants[f"{OTHER}/9"] = tenants.pop(OTHER)
        self.refused("target", body={"logins": [THEIRS]})
        self.assertEqual(self.edge.calls, [])
        self.assertNotIn("9001-tenants", self.cloud.records)

    def test_a_job_revokes_at_other_tenants_what_its_bootstrap_recorded_and_nothing_else(self):
        self.foreign_scope()
        own = ["edge", "stub"]
        self.assertEqual(self.revoke(), {"revoked": own})
        self.logins(THEIRS)
        # Neither the scope nor its signers are needed any more.
        self.cloud.scopes, self.cloud.signatures, self.cloud.other_signers = {}, {}, None
        self.cloud.calls.clear()
        self.edge.calls.clear()
        self.assertEqual(self.revoke(), {"revoked": [*own, "777/edge"]})
        self.assertEqual([call[2] for call in self.edge.calls], [{"token": SECRET}, {"token": "foreign-" + SECRET}])
        self.assertEqual({call[0] for call in self.cloud.calls}, {"unwrap", "leased"})
        self.assertEqual(self.revoke(check_run_id="9002"), {"revoked": own})
        # A tenant without issuers of its own can still have left something at another one.
        del self.broker.config["tenants"]["456"]["issuers"]
        self.assertEqual(self.revoke(), {"revoked": ["777/edge"]})

    def test_a_revoke_that_cannot_reach_what_was_recorded_fails_after_asking_everyone_else(self):
        self.foreign_scope()
        self.logins(THEIRS)
        del self.broker.config["tenants"][OTHER]["issuers"]
        self.stub.calls.clear()
        self.refused("issuer_settings", call=self.revoke)
        del self.broker.config["tenants"][OTHER]
        self.refused("target", call=self.revoke)
        self.cloud.records["9001-tenants"] = Denied(502, "upstream")
        self.refused("upstream", 502, call=self.revoke)
        self.assertEqual([call[0] for call in self.stub.calls], ["revoke"] * 3)

    def test_the_log_names_the_job_and_never_a_credential_a_secret_or_a_modules_exception(self):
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
        _, log = call("/v1/bootstrap", b'{"issue": true}')
        self.assertEqual(json.loads(log), {"path": "/v1/bootstrap", "status": 200, "error": ""} | job_ids)
        self.runtime_scope()
        answer, log = call("/v1/runtime-keys", b'{"names": ["app"]}')
        self.assertEqual(answer["runtime_keys"], {"app": LASTING + "-57"})
        self.assertEqual(json.loads(log), {"path": "/v1/runtime-keys", "status": 200, "error": ""} | job_ids)
        self.stub.failure = Denied(502, "target")
        answer, log = call("/v1/revoke", b"{}")
        self.assertEqual(answer, {"error": "target"})
        self.assertEqual(json.loads(log), {"path": "/v1/revoke", "status": 502, "error": "target"} | job_ids)
        self.stub.failure = RuntimeError(SECRET + CREDENTIAL)
        for path, body in (("/v1/bootstrap", b'{"issue": true}'), ("/v1/revoke", b"{}")):
            answer, log = call(path, body)
            self.assertEqual(answer, {"error": "internal"})
            self.assertNotIn(SECRET, log)

    def test_settings_are_validated_before_the_service_starts(self):
        service.load(json.dumps(configuration()))
        for name, issuers in {
            "no issuer": {},
            "unknown issuer": {"other": ISSUERS_CONFIG["stub"]},
            "no secret": {"stub": SETTINGS},
            "a secret in the clear": {"stub": SETTINGS | {"secret": "plain secret"}},
            "settings its module refuses": {"stub": ISSUERS_CONFIG["stub"] | {"host": "x"}},
            "not an object": {"stub": "wrappedStub"},
            "a list": ["stub"],
        }.items():
            with self.subTest(name), self.assertRaisesRegex(ValueError, "invalid BROKER_CONFIG"):
                service.load(json.dumps(configuration(issuers=issuers)))


def words(text):
    """`OdooKey`, `ODOO_USER` and `odoo-revoke` as lowercase words joined by `_`, so that names match whole words."""
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", text)
    return "_" + re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


def coupling(source, names):
    """How one core file is tied to a specific issuer: a name it mentions, or an import past the registry."""
    found = [name for name in names if re.search(words(name) + r"[0-9]*(_|$)", words(source))]
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found += [alias.name for alias in node.names if "issuers" in alias.name.split(".")]
        elif isinstance(node, ast.ImportFrom):
            imported = [alias.name for alias in node.names]
            if "issuers" in [*(node.module or "").split("."), *imported] and (
                (node.level, node.module, imported) != (1, "issuers", ["ISSUERS"])
            ):
                found.append(ast.unparse(node))
    return found


class CoreBoundaryTests(unittest.TestCase):
    """The core calls issuers through their registry and knows none of them."""

    def test_no_core_file_names_or_imports_a_specific_issuer(self):
        modules = {path.stem for path in (PACKAGE / "issuers").glob("*.py")} - {"__init__"}
        # `legacy_scope.py` holds what the schemas before 4 had for one adapter, and goes with them.
        core = [
            path
            for path in PACKAGE.rglob("*.py")
            if "issuers" not in path.relative_to(PACKAGE).parts and path.name != "legacy_scope.py"
        ]
        self.assertTrue(ISSUERS and modules)
        self.assertIn(PACKAGE / "service.py", core)
        for path in core:
            with self.subTest(path.name):
                self.assertEqual(coupling(path.read_text(), modules | ISSUERS.keys()), [])

    def test_the_guard_finds_each_way_to_name_or_import_one(self):
        self.assertEqual(coupling("from .issuers import ISSUERS\nfrom .auth import Issuer\n", {"acme"}), [])
        # A short name is no reason to change a core that merely loads, reads and adds.
        self.assertEqual(coupling("load = read(header)  # the job's 3 files\n", {"ad", "vendor.ad", "s3"}), [])
        self.assertEqual(coupling("bucket = S3Key\n", {"s3"}), ["s3"])
        for source in [
            "# Acme needs this",
            "acme_user = 1",
            'route = "/v1/acme-revoke"',
            "class AcmeKey: pass",
            "ACMEKey = ACME_USER = None",
            "newAcme2 = 1",
            "from .issuers.other import issue",
            "from .issuers import other",
            "from .issuers import ISSUERS, other",
            "from . import issuers",
            "import infra_broker.issuers.other",
            "from infra_broker.issuers import other",
        ]:
            with self.subTest(source=source):
                self.assertNotEqual(coupling(source, {"acme"}), [])
