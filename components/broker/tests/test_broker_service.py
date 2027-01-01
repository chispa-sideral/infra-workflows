"""Broker policy: which verified job receives which credential, and what is refused."""

from io import BytesIO, StringIO
import json
import unittest
from unittest.mock import patch

from infra_broker import service
from infra_broker.auth import GITHUB_ACTIONS, Principal
from infra_broker.transport import Denied

KMS_KEY = "projects/example/locations/global/keyRings/ring/cryptoKeys/tenant"
STATE_APP = {"client_id": "IvState", "kms_key_version": KMS_KEY + "/cryptoKeyVersions/1"}
PROVIDER_APP = {"client_id": "IvProvider", "kms_key_version": KMS_KEY + "/cryptoKeyVersions/2"}
WORKFLOW = "product/infra-workflows/.github/workflows/infra.yml@refs/tags/v2"
COMMIT = "c" * 40


def age(character):
    return "AGE-SECRET-KEY-1" + character * 58


def tenant(**changes):
    return {"state_repository": "tenant/infra-state", "kms_key": KMS_KEY, "state_app": STATE_APP} | changes


def configuration(tenants=None, **changes):
    return {
        "audience": "broker",
        "workflow_ref": WORKFLOW,
        "lease_bucket": "lease-bucket",
        "tenants": tenants or {"456": tenant(provider_app=PROVIDER_APP)},
    } | changes


def job(**changes):
    claims = {
        "repository_owner_id": "456",
        "repository_id": "123",
        "repository": "tenant/project",
        "job_workflow_ref": WORKFLOW,
        "runner_environment": "github-hosted",
        "event_name": "push",
        "check_run_id": "9001",
    }
    return {name: value for name, value in (claims | changes).items() if value is not None}


class FakeCloud:
    """Records every cloud call in order and plays the tenant's protected registry."""

    def __init__(self):
        self.calls, self.leases = [], set()
        self.wrapped = {
            "config": {"purpose": "config", "age_key": age("Q")},
            "state-123": {"purpose": "state", "repository_id": "123", "age_key": age("P")},
            "state-124": {"purpose": "state", "repository_id": "124", "age_key": age("Z")},
            "state-900": {"purpose": "state", "repository_id": "900", "age_key": age("R")},
        }
        self.registry: dict = {
            "config": "config",
            "repositories": {"123": "state-123", "124": "state-124", "900": "state-900"},
        }
        self.settings = None
        self.fail_mint = False

    def lease(self, bucket, owner_id, check_run_id):
        self.calls.append(("lease", bucket, owner_id, check_run_id))
        if (owner_id, check_run_id) in self.leases:
            raise Denied(409, "replayed")
        self.leases.add((owner_id, check_run_id))

    def installation_token(self, app, repository, permissions, *, repository_id=None, owner_id=None):
        self.calls.append(("mint", app["client_id"], repository, permissions, repository_id, owner_id))
        if self.fail_mint:
            raise Denied(502, "upstream")
        return f"{app['client_id']}:{repository}:{json.dumps(permissions, sort_keys=True)}"

    def config_files(self, token, repository, names):
        self.calls.append(("config", token, repository))
        assert names == ("keys.json", "settings.json")
        files = {"keys.json": json.dumps(self.registry).encode()}
        if self.settings is not None:
            files["settings.json"] = json.dumps(self.settings).encode()
        return COMMIT, files

    def unwrap(self, key, ciphertext, aad):
        self.calls.append(("unwrap", key, ciphertext, aad))
        return json.dumps(self.wrapped[ciphertext]).encode()

    def kinds(self):
        return [call[0] for call in self.calls]


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.cloud = FakeCloud()
        self.broker = service.Broker(configuration(), self.cloud)
        self.claims = job()
        self.issuer = GITHUB_ACTIONS
        patcher = patch.object(
            service, "verify", side_effect=lambda token, issuers: Principal(self.issuer, "subject", self.claims)
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def bootstrap(self, body=None, **changes):
        self.claims = job(**changes)
        return self.broker.bootstrap("token", {} if body is None else body, {})

    def refused(self, category, body=None, status=403, **changes):
        with self.assertRaises(Denied) as denied:
            self.bootstrap(body, **changes)
        self.assertEqual((denied.exception.status, denied.exception.category), (status, category))

    def test_each_managed_job_receives_only_what_its_verified_environment_allows(self):
        read = 'IvState:tenant/infra-state:{"contents": "read"}'
        write = 'IvState:tenant/infra-state:{"contents": "write"}'
        common = {"state_repository": "tenant/infra-state", "config_commit": COMMIT, "config_age_key": age("Q")}

        def provider(level):
            permissions = dict.fromkeys(["administration", "environments", "secrets"], level)
            return "IvProvider:tenant/project:" + json.dumps(permissions, sort_keys=True)

        ask = {"github_provider": True}
        for check, (name, claims, body, expected) in enumerate(
            [
                ("gate", {}, ask, {"state_token": read}),
                (
                    "gate on a pull request",
                    {"event_name": "pull_request", "environment": ""},
                    ask,
                    {"state_token": read},
                ),
                ("planner", {"environment": service.PLANNER}, None, {"state_token": read, "state_age_key": age("P")}),
                (
                    "planner with provider",
                    {"environment": service.PLANNER, "event_name": "pull_request"},
                    ask,
                    {"state_token": read, "state_age_key": age("P"), "github_provider_token": provider("read")},
                ),
                (
                    "executor",
                    {"environment": service.EXECUTOR, "event_name": "workflow_dispatch"},
                    ask,
                    {"state_token": write, "state_age_key": age("P"), "github_provider_token": provider("write")},
                ),
                (
                    "executor without the hint",
                    {"environment": service.EXECUTOR},
                    {"github_provider": False},
                    {"state_token": write, "state_age_key": age("P")},
                ),
            ],
            1,
        ):
            with self.subTest(name):
                self.assertEqual(self.bootstrap(body, check_run_id=check, **claims), common | expected)
        provider_mints = [call for call in self.cloud.calls if call[0] == "mint" and call[1] == "IvProvider"]
        self.assertEqual({call[4:] for call in provider_mints}, {("123", "456")})
        self.assertEqual({call[3] for call in self.cloud.calls if call[0] == "unwrap"}, {"456:tenant/infra-state"})

    def test_only_the_configured_exact_workflow_ref_bootstraps(self):
        prefix = "product/infra-workflows/.github/workflows/infra.yml@"
        for reference in [
            prefix + "refs/tags/v2-rc",
            prefix + "refs/tags/v2.0.0",
            prefix + "refs/tags/v1",
            prefix + "refs/tags/stable",
            prefix + "refs/heads/v2",
            prefix + "refs/tags/v2 ",
            prefix + "refs/tags/V2",
            prefix + "c" * 40,
            "product/infra-workflows/.github/workflows/other.yml@refs/tags/v2",
            "Product/infra-workflows/.github/workflows/infra.yml@refs/tags/v2",
            "tenant/infra-workflows/.github/workflows/infra.yml@refs/tags/v2",
            "tenant/project/.github/workflows/release.yml@refs/heads/main",
        ]:
            with self.subTest(reference=reference):
                self.refused("workflow", job_workflow_ref=reference)
        self.assertEqual(self.cloud.calls, [])

    def test_a_staging_broker_admits_its_release_candidate_ref_and_not_the_production_one(self):
        staging = WORKFLOW + "-rc"
        self.broker = service.Broker(configuration(workflow_ref=staging), self.cloud)
        self.refused("workflow", job_workflow_ref=WORKFLOW)
        self.assertEqual(self.cloud.calls, [])
        self.assertIn("state_token", self.bootstrap(job_workflow_ref=staging))
        # Whatever ref a broker admits, the reader refuses the managed workflow at every ref.
        for reference in (staging, WORKFLOW):
            self.claims = job(job_workflow_ref=reference)
            with self.subTest(reference=reference), self.assertRaises(Denied) as denied:
                self.broker.state_reader("token", {}, {})
            self.assertEqual(denied.exception.category, "workflow")

    def test_runner_event_environment_and_check_run_are_enforced_before_the_lease(self):
        for category, claims in [
            ("runner", {"runner_environment": "self-hosted"}),
            ("runner", {"runner_environment": None}),
            ("event", {"event_name": "pull_request_target"}),
            ("event", {"event_name": "issue_comment"}),
            ("environment", {"environment": "production"}),
            ("environment", {"environment": service.EXECUTOR, "event_name": "pull_request"}),
            ("claims", {"check_run_id": None}),
            ("claims", {"check_run_id": "0"}),
            ("claims", {"check_run_id": "12/../3"}),
            ("claims", {"check_run_id": True}),
            ("claims", {"repository_id": 123}),
            ("claims", {"repository_owner_id": "456/1"}),
            ("claims", {"repository": "tenant"}),
            ("claims", {"environment": False}),
            ("claims", {"environment": 0}),
            ("claims", {"environment": []}),
            ("claims", {"environment": {}}),
            ("claims", {"runner_environment": ["github-hosted"]}),
            ("claims", {"event_name": {"push": True}}),
            ("claims", {"job_workflow_ref": [WORKFLOW]}),
            ("workflow", {"job_workflow_ref": None}),
            ("tenant", {"repository_owner_id": "999"}),
        ]:
            with self.subTest(category=category, claims=claims):
                self.refused(category, **claims)
        self.assertEqual(self.cloud.calls, [])
        self.assertIn("state_token", self.bootstrap(check_run_id=9002))
        self.assertEqual(self.cloud.calls[0], ("lease", "lease-bucket", "456", "9002"))

    def test_self_hosted_runners_need_the_tenant_opt_in(self):
        self.broker = service.Broker(configuration({"456": tenant(self_hosted_runners=True)}), self.cloud)
        self.assertIn("state_token", self.bootstrap(runner_environment="self-hosted"))
        self.refused("runner", runner_environment="other", check_run_id="9002")

    def test_request_body_cannot_carry_anything_but_the_provider_hint(self):
        for body in [
            {"github_provider": "true"},
            {"github_provider": 1},
            {"access": "write"},
            {"github_provider": True, "x": 1},
        ]:
            with self.subTest(body=body):
                self.refused("body", body, status=400, environment=service.EXECUTOR)
        self.assertEqual(self.cloud.calls, [])

    def test_one_job_execution_bootstraps_once_and_a_failure_keeps_its_lease(self):
        self.bootstrap()
        minted = len(self.cloud.calls)
        self.refused("replayed", status=409)
        self.assertEqual(self.cloud.kinds()[minted:], ["lease"])
        # The lease comes before any signing, and stays consumed when minting then fails.
        self.cloud.calls.clear()
        self.cloud.fail_mint = True
        self.refused("upstream", status=502, check_run_id="9002")
        self.assertEqual(self.cloud.kinds(), ["lease", "mint"])
        self.cloud.fail_mint = False
        self.refused("replayed", status=409, check_run_id="9002")
        # Another owner's or another job's check run is a different lease.
        self.assertIn("state_token", self.bootstrap(check_run_id="9003"))

    def test_a_repository_the_registry_does_not_list_receives_nothing(self):
        del self.cloud.registry["repositories"]["123"]
        for environment in (None, service.PLANNER):
            with self.subTest(environment=environment):
                self.cloud.calls.clear()
                self.refused("repository", environment=environment, check_run_id=str(len(self.cloud.leases) + 1))
                self.assertNotIn("unwrap", self.cloud.kinds())
        self.claims = job(job_workflow_ref="tenant/project/.github/workflows/release.yml@refs/heads/main")
        with self.assertRaises(Denied) as denied:
            self.broker.state_reader("token", {}, {})
        self.assertEqual(denied.exception.category, "repository")

    def test_a_wrapped_key_is_released_only_for_the_purpose_and_repository_it_names(self):
        for name, registry in {
            "another repository's key": {"repositories": {"123": "state-124"}},
            "config key in a state slot": {"repositories": {"123": "config"}},
            "state key in the config slot": {"config": "state-123"},
        }.items():
            with self.subTest(name):
                self.cloud.registry = {"config": "config", "repositories": {"123": "state-123"}} | registry
                self.refused("key", environment=service.PLANNER, check_run_id=str(len(self.cloud.leases) + 1))
        self.cloud.registry = {"config": "config", "repositories": {"123": "state-123"}}
        for name, plaintext in {
            "not an age identity": {"purpose": "state", "repository_id": "123", "age_key": "AGE-SECRET-KEY-1SHORT"},
            "unknown member": {"purpose": "state", "repository_id": "123", "age_key": age("P"), "extra": age("Q")},
            "previous key on config": {"purpose": "config", "age_key": age("Q"), "previous_age_key": age("P")},
        }.items():
            with self.subTest(name):
                self.cloud.wrapped["state-123" if plaintext["purpose"] == "state" else "config"] = plaintext
                self.refused("key", environment=service.PLANNER, check_run_id=str(len(self.cloud.leases) + 1))

    def test_a_post_quantum_identity_is_refused_by_name(self):
        # The workflow client drops a category outside this alphabet, so the job would not see it.
        self.assertRegex("post_quantum_key_needs_classic", r"^[a-z_]{1,32}$")
        state = dict(self.cloud.wrapped["state-123"])
        for field in ("age_key", "previous_age_key"):
            with self.subTest(field):
                self.cloud.wrapped["state-123"] = state | {field: "AGE-SECRET-KEY-PQ-1" + "Q" * 58}
                self.refused(
                    "post_quantum_key_needs_classic",
                    environment=service.EXECUTOR,
                    check_run_id=str(len(self.cloud.leases) + 1),
                )

    def test_a_state_key_being_rotated_also_releases_the_previous_identity(self):
        self.cloud.wrapped["state-123"] |= {"previous_age_key": age("Y")}
        grant = self.bootstrap(environment=service.EXECUTOR)
        self.assertEqual((grant["state_age_key"], grant["previous_state_age_key"]), (age("P"), age("Y")))
        self.assertNotIn("previous_state_age_key", self.bootstrap(check_run_id="9002"))

    def test_provider_token_needs_a_consumer_repository_a_provider_app_and_tenant_settings(self):
        ask = {"github_provider": True}
        state_repository = {"repository": "Tenant/Infra-State", "repository_id": "900"}
        grant = self.bootstrap(ask, environment=service.EXECUTOR, **state_repository)
        self.assertNotIn("github_provider_token", grant)
        self.assertEqual(grant["state_age_key"], age("R"))
        self.broker = service.Broker(configuration({"456": tenant()}), self.cloud)
        self.refused("provider", ask, environment=service.PLANNER, check_run_id="9002")

    def test_an_optional_provider_permission_never_exceeds_its_own_highest_level(self):
        self.cloud.settings = {"github_provider": {"permissions": ["pages", "actions"]}}
        names = ["actions", "administration", "environments", "pages", "secrets"]
        for check, (environment, expected) in enumerate(
            [
                (service.PLANNER, dict.fromkeys(names, "read")),
                (service.EXECUTOR, dict.fromkeys(names, "write") | {"actions": "read"}),
            ],
            9001,
        ):
            with self.subTest(environment):
                grant = self.bootstrap({"github_provider": True}, environment=environment, check_run_id=str(check))
                self.assertEqual(json.loads(grant["github_provider_token"].split(":", 2)[2]), expected)

    def test_provider_settings_the_broker_does_not_know_release_no_provider_token(self):
        ask = {"github_provider": True}
        for check, provider in enumerate(
            [
                None,
                ["actions"],
                {"permission": ["actions"]},
                {"permissions": ["actions"], "level": "write"},
                {"permissions": None},
                {"permissions": "pages"},
                {"permissions": [["pages"]]},
                {"permissions": [{"pages": True}]},
                {"permissions": ["pages", "packages"]},
                {"permissions": ["actions:write"]},
                {"permissions": ["actions", "actions"]},
            ],
            9001,
        ):
            self.cloud.settings = {"github_provider": provider}
            with self.subTest(provider=provider):
                self.refused("settings", ask, environment=service.EXECUTOR, check_run_id=str(check))
        self.assertNotIn("IvProvider", [call[1] for call in self.cloud.calls if call[0] == "mint"])

    def test_tenant_is_selected_by_owner_unless_the_repository_has_its_own_entry(self):
        other = tenant(state_repository="tenant/second-state")
        self.broker = service.Broker(configuration({"456": tenant(), "456/124": other}), self.cloud)
        self.assertEqual(self.bootstrap()["state_repository"], "tenant/infra-state")
        grant = self.bootstrap(repository_id="124", environment=service.PLANNER, check_run_id="9002")
        self.assertEqual((grant["state_repository"], grant["state_age_key"]), ("tenant/second-state", age("Z")))
        self.assertEqual(self.cloud.calls[-1][3], "456:tenant/second-state")

    def test_state_reader_gives_a_read_token_and_no_key_to_jobs_outside_the_managed_workflow(self):
        self.claims = job(
            job_workflow_ref="tenant/project/.github/workflows/release.yml@refs/heads/main",
            runner_environment="self-hosted",
            event_name="release",
            check_run_id=None,
        )
        self.assertEqual(
            self.broker.state_reader("token", {}, {}),
            {
                "state_repository": "tenant/infra-state",
                "state_token": 'IvState:tenant/infra-state:{"contents": "read"}',
            },
        )
        self.assertEqual(self.cloud.kinds(), ["mint", "config"])
        # A job token that carries no reusable-workflow reference is not a managed job's.
        self.claims = job(job_workflow_ref=None)
        self.assertIn("state_token", self.broker.state_reader("token", {}, {}))
        with self.assertRaises(Denied) as denied:
            self.broker.state_reader("token", {"github_provider": True}, {})
        self.assertEqual(denied.exception.status, 400)
        for reference in [
            WORKFLOW,
            WORKFLOW.replace("v2", "v1"),
            WORKFLOW.upper(),
            WORKFLOW.replace("tags/v2", "heads/x"),
        ]:
            self.claims = job(job_workflow_ref=reference)
            with self.subTest(reference=reference), self.assertRaises(Denied) as denied:
                self.broker.state_reader("token", {}, {})
            self.assertEqual(denied.exception.category, "workflow")

    def test_only_the_github_actions_issuer_is_read_as_a_job(self):
        self.issuer = "https://issuer.example"
        for call in (self.broker.bootstrap, self.broker.state_reader):
            with self.subTest(call=call.__name__), self.assertRaises(Denied) as denied:
                call("token", {}, {})
            self.assertEqual(denied.exception.category, "issuer")
        self.assertEqual(self.cloud.calls, [])


class ConfigurationTests(unittest.TestCase):
    def test_configuration_is_validated_before_the_service_starts(self):
        valid = configuration({"456": tenant(provider_app=PROVIDER_APP, self_hosted_runners=True), "456/123": tenant()})
        self.assertEqual(service.load(json.dumps(valid)), valid)
        staging = valid | {"workflow_ref": WORKFLOW + "-rc"}
        self.assertEqual(service.load(json.dumps(staging)), staging)
        prefix = "product/infra-workflows/.github/workflows/infra.yml@"
        broken = {
            "wildcard ref": valid | {"workflow_ref": prefix + "refs/tags/v*"},
            "several refs": valid | {"workflow_ref": [WORKFLOW, WORKFLOW + "-rc"]},
            "two refs in one value": valid | {"workflow_ref": WORKFLOW + "," + WORKFLOW + "-rc"},
            "branch ref": valid | {"workflow_ref": prefix + "refs/heads/main"},
            "empty tag": valid | {"workflow_ref": prefix + "refs/tags/"},
            "tag ending in a dot": valid | {"workflow_ref": prefix + "refs/tags/v2."},
            "tag with two dots": valid | {"workflow_ref": prefix + "refs/tags/v2..rc"},
            "tag ending in .lock": valid | {"workflow_ref": prefix + "refs/tags/v2.lock"},
            "repository only": valid | {"workflow_ref": "product/infra-workflows"},
            "another workflow file": valid | {"workflow_ref": WORKFLOW.replace("infra.yml", "other.yml")},
            "retired field": {k: v for k, v in valid.items() if k != "workflow_ref"}
            | {"workflow_repository": "product/infra-workflows"},
            "unknown field": valid | {"extra": 1},
            "missing bucket": {name: value for name, value in valid.items() if name != "lease_bucket"},
            "tenant key": valid | {"tenants": {"tenant": tenant()}},
            "state repository": valid | {"tenants": {"456": tenant(state_repository="tenant/..")}},
            "kms key": valid | {"tenants": {"456": tenant(kms_key="projects/example/../cryptoKeys/x")}},
            "key instead of version": valid
            | {"tenants": {"456": tenant(state_app=STATE_APP | {"kms_key_version": KMS_KEY})}},
            "runner flag": valid | {"tenants": {"456": tenant(self_hosted_runners="yes")}},
            "unknown tenant field": valid | {"tenants": {"456": tenant(private_key="x")}},
            "not an object": [],
        }
        for name, value in broken.items():
            with self.subTest(name), self.assertRaisesRegex(ValueError, "invalid BROKER_CONFIG"):
                service.load(json.dumps(value))


class ApplicationTests(unittest.TestCase):
    def call(self, path="/v1/bootstrap", method="POST", body=b"{}", token="raw.jwt.value", broker=None):
        environ = {
            "PATH_INFO": path,
            "REQUEST_METHOD": method,
            "CONTENT_LENGTH": str(len(body)),
            "wsgi.input": BytesIO(body),
            "HTTP_X_GITHUB_OIDC_TOKEN": token,
        }
        responses = []
        with patch("sys.stderr", new=StringIO()) as log:
            payload = service.application(broker, environ, lambda status, headers: responses.append((status, headers)))
        return responses[0][0], dict(responses[0][1]), json.loads(b"".join(payload)), log.getvalue()

    def test_health_answers_without_reading_the_request_or_reaching_the_broker(self):
        cloud, responses = FakeCloud(), []
        broker = service.Broker(configuration(), cloud)
        # No body stream or token: reading either would fail the request.
        environ = {"PATH_INFO": "/health", "REQUEST_METHOD": "GET"}
        with patch.object(service, "verify") as verify, patch.object(service.sys, "stderr", StringIO()) as log:
            payload = service.application(broker, environ, lambda status, headers: responses.append((status, headers)))
        self.assertEqual(b"".join(payload), b'{"status":"ok"}')
        headers = [("Content-Type", "application/json"), ("Cache-Control", "no-store"), ("Content-Length", "15")]
        self.assertEqual(responses, [("200 OK", headers)])
        self.assertEqual((log.getvalue(), cloud.calls, verify.call_count), ("", [], 0))

    def test_health_is_not_found_for_any_method_but_get(self):
        cloud = FakeCloud()
        broker = service.Broker(configuration(), cloud)
        for method in ("POST", "HEAD", "PUT", "DELETE", "OPTIONS"):
            with self.subTest(method=method), patch.object(service, "verify") as verify:
                status, _, answer, _ = self.call("/health", method, broker=broker)
                self.assertEqual((status[:3], answer), ("404", {"error": "not_found"}))
                self.assertEqual((cloud.calls, verify.call_count), ([], 0))

    def test_requests_outside_the_post_endpoints_or_with_a_bad_body_are_refused(self):
        for arguments, status, error in [
            ({"method": "GET"}, "404 Not Found", "not_found"),
            ({"path": "/v1/tokens"}, "404 Not Found", "not_found"),
            ({"path": "/v1/bootstrap/ghs_pasted_credential"}, "404 Not Found", "not_found"),
            ({"body": b"[]"}, "400 Bad Request", "body"),
            ({"body": b'{"a": 1, "a": 2}'}, "400 Bad Request", "body"),
            ({"body": b" " * 4097}, "400 Bad Request", "body"),
        ]:
            with self.subTest(arguments=arguments):
                answered, headers, result, log = self.call(**arguments)
                self.assertEqual((answered, result), (status, {"error": error}))
                # Only a path this service serves is logged.
                self.assertIn(json.loads(log)["path"], {"/v1/bootstrap", "unknown"})
                self.assertEqual(headers["Cache-Control"], "no-store")

    def test_answers_and_logs_never_carry_the_token_the_keys_or_an_exception_text(self):
        cloud = FakeCloud()
        broker = service.Broker(configuration(), cloud)
        principal = Principal(GITHUB_ACTIONS, "subject", job(environment=service.PLANNER))
        with patch.object(service, "verify", return_value=principal) as verify:
            status, _, result, log = self.call(broker=broker)
        verify.assert_called_once_with("raw.jwt.value", broker.issuers)
        self.assertEqual((status, result["state_age_key"]), ("200 OK", age("P")))
        self.assertEqual(
            json.loads(log),
            {
                "path": "/v1/bootstrap",
                "owner_id": "456",
                "repository_id": "123",
                "check_run_id": "9001",
                "status": 200,
                "error": "",
            },
        )
        with patch.object(service, "verify", side_effect=RuntimeError("secret detail")):
            status, _, result, log = self.call(broker=broker)
        self.assertEqual((status, result), ("500 Internal Server Error", {"error": "internal"}))
        self.assertNotIn("secret detail", log)
        self.assertNotIn("raw.jwt.value", log)
