"""Workflow-side broker client: which broker is trusted, what is sent where, and what is masked."""

from email.message import Message
import hashlib
from io import BytesIO
import json
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from infra_workflow import broker_client, redaction
from infra_workflow.contracts import Rejected
from infra_workflow.github import NoRedirect

PROVIDER = "projects/1/locations/global/workloadIdentityPools/pool/providers/github"
LOCATION = {
    "url": "https://broker.example.invalid",
    "audience": "broker-audience",
    "workload_identity_provider": PROVIDER,
    "service_account": "invoker@example-project.iam.gserviceaccount.com",
    "nonce": "n" * 32,
}
OIDC = {
    "ACTIONS_ID_TOKEN_REQUEST_URL": "https://oidc.example.invalid/request",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "bearer",
}


def digest(raw):
    return hashlib.sha256(raw.encode()).hexdigest()


PRODUCTION = json.dumps(LOCATION)
STAGING = json.dumps(LOCATION | {"url": "https://staging.example.invalid", "audience": "staging-audience"})
TRUST = {"refs/tags/v2-rc": frozenset({digest(STAGING)}), "refs/tags/v2": frozenset({digest(PRODUCTION)})}
WORKFLOW = "product/infra-workflows/.github/workflows/infra.yml@"


class ConfigurationTests(unittest.TestCase):
    def test_this_release_keys_its_trusted_brokers_by_the_staging_and_production_refs(self):
        self.assertEqual(set(broker_client.TRUSTED_BROKERS), {"refs/tags/v2-rc", "refs/tags/v2"})
        empty = dict.fromkeys(broker_client.TRUSTED_BROKERS, frozenset())
        with patch.object(broker_client, "TRUSTED_BROKERS", empty):
            for select in (
                lambda: broker_client.managed(PRODUCTION, WORKFLOW + "refs/tags/v2"),
                lambda: broker_client.reader(PRODUCTION),
            ):
                with self.assertRaisesRegex(Rejected, "not trusted by this workflow release"):
                    select()

    def test_no_committed_digest_is_trusted_under_more_than_one_ref(self):
        listed = [digest for digests in broker_client.TRUSTED_BROKERS.values() for digest in digests]
        for value in listed:
            self.assertRegex(value, r"^[0-9a-f]{64}$")
        # The staging broker's location is never also a production one, nor the reverse.
        self.assertEqual(len(listed), len(set(listed)))

    def test_a_managed_job_trusts_only_the_brokers_listed_for_its_own_ref(self):
        with patch.object(broker_client, "TRUSTED_BROKERS", TRUST):
            self.assertEqual(
                broker_client.managed(PRODUCTION, WORKFLOW + "refs/tags/v2").url, "https://broker.example.invalid"
            )
            self.assertEqual(
                broker_client.managed(STAGING, WORKFLOW + "refs/tags/v2-rc").url, "https://staging.example.invalid"
            )
            # Neither environment's job can be pointed at the other environment's broker.
            for raw, ref in [(STAGING, "refs/tags/v2"), (PRODUCTION, "refs/tags/v2-rc")]:
                with self.subTest(ref=ref), self.assertRaisesRegex(Rejected, "not trusted by this workflow release"):
                    broker_client.managed(raw, WORKFLOW + ref)
            # A ref this release does not list selects nothing, and never the union.
            for workflow_ref in [
                "",
                None,
                "refs/tags/v2",
                WORKFLOW,
                WORKFLOW + "refs/tags/v2.0.0",
                WORKFLOW + "refs/heads/main",
                WORKFLOW + "refs/tags/v2@refs/tags/v2-rc",
                WORKFLOW + "refs/tags/V2",
                "product/infra-workflows/.github/workflows/other.yml@refs/tags/v2",
                "/.github/workflows/infra.yml@refs/tags/v2",
                "product/.github/workflows/infra.yml@refs/tags/v2",
                "product//.github/workflows/infra.yml@refs/tags/v2",
                "a product/infra-workflows/.github/workflows/infra.yml@refs/tags/v2",
                "x/product/infra-workflows/.github/workflows/infra.yml@refs/tags/v2",
                WORKFLOW + "refs/tags/v2\n",
            ]:
                for raw in (PRODUCTION, STAGING):
                    with (
                        self.subTest(workflow_ref=workflow_ref),
                        self.assertRaisesRegex(Rejected, "no broker is trusted for this workflow ref"),
                    ):
                        broker_client.managed(raw, workflow_ref)

    def test_read_state_accepts_any_listed_broker_and_no_other(self):
        with patch.object(broker_client, "TRUSTED_BROKERS", TRUST):
            self.assertEqual(broker_client.reader(PRODUCTION).audience, "broker-audience")
            self.assertEqual(broker_client.reader(STAGING).audience, "staging-audience")
            with self.assertRaisesRegex(Rejected, "not trusted by this workflow release"):
                broker_client.reader(json.dumps(LOCATION | {"url": "https://other.example.invalid"}))

    def test_only_the_exact_pinned_value_selects_a_broker(self):
        raw = PRODUCTION
        trusted = frozenset({digest(raw)})
        location = broker_client.configuration(raw, trusted)
        self.assertEqual(
            (location.url, location.audience, location.workload_identity_provider, location.service_account),
            tuple(LOCATION[name] for name in ("url", "audience", "workload_identity_provider", "service_account")),
        )
        self.assertEqual(
            location.reserved_audiences,
            ("broker-audience", "https://iam.googleapis.com/" + PROVIDER, "//iam.googleapis.com/" + PROVIDER),
        )
        # Same broker, another spelling or another host: not the pinned value.
        for other in [raw + " ", json.dumps(LOCATION | {"url": "https://other.example.invalid"}), "", None]:
            with self.subTest(other=other), self.assertRaises(Rejected):
                broker_client.configuration(other, trusted)

    def test_a_pinned_value_must_still_be_a_well_formed_location(self):
        for name, changed in {
            "plain http": {"url": "http://broker.example.invalid"},
            "path": {"url": "https://broker.example.invalid/v1"},
            "userinfo": {"url": "https://user@broker.example.invalid"},
            "port": {"url": "https://broker.example.invalid:8443"},
            "query": {"url": "https://broker.example.invalid?x=1"},
            "short nonce": {"nonce": "n" * 31},
            "provider": {"workload_identity_provider": "projects/x/providers/github"},
            "service account": {"service_account": "invoker@example.invalid"},
            "extra field": {"state_repository": "tenant/infra-state"},
        }.items():
            raw = json.dumps(LOCATION | changed)
            with self.subTest(name), self.assertRaisesRegex(Rejected, "invalid broker configuration"):
                broker_client.configuration(raw, frozenset({digest(raw)}))


class CallTests(unittest.TestCase):
    location = broker_client.Broker(
        *(LOCATION[n] for n in ("url", "audience", "workload_identity_provider", "service_account"))
    )

    def call(self, answer, env=OIDC):
        audiences, posts = [], []

        def post(url, headers, body):
            posts.append((url, headers, body))
            if url == broker_client.STS:
                return {"access_token": "federated-access-token"}
            if url.startswith(broker_client.IAM_CREDENTIALS):
                return {"token": "google-identity-token"}
            return answer

        def fetch_token(url, bearer, audience):
            self.assertEqual((url, bearer), tuple(OIDC.values()))
            audiences.append(audience)
            return "github-jwt-for-" + audience

        with (
            patch.object(broker_client, "post", side_effect=post),
            patch.object(broker_client, "fetch_token", fetch_token),
        ):
            try:
                return (
                    broker_client.call("/v1/bootstrap", self.location, env, {"github_provider": True}),
                    audiences,
                    posts,
                )
            except Rejected:
                self.rejected = (audiences, posts)
                raise

    def test_google_admits_the_caller_and_the_broker_receives_the_raw_job_token(self):
        answer: dict = {
            "state_repository": "tenant/infra-state",
            "config_commit": "c" * 40,
            "state_token": "state-token-value",
            "config_age_key": "config-identity-value",
            "state_age_key": "state-identity-value",
            "previous_state_age_key": "previous-identity-value",
            "github_provider_token": "provider-token-value",
            "issued": {"erp": {"login": "issued-login", "api_key": "issued-key-value"}},
        }
        with patch("builtins.print") as printed, patch.dict(redaction.os.environ, GITHUB_ACTIONS="true"):
            grant, audiences, (exchange, identity, request) = self.call(answer)
        self.assertEqual(grant, answer)
        self.assertEqual(audiences, ["https://iam.googleapis.com/" + PROVIDER, "broker-audience"])
        self.assertEqual(exchange[0], "https://sts.googleapis.com/v1/token")
        self.assertEqual(
            (exchange[2]["audience"], exchange[2]["subjectToken"]),
            ("//iam.googleapis.com/" + PROVIDER, "github-jwt-for-https://iam.googleapis.com/" + PROVIDER),
        )
        self.assertEqual(
            identity,
            (
                "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"
                "invoker@example-project.iam.gserviceaccount.com:generateIdToken",
                {"Authorization": "Bearer federated-access-token"},
                {"audience": "https://broker.example.invalid", "includeEmail": True},
            ),
        )
        self.assertEqual(
            request,
            (
                "https://broker.example.invalid/v1/bootstrap",
                {
                    "Authorization": "Bearer google-identity-token",
                    "X-GitHub-OIDC-Token": "github-jwt-for-broker-audience",
                },
                {"github_provider": True},
            ),
        )
        leaked = " ".join(
            [
                "federated-access-token",
                "google-identity-token",
                *list(answer.values())[2:-1],
                "issued-login",
                "issued-key-value",
            ]
        )
        self.assertEqual(set(redaction.redacted(leaked).split()), {redaction.REDACTED})
        printed.assert_any_call("::add-mask::issued-key-value", flush=True)

    def test_runtime_keys_are_masked_under_any_name_and_must_be_the_ones_asked_for_at_the_reviewed_commit(self):
        def ask(answer, *names):
            with (
                patch.object(broker_client, "request", return_value=answer) as request,
                patch.dict(redaction.os.environ, GITHUB_ACTIONS="true"),
            ):
                try:
                    return broker_client.runtime_keys(self.location, OIDC, list(names), "a" * 40)
                finally:
                    request.assert_called_once_with("/v1/runtime-keys", self.location, OIDC, {"names": list(names)})

        printed = self.enterContext(patch("builtins.print"))

        good = {"source_sha": "a" * 40, "runtime_keys": {"app": "lasting-key-of-app"}}
        self.assertEqual(ask(good, "app"), good["runtime_keys"])
        printed.assert_any_call("::add-mask::lasting-key-of-app", flush=True)
        self.assertEqual(ask({"runtime_keys": {}}), {})
        for name, answer in {
            "another name": good | {"runtime_keys": {"web": "refused-key-of-web"}},
            "one more": good | {"runtime_keys": good["runtime_keys"] | {"web": "x"}},
            "no key": good | {"runtime_keys": {"app": ""}},
            "a list": good | {"runtime_keys": ["app"]},
            "nothing": {},
            "another commit": good | {"source_sha": "b" * 40},
        }.items():
            with self.subTest(name), self.assertRaises(Rejected):
                ask(answer, "app")
        # Also a key that is then refused.
        self.assertEqual(redaction.redacted("refused-key-of-web"), redaction.REDACTED)

    def test_a_job_without_the_oidc_capability_sends_nothing(self):
        for env in [{}, {"ACTIONS_ID_TOKEN_REQUEST_URL": OIDC["ACTIONS_ID_TOKEN_REQUEST_URL"]}]:
            with self.subTest(env=env), self.assertRaisesRegex(Rejected, "id-token: write"):
                self.call({}, env)
            self.assertEqual(self.rejected, ([], []))

    def test_an_answer_without_usable_credentials_is_refused(self):
        good = {"state_repository": "tenant/infra-state", "state_token": "state-token-value"}
        for name, answer in {
            "no token": {"state_repository": "tenant/infra-state"},
            "no repository": {"state_token": "state-token-value"},
            "multi-line value": good | {"config_age_key": "line\nbreak"},
            "nested value": good | {"config_age_key": {"value": "x"}},
            "issued list": good | {"issued": ["x"]},
            "issued value": good | {"issued": {"erp": "x"}},
            "issued number": good | {"issued": {"erp": {"api_key": 1}}},
        }.items():
            with (
                self.subTest(name),
                patch("builtins.print"),
                self.assertRaisesRegex(Rejected, broker_client.UNAVAILABLE),
            ):
                self.call(answer)


class TransportTests(unittest.TestCase):
    def failing(self, status, body):
        error = HTTPError("https://broker.example.invalid/v1/bootstrap", status, "refused", Message(), BytesIO(body))
        opener = patch.object(broker_client, "build_opener")
        self.addCleanup(opener.stop)
        opener.start().return_value.open.side_effect = error

    def test_refusals_report_only_the_status_and_the_broker_category(self):
        for body, message in [
            (b'{"error": "replayed"}', "broker login failed (HTTP 409: replayed)"),
            (b'{"error": "Signed JWT: eyJhbGciOi"}', "broker login failed (HTTP 409)"),
            (b"<html>upstream detail</html>", "broker login failed (HTTP 409)"),
        ]:
            self.failing(409, body)
            with self.subTest(body=body), self.assertRaises(Rejected) as refused:
                broker_client.post("https://broker.example.invalid/v1/bootstrap", {}, {})
            self.assertEqual(str(refused.exception), message)

    def test_requests_never_follow_a_redirect(self):
        with patch.object(broker_client, "build_opener") as build:
            build.return_value.open.return_value.__enter__.return_value.read.return_value = b'{"ok": "yes"}'
            self.assertEqual(
                broker_client.post("https://broker.example.invalid/v1/state-reader", {}, {}), {"ok": "yes"}
            )
            broker_client.revoke("state-token-value")
        self.assertEqual([call.args for call in build.call_args_list], [(NoRedirect,), (NoRedirect,)])
        revoked = build.return_value.open.call_args.args[0]
        self.assertEqual(
            (revoked.get_method(), revoked.full_url), ("DELETE", "https://api.github.com/installation/token")
        )
        self.assertEqual(revoked.get_header("Authorization"), "Bearer state-token-value")

    def test_a_failed_revocation_does_not_fail_the_job(self):
        with patch.object(broker_client, "build_opener") as build:
            build.return_value.open.side_effect = OSError("unreachable")
            broker_client.revoke("state-token-value")
