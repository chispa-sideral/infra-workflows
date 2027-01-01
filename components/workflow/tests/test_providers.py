"""Only reviewed provider addresses receive managed credentials."""

from io import BytesIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from infra_workflow.contracts import Rejected
from infra_workflow.providers import fetch_token, login, token_environment


class ProviderTests(unittest.TestCase):
    provider = "example/service"

    def select(self, profiles, providers=None, **env):
        return login(
            json.dumps(profiles).encode(),
            [self.provider] if providers is None else providers,
            "owner/project",
            "owner/state",
            env,
        )

    def test_only_selected_profile_env_reaches_open_tofu(self):
        profiles = {
            self.provider: {"env": {"SERVICE_TOKEN": "configured"}},
            "example/other": {"env": {"OTHER_TOKEN": "unselected"}},
        }
        self.assertEqual(self.select(profiles, SERVICE_TOKEN="ambient"), ({"SERVICE_TOKEN": "configured"}, False, {}))
        self.assertEqual(self.select(profiles, ["example/unknown"], SERVICE_TOKEN="ambient"), ({}, False, {}))

    def test_native_github_uses_only_its_scoped_job_token_and_caller_owner(self):
        self.assertEqual(
            self.select({}, ["integrations/github"], INFRA_GITHUB_PROVIDER_TOKEN="scoped", GITHUB_TOKEN="ambient"),
            ({"GITHUB_TOKEN": "scoped", "GITHUB_OWNER": "owner"}, False, {}),
        )
        with self.assertRaisesRegex(Rejected, "token missing"):
            self.select({}, ["integrations/github"], GITHUB_TOKEN="ambient")
        with self.assertRaisesRegex(Rejected, "invalid managed provider profiles"):
            self.select({"integrations/github": {"env": {"OTHER_TOKEN": "configured"}}})

    def test_profile_cannot_ask_for_a_token_naming_a_broker_audience(self):
        reserved = ("broker-audience", "https://iam.googleapis.com/projects/1/example")
        file_profile = {"oidc": {"CREDENTIALS": "${SERVICE_FILE}"}, "token_file": "SERVICE_FILE"}
        for audience in reserved:
            for profile in [file_profile | {"audience": audience}, {"oidc": {"SERVICE_AUDIENCE": audience}}]:
                with (
                    self.subTest(profile=profile),
                    self.assertRaisesRegex(Rejected, "reserved OIDC audience for example/service"),
                ):
                    login(json.dumps({self.provider: profile}).encode(), [self.provider], "o/p", "o/s", {}, reserved)
        allowed = {self.provider: file_profile | {"audience": "service-audience"}}
        _, use_oidc, files = login(json.dumps(allowed).encode(), [self.provider], "o/p", "o/s", {}, reserved)
        self.assertEqual((use_oidc, list(files)), (False, ["SERVICE_FILE"]))
        # A profile of a provider the reviewed lockfile does not select is never read.
        unselected = {"example/other": {"oidc": {"OTHER_AUDIENCE": reserved[0]}}}
        self.assertEqual(login(json.dumps(unselected).encode(), [self.provider], "o/p", "o/s", {}, reserved)[0], {})

    def select_shared(self, profile, provider=provider):
        return login(
            json.dumps({self.provider: profile}).encode(),
            [provider],
            "owner/app",
            "owner/state",
            {},
            workflow_repository="product/workflows",
        )

    @staticmethod
    def file_profile(audience="service", credentials="${SERVICE_FILE}"):
        return {"oidc": {"CREDENTIALS": credentials}, "audience": audience, "token_file": "SERVICE_FILE"}

    def test_profile_that_names_one_repository_is_refused_without_repeating_it(self):
        subjects = [
            "repo:owner/app",
            "repo:owner/app:environment:machines-executor",
            "repo:owner/other:*",
            "REPO:Owner/Other:ref:refs/heads/main",
            "repo:owner@1/app@2:environment:machines-executor",
            "repo:owner/state-2:environment:machines-executor",
            json.dumps({"subject": "repo:owner/app:environment:machines-planner"}),
        ]
        audiences = [
            "https://github.com/owner/app",
            "https://GitHub.com/Owner/Other.git",
            "https://github.com/owner/app/path",
            json.dumps({"type": "external_account", "audience": "https://github.com/owner/other"}),
            json.dumps({"audience": "https://github.com/owner/other"}).replace("/", "\\/"),
        ]
        profiles = [{"env": {"SERVICE_SUBJECT": value}} for value in subjects]
        for value in subjects + audiences:
            profiles += [
                {"oidc": {"SERVICE_ID": "shared", "SERVICE_AUDIENCE": value}},
                self.file_profile(audience=value),
                self.file_profile(credentials=value),
            ]
        message = (
            "provider profile for example/service names one repository, but the login serves the whole tenant;"
            " see docs/bootstrap.md#a-login-names-no-single-repository"
        )
        for profile in profiles:
            with self.subTest(profile=profile):
                with self.assertRaises(Rejected) as refused:
                    self.select_shared(profile)
                self.assertEqual(str(refused.exception), message)
                # A profile the run does not select is never read.
                self.assertEqual(self.select_shared(profile, "example/other"), ({}, False, {}))

    def test_tenant_wide_profile_is_accepted(self):
        pool = "iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/github/providers/app"
        google = {
            "type": "external_account",
            "audience": "//" + pool,
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "token_url": "https://sts.googleapis.com/v1/token",
            "credential_source": {"file": "${SERVICE_FILE}"},
        }
        oidc_values = [
            "example-audience",
            "api://AzureADTokenExchange",
            "sts.amazonaws.com",
            "https://github.com/owner",
            "https://github.com/owner/",
            "https://github.com/owner/app-*",
            "https://github.com/orgs/owner",
            "https://github.com/enterprises/owner",
            # The tenant's own repositories.
            "https://github.com/Owner/State",
            "https://github.com/owner/state.git",
            "https://github.com/product/workflows",
            "repo:product/workflows:ref:refs/tags/v2",
            # A path or name that equals the caller's is no evidence of a lock.
            "arn:aws:iam::123456789012:role/owner/app",
            "owner/app",
            "product/workflows/.github/workflows/infra.yml@refs/tags/v2",
        ]
        shared_subjects = [
            "repo:owner/*",
            "repo:owner@1/*",
            "repo:owner*/*",
            "repo:owner/app-*:environment:machines-executor",
            "repo:owner/app-?:environment:machines-executor",
            "monorepo:owner/app",
            "repo:Owner@1/State@2:environment:machines-executor",
        ]
        static = [
            "opaque+token/with/slashes==",
            "https://github.com/owner/app",
            "https://api.example.invalid/owner/app",
        ]
        profiles = [{"env": {"SERVICE_TOKEN": value}} for value in static + shared_subjects]
        profiles += [{"oidc": {"SERVICE_AUDIENCE": value}} for value in oidc_values + shared_subjects]
        profiles += [self.file_profile(audience=value) for value in oidc_values + shared_subjects]
        profiles.append(self.file_profile("https://" + pool, json.dumps(google)))
        for profile in profiles:
            with self.subTest(profile=profile):
                values, _, files = self.select_shared(profile)
                if "token_file" in profile:
                    self.assertEqual(files, {"SERVICE_FILE": (profile["audience"], profile["oidc"])})
                else:
                    self.assertEqual(values, profile.get("oidc", profile.get("env")))

    def test_profile_cannot_override_job_controls_or_another_selected_login(self):
        for name in [
            "PATH",
            "SSL_CERT_FILE",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
            "INFRA_STATE_TOKEN",
            "TF_CLI_ARGS",
            "LD_PRELOAD",
            "PYTHONPATH",
            "GITHUB_APP_ID",
            "BASH_ENV",
            "NODE_OPTIONS",
            "NPM_CONFIG_REGISTRY",
            "ANSIBLE_CONFIG",
        ]:
            with self.subTest(name=name), self.assertRaisesRegex(Rejected, "invalid or conflicting provider variables"):
                self.select({self.provider: {"env": {name: "configured"}}})
        with self.assertRaisesRegex(Rejected, "invalid or conflicting provider variables for example/other"):
            profile = {"env": {"SERVICE_TOKEN": "configured"}}
            self.select({self.provider: profile, "example/other": profile}, [self.provider, "example/other"])
        with self.assertRaisesRegex(Rejected, "invalid managed provider credential values for " + self.provider):
            self.select({self.provider: {"env": {"SERVICE_TOKEN": "first\nsecond"}}})
        with self.assertRaisesRegex(
            Rejected,
            "invalid managed provider profile for " + self.provider + "; see docs/bootstrap.md#provider-logins",
        ):
            self.select({self.provider: {"oidc": {}, "env": {}}})

    def test_native_oidc_settings_serve_every_caller_and_enable_the_job_token(self):
        settings = {"SERVICE_CLIENT_ID": "shared-workflow", "SERVICE_AUDIENCE": "example-audience"}
        profiles = {self.provider: {"oidc": settings}}
        self.assertEqual(self.select(profiles), (settings, True, {}))
        self.assertEqual(self.select(profiles, ["example/unknown"]), ({}, False, {}))

    def test_self_managed_state_repository_ignores_shared_github_token(self):
        self.assertEqual(
            login(
                b"{}",
                ["integrations/github"],
                "Owner/State",
                "owner/state",
                {"INFRA_GITHUB_PROVIDER_TOKEN": "consumer-only"},
            ),
            ({}, False, {}),
        )

    def test_file_profile_requires_a_pair_and_reserves_the_variable(self):
        values = {"CLIENT": "example"}
        profile = {"oidc": values, "audience": "service", "token_file": "SERVICE_FILE"}
        for invalid in [
            {"oidc": values, "audience": "service"},
            {"oidc": values, "token_file": "SERVICE_FILE"},
            {"env": values, "audience": "service", "token_file": "SERVICE_FILE"},
            profile | {"audience": "  "},
            profile | {"audience": "one\ntwo"},
            *(profile | {"token_file": name} for name in [None, "bad", "PATH", "TF_VAR_X", "CLIENT"]),
        ]:
            with self.subTest(invalid=invalid), self.assertRaises(Rejected):
                self.select({self.provider: invalid})
        profiles = {self.provider: profile, "example/other": {"env": {"SERVICE_FILE": "collision"}}}
        for order in [list(profiles), list(reversed(profiles))]:
            with self.assertRaisesRegex(Rejected, "conflicting"):
                self.select(profiles, order)
        self.assertEqual(self.select(profiles, ["example/other"]), ({"SERVICE_FILE": "collision"}, False, {}))

    def test_partial_token_request_failure_cleans_up_without_disclosing_response(self):
        files = {"FIRST": ("one", {}), "SECOND": ("two", {})}
        with tempfile.TemporaryDirectory() as area, patch("infra_workflow.providers.build_opener") as opener:
            opener.return_value.open.side_effect = [
                BytesIO(b'{"value":"sample.first.token"}'),
                BytesIO(b'{"value":"invalid secret response"}'),
            ]
            with self.assertRaisesRegex(Rejected, "^GitHub OIDC token request failed$"):
                with token_environment(files, "https://example.invalid/request", "bearer", area):
                    self.fail("incomplete credentials")
            self.assertEqual(list(Path(area).iterdir()), [])

    def test_refuse_insecure_or_ambiguous_request_before_sending_the_bearer(self):
        for url in ["http://example.invalid", "https://example.invalid/?audience=other"]:
            with self.subTest(url=url), patch("infra_workflow.providers.build_opener") as opener:
                with self.assertRaises(Rejected):
                    fetch_token(url, "bearer", "selected")
                opener.assert_not_called()
