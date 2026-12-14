"""Only reviewed provider addresses receive managed credentials."""

import json
import unittest

from shared.contracts import Rejected
from shared.providers import login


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
        self.assertEqual(self.select(profiles, SERVICE_TOKEN="ambient"), ({"SERVICE_TOKEN": "configured"}, False))
        self.assertEqual(self.select(profiles, ["example/unknown"], SERVICE_TOKEN="ambient"), ({}, False))

    def test_native_github_uses_only_its_scoped_job_token_and_caller_owner(self):
        self.assertEqual(
            self.select({}, ["integrations/github"], INFRA_GITHUB_PROVIDER_TOKEN="scoped", GITHUB_TOKEN="ambient"),
            ({"GITHUB_TOKEN": "scoped", "GITHUB_OWNER": "owner"}, False),
        )
        with self.assertRaisesRegex(Rejected, "token missing"):
            self.select({}, ["integrations/github"], GITHUB_TOKEN="ambient")
        with self.assertRaisesRegex(Rejected, "invalid managed provider profiles"):
            self.select({"integrations/github": {"env": {"OTHER_TOKEN": "configured"}}})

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
        self.assertEqual(self.select(profiles), (settings, True))
        self.assertEqual(self.select(profiles, ["example/unknown"]), ({}, False))

    def test_self_managed_state_repository_ignores_shared_github_token(self):
        self.assertEqual(
            login(
                b"{}",
                ["integrations/github"],
                "Owner/State",
                "owner/state",
                {"INFRA_GITHUB_PROVIDER_TOKEN": "consumer-only"},
            ),
            ({}, False),
        )
