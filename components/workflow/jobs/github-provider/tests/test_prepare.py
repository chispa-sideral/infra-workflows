from importlib import import_module
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from infra_workflow.broker_client import Broker
from infra_workflow.config import parse_settings
from infra_workflow.contracts import Rejected

prepare = import_module("jobs.github-provider.scripts.prepare")


SOURCE = "a" * 40
ODOO_STACK = {"providers": [], "odoo_user": "erp@example.invalid"}


class PrepareTests(unittest.TestCase):
    grant = {
        "state_repository": "tenant/infra-state",
        "config_commit": "c" * 40,
        "state_token": "state-token-value",
        "config_age_key": "AGE-SECRET-KEY-1" + "Q" * 58,
    }
    location = Broker("https://broker.example.invalid", "broker-audience", "projects/1/example", "invoker@example")

    def bootstrap_outputs(self, grant, *, allow_provider, stacks=()):
        with tempfile.TemporaryDirectory() as area:
            outputs, job_env = Path(area) / "outputs", Path(area) / "env"
            job_env.touch()
            env = {
                "INFRA_BROKER": "broker-location",
                "INFRA_WORKFLOW_REF": "product/infra-workflows/.github/workflows/infra.yml@refs/tags/v2",
                "INFRA_STACKS": json.dumps(
                    [
                        {"id": str(n)} | (keys if isinstance(keys, dict) else {"providers": keys})
                        for n, keys in enumerate(stacks)
                    ]
                ),
                "INFRA_SOURCE_SHA": SOURCE,
                "INFRA_ALLOW_PROVIDER": allow_provider,
                "GITHUB_OUTPUT": str(outputs),
                "GITHUB_ENV": str(job_env),
                "GITHUB_REPOSITORY": "tenant/project",
            }
            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(prepare.broker_client, "managed", return_value=self.location) as managed,
                patch.object(prepare.broker_client, "call", return_value=grant) as call,
                patch.object(prepare.runtime, "bootstrap") as validate,
            ):
                prepare.prepare_bootstrap()
            # The answer is validated in this step, in the form the later steps will parse.
            handed = validate.call_args.args[0]["INFRA_BOOTSTRAP"]
            self.assertIn("bootstrap=" + handed, outputs.read_text())
            # The broker is chosen for the ref this workflow runs at, never for one the caller names.
            managed.assert_called_once_with(
                "broker-location", "product/infra-workflows/.github/workflows/infra.yml@refs/tags/v2"
            )
            call.assert_called_once()
            self.assertEqual(call.call_args.args[:2], ("/v1/bootstrap", self.location))
            # Brokered values leave the step through its outputs only.
            self.assertEqual(job_env.read_text(), "")
            return call.call_args.args[3], dict(line.split("=", 1) for line in outputs.read_text().splitlines())

    def test_bootstrap_asks_for_the_provider_token_only_when_a_reviewed_stack_uses_it(self):
        github, other = "integrations/github", "example/dns"
        for allow, stacks, wanted in [
            ("true", [[github]], True),
            ("true", [[other], [other, github]], True),
            ("true", [[other], []], False),
            ("true", [], False),
            ("false", [[github]], False),
            ("", [[github]], False),
        ]:
            with self.subTest(allow=allow, stacks=stacks):
                body, _ = self.bootstrap_outputs(self.grant, allow_provider=allow, stacks=stacks)
                self.assertEqual(body, {"github_provider": wanted})

    def test_bootstrap_hands_on_the_released_credentials_and_the_reserved_audiences(self):
        state_key, previous = "AGE-SECRET-KEY-1" + "P" * 58, "AGE-SECRET-KEY-1" + "Z" * 58
        gate = self.bootstrap_outputs(self.grant, allow_provider="false")[1]
        self.assertEqual((gate["state-token"], gate["token"]), ("state-token-value", ""))
        self.assertEqual(
            json.loads(gate["bootstrap"]),
            {
                "state_repository": "tenant/infra-state",
                "config_commit": "c" * 40,
                "config_age_key": self.grant["config_age_key"],
                "reserved_audiences": list(self.location.reserved_audiences),
            },
        )
        released = self.grant | {
            "state_age_key": state_key,
            "previous_state_age_key": previous,
            "github_provider_token": "provider-token-value",
        }
        executor = self.bootstrap_outputs(released, allow_provider="true")[1]
        self.assertEqual(executor["token"], "provider-token-value")
        handed = json.loads(executor["bootstrap"])
        self.assertEqual((handed["state_age_key"], handed["previous_state_age_key"]), (state_key, previous))
        self.assertNotIn("state-token-value", executor["bootstrap"])
        self.assertNotIn("provider-token-value", executor["bootstrap"])

    def test_an_odoo_key_is_asked_for_and_handed_on_only_for_a_reviewed_odoo_stack(self):
        released = self.grant | {
            "odoo_url": "https://odoo.example.invalid",
            "odoo_database": "example",
            "odoo_login": "erp@example.invalid",
            "odoo_source_sha": SOURCE,
            "odoo_api_key": "odoo-key-value",
        }
        body, outputs = self.bootstrap_outputs(released, allow_provider="true", stacks=[[], ODOO_STACK])
        self.assertEqual(body, {"github_provider": False, "odoo": True})
        self.assertEqual(
            json.loads(outputs["odoo-login"]),
            {
                "ODOO_URL": "https://odoo.example.invalid",
                "ODOO_DB": "example",
                "ODOO_USERNAME": "erp@example.invalid",
                "ODOO_PASSWORD": "odoo-key-value",
            },
        )
        self.assertNotIn("odoo-key-value", outputs["bootstrap"])
        # A gate asks for nothing, and an older broker never sees the field of a job without such a stack.
        for allow, stacks in [("false", [ODOO_STACK]), ("true", [[]])]:
            body, outputs = self.bootstrap_outputs(self.grant, allow_provider=allow, stacks=stacks)
            self.assertEqual((body, outputs["odoo-login"]), ({"github_provider": False}, ""))
        for change in ({"odoo_login": "admin"}, {"odoo_source_sha": "b" * 40}):
            with self.subTest(change=change), self.assertRaisesRegex(Rejected, "reviewed commit and user"):
                self.bootstrap_outputs(released | change, allow_provider="true", stacks=[ODOO_STACK])

    def test_a_job_revokes_the_odoo_key_of_a_reviewed_stack_after_its_tokens(self):
        env = {"INFRA_STATE_TOKEN": "state", "INFRA_ALLOW_PROVIDER": "true", "INFRA_BROKER": "location"}
        for change, revoked in [
            ({"INFRA_STACKS": json.dumps([ODOO_STACK])}, True),
            # The bootstrap handed nothing on; it may still have left a key.
            ({"INFRA_STACKS": json.dumps([ODOO_STACK]), "INFRA_STATE_TOKEN": ""}, True),
            ({"INFRA_STACKS": json.dumps([{"providers": []}])}, False),
            ({"INFRA_ALLOW_PROVIDER": "false"}, False),
        ]:
            with (
                self.subTest(change=change),
                patch.dict(os.environ, env | change, clear=True),
                patch.object(prepare.broker_client, "managed", return_value=self.location),
                patch.object(prepare.broker_client, "revoke") as revoke,
                patch.object(prepare.broker_client, "request", side_effect=Rejected("HTTP 502: odoo")) as request,
            ):
                if revoked:
                    with self.assertRaisesRegex(Rejected, "expires within an hour"):
                        prepare.revoke_tokens()
                    self.assertEqual(request.call_args.args[:2], ("/v1/odoo-revoke", self.location))
                else:
                    prepare.revoke_tokens()
                self.assertEqual(request.called, revoked)
                self.assertEqual(revoke.called, bool((env | change)["INFRA_STATE_TOKEN"]))

    def test_revocation_ends_each_token_the_job_was_handed(self):
        for env, revoked in [
            ({"INFRA_STATE_TOKEN": "state", "INFRA_GITHUB_PROVIDER_TOKEN": "provider"}, ["state", "provider"]),
            ({"INFRA_STATE_TOKEN": "state", "INFRA_GITHUB_PROVIDER_TOKEN": ""}, ["state"]),
            ({}, []),
        ]:
            with (
                self.subTest(env=env),
                patch.dict(os.environ, env, clear=True),
                patch.object(prepare.broker_client, "revoke") as revoke,
            ):
                prepare.revoke_tokens()
                self.assertEqual([call.args[0] for call in revoke.call_args_list], revoked)

    def tailscale_outputs(self, settings, exit_requested):
        with tempfile.TemporaryDirectory() as area:
            outputs = Path(area) / "outputs"
            pin = "a" * 40
            with (
                patch.dict(
                    os.environ,
                    RUNNER_TEMP=area,
                    GITHUB_OUTPUT=str(outputs),
                    INFRA_CONFIG_COMMIT=pin,
                    GITHUB_REPOSITORY_ID="1",
                    GITHUB_REPOSITORY="tenant/repo",
                    INFRA_STATE_TOKEN="token",
                    INFRA_TAILSCALE_EXIT_NODE=exit_requested,
                ),
                patch.object(prepare.runtime, "bootstrap") as bootstrap,
                patch.object(prepare, "GitState") as store,
                patch.object(prepare, "load_config") as load,
            ):
                bootstrap.return_value.config_commit = pin
                load.return_value.tailscale = parse_settings(json.dumps(settings))[-1]
                prepare.prepare_tailscale()
                load.assert_called_once_with(store.return_value, commit=pin)
            return dict(line.split("=", 1) for line in outputs.read_text().splitlines())

    def test_tailscale_action_outputs_from_pinned_settings(self):
        settings = {"tailscale": {"oauth_client_id": "client", "tags": ["tag:ci", "tag:dev"], "exit_node": "egress"}}
        for requested, args in [("false", ""), ("true", "--exit-node=egress")]:
            self.assertEqual(
                self.tailscale_outputs(settings, requested),
                {
                    "oauth-client-id": "client",
                    "tags": "tag:ci,tag:dev",
                    "audience": "api.tailscale.com/client",
                    "args": args,
                },
            )

    def test_exit_request_requires_tenant_and_exit_node(self):
        for settings in [{}, {"tailscale": {"oauth_client_id": "client", "tags": ["tag:ci"]}}]:
            with self.subTest(settings=settings), self.assertRaisesRegex(Rejected, "must be configured"):
                self.tailscale_outputs(settings, "true")

    def test_preparation_without_exit_request_still_requires_tenant_settings(self):
        with self.assertRaisesRegex(Rejected, "tailscale must be configured"):
            self.tailscale_outputs({}, "false")
