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
ODOO_STACK = {"adapter": "odoo", "providers": []}
EDGE, THEIRS = "cloudflare/cloudflare", "777/cloudflare/cloudflare"


class PrepareTests(unittest.TestCase):
    grant = {
        "state_repository": "tenant/infra-state",
        "config_commit": "c" * 40,
        "state_token": "state-token-value",
        "config_age_key": "AGE-SECRET-KEY-1" + "Q" * 58,
    }
    location = Broker("https://broker.example.invalid", "broker-audience", "projects/1/example", "invoker@example")

    def bootstrap_outputs(self, grant, *, allow_provider, stacks=(), logins=()):
        with tempfile.TemporaryDirectory() as area:
            outputs, job_env = Path(area) / "outputs", Path(area) / "env"
            job_env.touch()
            env = {
                "INFRA_BROKER": "broker-location",
                "INFRA_WORKFLOW_REF": "product/infra-workflows/.github/workflows/infra.yml@refs/tags/v2",
                "INFRA_STACKS": json.dumps(
                    [
                        {"id": str(n), "adapter": "opentofu"}
                        | (keys if isinstance(keys, dict) else {"providers": keys})
                        for n, keys in enumerate(stacks)
                    ]
                ),
                "INFRA_LOGINS": json.dumps(logins) if logins else "",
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

    def test_logins_are_asked_for_and_handed_on_only_for_reviewed_stacks_that_have_one_issued(self):
        issued = {"1": {"api_key": "first-key-value"}, "2": {"api_key": "second-key-value"}}
        released = self.grant | {"source_sha": SOURCE, "issued": issued}
        stacks = [[], ODOO_STACK, ODOO_STACK]
        body, outputs = self.bootstrap_outputs(released, allow_provider="true", stacks=stacks)
        self.assertEqual(body, {"github_provider": False, "issue": True})
        self.assertEqual(json.loads(outputs["issued"]), issued)
        self.assertNotIn("key-value", outputs["bootstrap"])
        # A provider's login is asked for only when the trust gate lists it, not whenever a stack uses the provider.
        body, outputs = self.bootstrap_outputs(self.grant, allow_provider="true", stacks=[[EDGE]])
        self.assertEqual((body, outputs["issued"]), ({"github_provider": False}, ""))
        tokens = {EDGE: {"api_token": "own-token-value"}, THEIRS: {"api_token": "their-token-value"}}
        provided = released | {"issued": tokens}
        body, outputs = self.bootstrap_outputs(
            provided, allow_provider="true", stacks=[[EDGE], [EDGE]], logins=[THEIRS, EDGE]
        )
        self.assertEqual(body, {"github_provider": False, "logins": [THEIRS, EDGE]})
        self.assertEqual(json.loads(outputs["issued"]), tokens)
        # A gate asks for nothing, and an older broker never sees the fields of a job that needs neither.
        for allow, others, logins in [("false", [ODOO_STACK], [EDGE]), ("true", [[]], [])]:
            body, outputs = self.bootstrap_outputs(self.grant, allow_provider=allow, stacks=others, logins=logins)
            self.assertEqual((body, outputs["issued"]), ({"github_provider": False}, ""))
        with self.assertRaisesRegex(Rejected, "than the reviewed ones"):
            self.bootstrap_outputs(
                released | {"issued": {EDGE: tokens[EDGE]}},
                allow_provider="true",
                stacks=[[EDGE]],
                logins=[EDGE, THEIRS],
            )
        for name, grant in {
            "another commit": released | {"source_sha": "b" * 40},
            "a stack without its login": released | {"issued": {"1": issued["1"]}},
            "a stack that was not reviewed": released | {"issued": issued | {"3": issued["1"]}},
            "nothing issued": self.grant,
        }.items():
            with self.subTest(name), self.assertRaisesRegex(Rejected, "than the reviewed ones"):
                self.bootstrap_outputs(grant, allow_provider="true", stacks=stacks)

    def test_a_job_has_the_logins_of_its_reviewed_stacks_revoked_after_its_tokens(self):
        env = {"INFRA_STATE_TOKEN": "state", "INFRA_ALLOW_PROVIDER": "true", "INFRA_BROKER": "location"}
        reviewed = {"INFRA_STACKS": json.dumps([ODOO_STACK | {"id": "erp"}])}
        plain = {"INFRA_STACKS": json.dumps([{"id": "default", "adapter": "opentofu", "providers": []}])}
        foreign = plain | {"INFRA_LOGINS": json.dumps([EDGE, THEIRS])}
        for change, answer, failure in [
            (reviewed, {"revoked": ["odoo", "other"]}, None),
            # The bootstrap handed nothing on; it may still have left a key.
            (reviewed | {"INFRA_STATE_TOKEN": ""}, {"revoked": ["odoo"]}, None),
            (reviewed, Rejected("HTTP 502: odoo"), "not confirmed .HTTP 502: odoo.; some may stay valid"),
            # The broker lost the issuer's settings since the bootstrap: nobody asked Odoo.
            (reviewed, {"revoked": []}, "issuer missing"),
            (reviewed, {}, "issuer missing"),
            (foreign, {"revoked": ["cloudflare", "777/cloudflare"]}, None),
            (foreign, {"revoked": ["cloudflare"]}, "issuer missing"),
            # Without a bootstrap that succeeded, the broker may never have got as far as the other tenant.
            (foreign | {"INFRA_STATE_TOKEN": ""}, {"revoked": ["cloudflare"]}, None),
            (foreign | {"INFRA_STATE_TOKEN": ""}, {"revoked": []}, "issuer missing"),
            (plain, None, None),
            ({"INFRA_ALLOW_PROVIDER": "false"}, None, None),
        ]:
            with (
                self.subTest(change=change, answer=answer),
                patch.dict(os.environ, env | change, clear=True),
                patch.object(prepare.broker_client, "managed", return_value=self.location),
                patch.object(prepare.broker_client, "revoke") as revoke,
                patch.object(prepare.broker_client, "request", side_effect=[answer]) as request,
            ):
                if failure:
                    with self.assertRaisesRegex(Rejected, failure):
                        prepare.revoke_tokens()
                else:
                    prepare.revoke_tokens()
                self.assertEqual(request.called, answer is not None)
                if request.called:
                    self.assertEqual(request.call_args.args[:2], ("/v1/revoke", self.location))
                    self.assertEqual(request.call_args.args[3], {})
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

    def tailscale_outputs(self, settings, exit_requested, *, require_pin="true", job_pin="a" * 40, reserved=None):
        with tempfile.TemporaryDirectory() as area:
            outputs = Path(area) / "outputs"
            pin = "a" * 40
            with (
                patch.dict(
                    os.environ,
                    {} if job_pin is None else {"INFRA_CONFIG_COMMIT": job_pin},
                    clear=True,
                    RUNNER_TEMP=area,
                    GITHUB_OUTPUT=str(outputs),
                    INFRA_REQUIRE_CONFIG_PIN=require_pin,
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
                bootstrap.return_value.reserved_audiences = reserved or self.location.reserved_audiences
                bootstrap.return_value.state_repository = "tenant/infra-state"
                parsed = parse_settings(json.dumps(settings))
                load.return_value.tailscale = parsed.tailscale
                load.return_value.workflow_repository = parsed.workflow_repository
                try:
                    prepare.prepare_tailscale()
                except Rejected:
                    self.assertFalse(outputs.exists())
                    raise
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

    def test_the_join_never_asks_for_a_token_with_a_reserved_audience(self):
        block = {"oauth_client_id": "client", "tags": ["tag:ci"]}
        for audience in self.location.reserved_audiences:
            with self.subTest(audience=audience), self.assertRaisesRegex(Rejected, "reserved OIDC audience"):
                self.tailscale_outputs({"tailscale": block | {"audience": audience}}, "false")
        with self.assertRaisesRegex(Rejected, "reserved OIDC audience"):
            self.tailscale_outputs({"tailscale": block}, "false", reserved=("api.tailscale.com/client",))
        joined = self.tailscale_outputs({"tailscale": block | {"audience": "custom-audience"}}, "false")
        self.assertEqual(joined["audience"], "custom-audience")

    def test_the_join_refuses_an_audience_that_names_one_repository(self):
        block = {"oauth_client_id": "client", "tags": ["tag:ci"]}
        for audience in ["https://github.com/tenant/app", "repo:tenant/app:environment:machines-executor"]:
            with (
                self.subTest(audience=audience),
                self.assertRaisesRegex(Rejected, "^tailscale.audience names one repository") as refused,
            ):
                self.tailscale_outputs({"tailscale": block | {"audience": audience}}, "false")
            self.assertNotIn("tenant/app", str(refused.exception))
        for audience in [
            "https://github.com/tenant",
            "https://github.com/tenant/infra-state",
            "https://github.com/chispa-sideral/infra-workflows",
        ]:
            with self.subTest(audience=audience):
                joined = self.tailscale_outputs({"tailscale": block | {"audience": audience}}, "false")
                self.assertEqual(joined["audience"], audience)

    def test_only_the_trust_gate_joins_without_a_config_pin(self):
        settings = {"tailscale": {"oauth_client_id": "client", "tags": ["tag:ci"]}}
        joined = self.tailscale_outputs(settings, "false", require_pin="false", job_pin=None)
        self.assertEqual(joined["oauth-client-id"], "client")
        for job_pin in [None, "", "b" * 40]:
            with self.subTest(job_pin=job_pin), self.assertRaises(Rejected):
                self.tailscale_outputs(settings, "false", job_pin=job_pin)
        # Only the exact opt-out lifts the requirement.
        for require_pin in ["", "False", "0"]:
            with self.subTest(require_pin=require_pin), self.assertRaises(Rejected):
                self.tailscale_outputs(settings, "false", require_pin=require_pin, job_pin=None)

    def test_exit_request_requires_tenant_and_exit_node(self):
        for settings in [{}, {"tailscale": {"oauth_client_id": "client", "tags": ["tag:ci"]}}]:
            with self.subTest(settings=settings), self.assertRaisesRegex(Rejected, "must be configured"):
                self.tailscale_outputs(settings, "true")

    def test_preparation_without_exit_request_still_requires_tenant_settings(self):
        with self.assertRaisesRegex(Rejected, "tailscale must be configured"):
            self.tailscale_outputs({}, "false")
