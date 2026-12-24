from importlib import import_module
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from infra_workflow.config import parse_settings
from infra_workflow.contracts import Rejected

prepare = import_module("jobs.github-provider.scripts.prepare")


class PrepareTests(unittest.TestCase):
    def test_only_ordinary_consumers_request_the_github_provider_app(self):
        with tempfile.TemporaryDirectory() as area:
            lock = Path(area) / "infra/.terraform.lock.hcl"
            lock.parent.mkdir()
            lock.write_text('provider "registry.opentofu.org/integrations/github" {}')
            for repo, needed in [("Owner/State", "false"), ("owner/project", "true")]:
                with (
                    self.subTest(repo=repo),
                    patch.dict(os.environ, INFRA_CONSUMER=area, GITHUB_REPOSITORY=repo),
                    patch.object(prepare.runtime, "bootstrap") as bootstrap,
                    patch.object(prepare, "_multiline_output"),
                    patch.object(prepare, "output") as output,
                ):
                    bootstrap.return_value.state_repository = "owner/state"
                    prepare.prepare_state()
                    output.assert_any_call("needs-provider", needed)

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
                patch.object(prepare.runtime, "bootstrap"),
                patch.object(prepare, "GitState") as store,
                patch.object(prepare, "load_config") as load,
            ):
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

    def provider_outputs(self, permissions, access):
        pem = "-----BEGIN PRIVATE KEY-----\n" + ("A" * 64) + "\n-----END PRIVATE KEY-----"
        with tempfile.TemporaryDirectory() as area:
            outputs = Path(area) / "outputs"
            pin = "a" * 40
            env = {
                "RUNNER_TEMP": area,
                "GITHUB_OUTPUT": str(outputs),
                "INFRA_CONFIG_COMMIT": pin,
                "GITHUB_REPOSITORY_ID": "1",
                "GITHUB_REPOSITORY": "tenant/repo",
                "INFRA_STATE_TOKEN": "token",
            }
            if access is not None:
                env["INFRA_PROVIDER_ACCESS"] = access
            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(prepare.runtime, "bootstrap") as bootstrap,
                patch.object(prepare, "GitState"),
                patch.object(prepare, "load_config") as load,
                patch.object(prepare.sops, "binary", return_value=Path(area) / "sops"),
                patch.object(prepare, "_multiline_output") as multiline,
            ):
                bootstrap.return_value.state_repository = "tenant/infra-state"
                bootstrap.return_value.state_age_key = "AGE-SECRET-KEY-1EXAMPLE"
                load.return_value.files = {"github-provider.sops.json": b"encrypted"}
                load.return_value.github_provider_permissions = permissions
                load.return_value.decrypt_json.return_value = {"client_id": "Iv23liExample", "private_key": pem}
                prepare.prepare_provider()
                multiline.assert_called_once_with("private-key", pem)
            return dict(line.split("=", 1) for line in outputs.read_text().splitlines())

    def test_provider_optional_pages_permission_respects_config_and_access(self):
        for permissions, access, expected_pages in [
            ((), "read", ""),
            ((), "write", ""),
            (("pages",), "read", "read"),
            (("pages",), "write", "write"),
        ]:
            with self.subTest(permissions=permissions, access=access):
                self.assertEqual(
                    self.provider_outputs(permissions, access),
                    {"client-id": "Iv23liExample", "permission-pages": expected_pages},
                )

    def test_provider_rejects_missing_or_invalid_access(self):
        for access in [None, "", "admin", "READ", "write\n"]:
            with self.subTest(access=access), self.assertRaisesRegex(Rejected, "invalid provider access"):
                self.provider_outputs(("pages",), access)
