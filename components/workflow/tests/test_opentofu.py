"""Exercise OpenTofu itself: encrypted saved plan, no-op, stale-plan refusal, removal."""

from contextlib import redirect_stdout
import base64
import hashlib
import hmac
from io import StringIO
from itertools import product
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
import sys
import subprocess
from unittest.mock import patch

from infra_workflow.contracts import Rejected
from infra_workflow.opentofu import (
    OpenTofu,
    ToolFailure,
    command,
    plan_encryption,
    process_environment,
    run_plan_key,
    reviewable_changes,
)
from infra_workflow.source import tenants


PLAN_KEY = base64.b64encode(bytes(range(32))).decode()


class PlanEncryptionTests(unittest.TestCase):
    def test_only_an_explicit_256_bit_base64_key_configures_plan_encryption(self):
        configuration = plan_encryption(PLAN_KEY)
        for expected in [
            'key_provider "pbkdf2" "saved_plans"',
            'passphrase = "' + PLAN_KEY + '"',
            "iterations = 200000",
            'method "aes_gcm" "saved_plans"',
            "enforced = true",
        ]:
            self.assertIn(expected, configuration)
        self.assertNotIn("state {", configuration)
        for key in [
            None,
            "",
            base64.b64encode(b"x" * 31).decode(),
            base64.b64encode(b"x" * 33).decode(),
            "!" * 44,
            PLAN_KEY[:-1] + '"',
        ]:
            with self.subTest(key=key), self.assertRaises(Rejected):
                plan_encryption(key)
        with tempfile.TemporaryDirectory() as area, self.assertRaises(Rejected):
            OpenTofu(area, Path(area) / "private", {"TF_ENCRYPTION": "ambient"})

    def test_run_passphrase_is_hkdf_of_the_key_bound_to_repository_run_and_source(self):
        identity = ("123", "7", "a" * 40, "default")
        passphrase = run_plan_key(PLAN_KEY, *identity)
        # RFC 5869 HKDF-SHA256 with a zero salt and one output block.
        pseudorandom = hmac.new(b"\0" * 32, bytes(range(32)), hashlib.sha256).digest()
        info = ("infra-workflows saved plan\n123\n7\n" + "a" * 40 + "\ndefault").encode()
        self.assertEqual(
            passphrase, base64.b64encode(hmac.new(pseudorandom, info + b"\x01", hashlib.sha256).digest()).decode()
        )
        self.assertEqual(run_plan_key(PLAN_KEY, *identity), passphrase)
        self.assertNotEqual(passphrase, PLAN_KEY)
        plan_encryption(passphrase)
        others = {
            run_plan_key(PLAN_KEY, "124", "7", "a" * 40, "default"),
            run_plan_key(PLAN_KEY, "123", "8", "a" * 40, "default"),
            run_plan_key(PLAN_KEY, "123", "7", "b" * 40, "default"),
            run_plan_key(PLAN_KEY, "123", "7", "a" * 40, "other"),
            run_plan_key(base64.b64encode(b"o" * 32).decode(), *identity),
        }
        self.assertEqual(len(others), 5)
        self.assertNotIn(passphrase, others)
        for key, values in [
            ("not-a-key", identity),
            (PLAN_KEY, ("123", "", "a" * 40, "default")),
            (PLAN_KEY, ("123", "7\n8", "a" * 40, "default")),
            (PLAN_KEY, (None, "7", "a" * 40, "default")),
        ]:
            with self.subTest(key=key, values=values), self.assertRaises(Rejected):
                run_plan_key(key, *values)


@unittest.skipUnless(shutil.which("tofu"), "OpenTofu 1.12.5 is required")
class SavedPlanTests(unittest.TestCase):
    def test_encrypted_saved_plan_round_trips_only_with_the_key(self):
        with tempfile.TemporaryDirectory(prefix="infra-encryption-test-") as area:
            base = Path(area)
            module = base / "source"
            module.mkdir()
            (module / "main.tf").write_text(
                'variable "key" {\n default = "private-fixture"\n sensitive = true\n}\n'
                'resource "terraform_data" "proof" { input = var.key }\n'
            )
            env = process_environment(os.environ)
            planner = OpenTofu(module, base / "planner", env, plan_key=PLAN_KEY)
            planner.initialize()
            preview = planner.preview()
            saved = planner.plan.read_bytes()
            self.assertEqual(preview["status"], "changes")
            # OpenTofu writes ciphertext: no plan archive, no plaintext value.
            self.assertTrue(saved.startswith(b'{"meta":'))
            self.assertNotIn(b"private-fixture", saved)
            self.assertNotIn(b"PK\x03\x04", saved)
            # A fresh executor without the key, or with another key, cannot read it.
            for name, key in [("unkeyed", None), ("other", base64.b64encode(b"o" * 32).decode())]:
                other = OpenTofu(module, base / name, env, plan_key=key)
                other.initialize()
                other.plan.write_bytes(saved)
                with self.subTest(executor=name), self.assertRaises(ToolFailure):
                    other.apply()
                self.assertEqual(other.resources(), [])
            # A fresh executor with the key from the environment applies the saved plan.
            executor = OpenTofu(module, base / "executor", env, plan_key=PLAN_KEY)
            executor.initialize()
            executor.plan.write_bytes(saved)
            executor.apply()
            self.assertEqual([r["address"] for r in executor.resources()], ["terraform_data.proof"])

    def test_only_commands_that_use_the_saved_plan_receive_its_key(self):
        with tempfile.TemporaryDirectory() as area, patch("infra_workflow.opentofu.command") as run:
            tool = OpenTofu(area, Path(area) / "private", {}, plan_key=PLAN_KEY)
            state = str(Path(area) / "terraform.tfstate")
            for args, keyed in [
                (("plan", "-out=" + str(tool.plan)), True),
                (("show", "-json", str(tool.plan)), True),
                (("apply", str(tool.plan)), True),
                (("init",), False),
                (("validate",), False),
                (("show", "-json"), False),
                (("show", "-json", state), False),
                (("output", "-json"), False),
            ]:
                with self.subTest(args=args):
                    tool.run(*args)
                    self.assertEqual(run.call_args.args[2].get("TF_ENCRYPTION") == plan_encryption(PLAN_KEY), keyed)
                    self.assertEqual("TF_ENCRYPTION" in run.call_args.args[2], keyed)

    def test_stale_plan_is_refused_by_opentofu(self):
        with tempfile.TemporaryDirectory(prefix="infra-stale-test-") as area:
            base = Path(area)
            module = base / "source"
            module.mkdir()
            (module / "main.tf").write_text(
                'variable "revision" { type = string }\nresource "terraform_data" "proof" { input = var.revision }\n'
            )
            env = {k: v for k, v in os.environ.items() if not k.startswith("TF_")}
            first, second = [OpenTofu(module, base / name, env, plan_key=PLAN_KEY) for name in ["first", "second"]]
            for adapter, revision in [(first, "one"), (second, "two")]:
                adapter.set_inputs({"revision": revision})
                adapter.initialize()
            first.preview()
            second.preview()
            # State changes after the first plan; OpenTofu refuses its stale plan.
            second.apply()
            with self.assertRaises(ToolFailure):
                first.apply()
            self.assertEqual(len(second.resources()), 1)

    def test_native_import_is_visible_and_never_classified_as_noop(self):
        with tempfile.TemporaryDirectory() as area:
            root = Path(area)
            module = root / "source"
            module.mkdir()
            (module / "main.tf").write_text(
                'resource "terraform_data" "adopted" { input = "new" }\n'
                'import {\n to = terraform_data.adopted\n id = "existing-resource"\n}\n'
            )
            tool = OpenTofu(module, root / "private", process_environment(os.environ))
            tool.initialize()
            preview = tool.preview()
            self.assertEqual(preview["status"], "changes")
            self.assertIn("importing", preview["effects"]["resources"][0])
            self.assertTrue(any("adopts" in line for line in preview["limitations"]))
            self.assertNotIn("existing-resource", str(preview["effects"]["resources"][0]["importing"]))

    def test_move_only_native_plan_is_reviewed_as_state_change(self):
        with tempfile.TemporaryDirectory() as area:
            root = Path(area)
            module = root / "source"
            module.mkdir()
            source = module / "main.tf"
            source.write_text('resource "terraform_data" "old" { input = "same" }')
            tool = OpenTofu(module, root / "private", process_environment(os.environ))
            tool.initialize()
            tool.preview()
            tool.apply()
            source.write_text(
                'resource "terraform_data" "new" { input = "same" }\n'
                "moved {\n from = terraform_data.old\n to = terraform_data.new\n}\n"
            )
            preview = tool.preview()
            self.assertEqual(preview["status"], "changes")
            move = preview["effects"]["resources"][0]
            self.assertEqual(move["previous_address"], "terraform_data.old")
            self.assertEqual(move["actions"], ["no-op"])
            tool.apply()
            self.assertEqual(tool.resources()[0]["address"], "terraform_data.new")

    def test_real_saved_plan_lifecycle(self):
        with tempfile.TemporaryDirectory(prefix="infra-tofu-test-") as area:
            base = Path(area)
            module = base / "source"
            module.mkdir()
            source = module / "main.tf"

            def module_source(value):
                return (
                    'resource "terraform_data" "proof" { input = "' + value + '" }\n'
                    'output "resource_id" { value = terraform_data.proof.id }\n'
                )

            source.write_text(
                module_source("v1") + 'variable "key" {\n default = "private-fixture"\n sensitive = true\n}\n'
                'resource "terraform_data" "credential" { input = var.key }\n'
                'output "private_value" {\n value = var.key\n sensitive = true\n}\n'
            )
            adapter = OpenTofu(
                module, base / "private", {k: v for k, v in os.environ.items() if not k.startswith("TF_")}
            )
            adapter.initialize()
            # A credential in state and a sensitive output pass; the review effects redact them.
            preview = adapter.preview()
            self.assertEqual(preview["status"], "changes")
            self.assertEqual(preview["effects"]["outputs"]["private_value"]["after"], {"redacted": True})
            self.assertNotIn("private-fixture", json.dumps(preview))
            source.write_text(module_source("v1"))
            preview = adapter.preview()
            self.assertEqual(preview["status"], "changes")
            self.assertTrue(preview["limitations"])
            saved = adapter.plan.read_bytes()
            adapter.plan.write_bytes(saved[:-32])
            with self.assertRaises(ToolFailure):
                adapter.apply()
            adapter.plan.write_bytes(saved)
            adapter.apply()
            self.assertEqual(len(adapter.resources()), 1)
            self.assertEqual(set(adapter.outputs()), {"resource_id"})
            self.assertTrue(adapter.outputs()["resource_id"])
            source.write_text("invalid HCL !")
            with self.assertRaises(ToolFailure):
                adapter.preview()
            source.write_text(module_source("v1"))
            with self.assertRaisesRegex(Rejected, "requires a saved plan"):
                adapter.apply()
            preview = adapter.preview()
            self.assertEqual(preview["status"], "no_changes")
            self.assertEqual(preview["limitations"], [])
            adapter.apply()
            source.write_text(module_source("v2"))
            self.assertEqual(adapter.preview()["status"], "changes")
            adapter.apply()
            source.write_text("")
            self.assertEqual(adapter.preview()["status"], "changes")
            adapter.apply()
            self.assertEqual(adapter.resources(), [])


class SensitiveValueTests(unittest.TestCase):
    def test_credentials_in_plan_state_and_outputs_pass_and_are_redacted(self):
        secret, token, old = "tunnel-secret-value", "tunnel-token-value", "prior-token-value"
        tunnel = "cloudflare_zero_trust_tunnel_cloudflared.tunnel"
        reader = "data.cloudflare_zero_trust_tunnel_cloudflared_token.tunnel"
        plan = {
            "format_version": "1.2",
            "errored": False,
            "planned_values": {},
            "resource_changes": [
                {
                    "address": "random_bytes.tunnel_secret",
                    "mode": "managed",
                    "type": "random_bytes",
                    "change": {
                        "actions": ["create"],
                        "after": {"length": 32, "base64": None},
                        "after_sensitive": {"base64": True},
                        "after_unknown": {"base64": True},
                    },
                },
                {
                    "address": tunnel,
                    "mode": "managed",
                    "type": "cloudflare_zero_trust_tunnel_cloudflared",
                    "change": {
                        "actions": ["update"],
                        "before": {"name": "app", "tunnel_secret": old},
                        "after": {"name": "app", "tunnel_secret": secret},
                        "before_sensitive": {"tunnel_secret": True},
                        "after_sensitive": {"tunnel_secret": True},
                        "after_unknown": {},
                    },
                },
                {
                    "address": reader,
                    "mode": "data",
                    "type": "cloudflare_zero_trust_tunnel_cloudflared_token",
                    "change": {
                        "actions": ["read"],
                        "after": {"tunnel_id": "t", "token": token},
                        "after_sensitive": {"token": True},
                        "after_unknown": {},
                    },
                },
                {
                    "address": "random_password.signing",
                    "mode": "managed",
                    "type": "random_password",
                    "change": {
                        "actions": ["create"],
                        "after": {"length": 32, "result": None},
                        "after_sensitive": {"result": True},
                        "after_unknown": {"result": True},
                    },
                },
                {
                    "address": "azuread_application_password.sso",
                    "mode": "managed",
                    "type": "azuread_application_password",
                    "change": {
                        "actions": ["create"],
                        "after": {"display_name": "sso", "value": None},
                        "after_sensitive": {"value": True},
                        "after_unknown": {"value": True},
                    },
                },
            ],
            "output_changes": {
                "tunnel_token": {"actions": ["create"], "after": token, "after_sensitive": True, "after_unknown": False}
            },
            "prior_state": {
                "values": {
                    "root_module": {
                        "resources": [
                            {
                                "address": reader,
                                "mode": "data",
                                "type": "cloudflare_zero_trust_tunnel_cloudflared_token",
                                "values": {"token": old},
                                "sensitive_values": {"token": True},
                            }
                        ]
                    }
                }
            },
            "configuration": {
                "root_module": {
                    "resources": [
                        {"address": reader, "mode": "data", "type": "cloudflare_zero_trust_tunnel_cloudflared_token"},
                        {
                            "address": "azuread_application_password.sso",
                            "mode": "managed",
                            "type": "azuread_application_password",
                        },
                    ],
                    "outputs": {
                        "tunnel_token": {"sensitive": True, "expression": {"references": [reader + ".token", reader]}}
                    },
                }
            },
        }
        with tempfile.TemporaryDirectory() as area:
            (Path(area) / "main.tf").write_text('output "id" { value = nonsensitive(random_bytes.tunnel_secret.id) }\n')
            tool = OpenTofu(Path(area), Path(area) / "scratch", {})
            outputs = {
                "plan": subprocess.CompletedProcess([], 2, b"", b""),
                "show": subprocess.CompletedProcess([], 0, json.dumps(plan), b""),
            }

            def run(*args, **_):
                if args[0] == "plan":
                    tool.plan.write_bytes(b"saved plan")
                return outputs[args[0]]

            with patch.object(tool, "run", side_effect=run):
                preview = tool.preview()
        self.assertEqual(preview["status"], "changes")
        effects = {item["address"]: item for item in preview["effects"]["resources"]}
        self.assertEqual(len(effects), 5)
        self.assertEqual(effects[tunnel]["after"], {"name": "app", "tunnel_secret": {"redacted": True}})
        self.assertEqual(effects[tunnel]["before"]["tunnel_secret"], {"redacted": True})
        self.assertEqual(effects[reader]["after"]["token"], {"redacted": True})
        self.assertEqual(preview["effects"]["outputs"]["tunnel_token"]["after"], {"redacted": True})
        text = json.dumps(preview)
        for value in [secret, token, old]:
            self.assertNotIn(value, text)


class EffectReviewTests(unittest.TestCase):
    def test_native_failure_builds_only_safe_diagnostic_metadata(self):
        secret = "private-diagnostic-canary"
        cases = [
            (
                f'Post "https://service.invalid/{secret}": failed to fetch ID token: '
                f"github oidc token endpoint returned 403 Forbidden: {secret}",
                "oidc_request",
                403,
            ),
            (f"token exchange failed with status 401: note: failed to fetch ID token: {secret}", "token_exchange", 401),
            (f"{secret} (422)", "provider_api", 422),
            (f"Error creating tailnet key: {secret} (400)", "provider_api", 400),
            (f"Error creating tailnet key: token exchange failed with status 401: {secret}", "token_exchange", 401),
            (f"failed to fetch ID token: {secret}", "oidc_request", None),
            (f"token exchange failed with status 999: {secret}", "token_exchange", None),
            (secret, "opentofu", None),
        ]
        for (detail, stage, status), summary in product(
            cases, ["Failed to create federated identity", "Failed to create key"]
        ):
            with self.subTest(detail=detail, summary=summary):
                diagnostic = {
                    "severity": "error",
                    "summary": summary,
                    "detail": detail,
                    "address": secret,
                    "snippet": {"code": secret},
                }
                stdout = b"not json\n" + json.dumps({"type": "diagnostic", "diagnostic": diagnostic}).encode()
                result = subprocess.CompletedProcess([], 1, stdout, secret.encode())
                with (
                    patch("infra_workflow.opentofu.subprocess.run", return_value=result),
                    self.assertRaisesRegex(ToolFailure, "Error: " + summary) as failure,
                ):
                    command(["tofu", "apply", "-json"], secret, {"PROVIDER_SECRET": secret})
                expected = {"stage": stage, "exit_code": 1}
                if status:
                    expected["http_status"] = status
                self.assertEqual(failure.exception.diagnostic, expected)

    def test_failure_detail_is_reported_without_known_secrets(self):
        secret, snippet, region = "provider-secret-canary", "snippet-canary", "eu-west-region"
        long = "x" * 480
        errors = [
            {
                "severity": "error",
                "summary": "Failed to create key",
                "address": "tailscale_tailnet_key.cluster",
                "detail": f"Error creating tailnet key: requested tags [tag:a] are invalid in {region} "
                f"(token {secret}, body {json.dumps(json.dumps(secret))}) (400)",
                "snippet": {"code": snippet},
            },
            {"severity": "error", "summary": "Invalid value", "detail": long + secret},
        ]
        stdout = b"\n".join(json.dumps({"type": "diagnostic", "diagnostic": error}).encode() for error in errors)
        result = subprocess.CompletedProcess([], 1, stdout, f"Error: leaked {secret}".encode())
        with (
            patch("infra_workflow.opentofu.subprocess.run", return_value=result),
            self.assertRaises(ToolFailure) as failure,
        ):
            command(["tofu", "apply", "-json"], ".", {"PROVIDER_SECRET": secret, "TF_VAR_region": region})
        message, detail = str(failure.exception), failure.exception.detail or ""
        for text in [message, detail]:
            self.assertIn(
                "Error: Failed to create key: tailscale_tailnet_key.cluster: Error creating tailnet key: "
                "requested tags [tag:a] are invalid in [redacted] (token [redacted]",
                text,
            )
            for leaked in [secret, secret[:8], snippet, region]:
                self.assertNotIn(leaked, text)
        self.assertEqual(failure.exception.diagnostic, {"stage": "provider_api", "exit_code": 1, "http_status": 400})
        self.assertLessEqual(len(detail), 1000)

    def test_failure_detail_keeps_the_github_owner(self):
        error = {
            "severity": "error",
            "summary": "POST failed",
            "detail": "POST https://api.github.com/repos/detail-owner/repo/keys with detail-token: 422",
        }
        result = subprocess.CompletedProcess(
            [], 1, json.dumps({"type": "diagnostic", "diagnostic": error}).encode(), b""
        )
        with (
            patch("infra_workflow.opentofu.subprocess.run", return_value=result),
            self.assertRaises(ToolFailure) as failure,
        ):
            command(["tofu", "apply", "-json"], ".", {"GITHUB_OWNER": "detail-owner", "GITHUB_TOKEN": "detail-token"})
        self.assertIn("repos/detail-owner/repo/keys with [redacted]", failure.exception.detail or "")

    def test_masking_registers_secrets_but_not_identifiers(self):
        from infra_workflow import redaction

        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}), redirect_stdout(StringIO()) as log:
            redaction.protect_tree(
                {"azure": {"env": {"ARM_TENANT_ID": "tenant-identifier", "ARM_CLIENT_SECRET": "file-secret-value"}}}
            )
            redaction.protect("plan-key-canary\n")
            redaction.protect_credentials({"ARM_TENANT_ID": "tenant-from-login", "ARM_CLIENT_SECRET": "login-secret"})
        masks = {line.removeprefix("::add-mask::") for line in log.getvalue().splitlines()}
        self.assertTrue({"plan-key-canary", "login-secret", "file-secret-value"} <= masks)
        self.assertFalse({"tenant-identifier", "tenant-from-login"} & masks)
        self.assertFalse(any("\n" in mask or "tenant" in mask for mask in masks))
        redaction.protect_credentials({"GITHUB_OWNER": "public-owner", "GITHUB_TOKEN": "owner-token"})
        text = redaction.redacted("tenant-identifier file-secret-value tenant-from-login plan-key-canary")
        self.assertEqual(text, " ".join(["[redacted]"] * 4))
        self.assertEqual(redaction.redacted("repos/public-owner/x owner-token"), "repos/public-owner/x [redacted]")

    def test_a_tool_shares_no_standard_input_with_another(self):
        shown = command(["readlink", "/proc/self/fd/0"], "/", {"PATH": os.environ["PATH"]}).stdout
        self.assertEqual(shown, b"/dev/null\n")

    def test_secret_diagnostics_and_unrelated_environment_are_not_reported(self):
        sentinel = "private-test-diagnostic"
        env = process_environment(dict(PATH=os.environ["PATH"], PROVIDER_SECRET=sentinel))
        self.assertNotIn("PROVIDER_SECRET", env)
        with tempfile.TemporaryDirectory() as area:
            with self.assertRaises(ToolFailure) as failure:
                command(
                    [sys.executable, "-c", "import sys; sys.stderr.write('private-test-diagnostic'); sys.exit(1)"],
                    area,
                    env,
                )
        self.assertNotIn(sentinel, str(failure.exception))

    def test_import_adoption_is_explicit_without_disclosing_identifier(self):
        change = {
            "address": "example.adopted",
            "previous_address": "example.old",
            "change": {"actions": ["update"], "importing": {"id": "private-existing-identifier"}},
        }
        effect = reviewable_changes({"resource_changes": [change]})["resources"][0]
        self.assertEqual(effect["importing"], {"id": {"redacted": True}})
        self.assertEqual(effect["previous_address"], "example.old")
        self.assertNotIn("private-existing-identifier", str(effect))

    def test_empty_sensitive_attributes_are_shown_empty_and_held_ones_redacted(self):
        # An imported identity provider whose client secret is set outside OpenTofu: the
        # secret is empty in plan and state, so the review must not see a credential.
        change = {
            "address": "cloudflare_zero_trust_access_identity_provider.sso",
            "mode": "managed",
            "type": "cloudflare_zero_trust_access_identity_provider",
            "change": {
                "actions": ["no-op"],
                "importing": {"id": "accounts/a/b"},
                "before": {"config": {"client_id": "app", "client_secret": None}, "scim_config": {"secret": ""}},
                "after": {"config": {"client_id": "app", "client_secret": None}, "scim_config": {"secret": "held"}},
                "before_sensitive": {"config": {"client_secret": True}, "scim_config": {"secret": True}},
                "after_sensitive": {"config": {"client_secret": True}, "scim_config": {"secret": True}},
            },
        }
        effect = reviewable_changes({"resource_changes": [change]})["resources"][0]
        self.assertEqual(
            effect["before"], {"config": {"client_id": "app", "client_secret": None}, "scim_config": {"secret": ""}}
        )
        self.assertEqual(effect["after"]["config"]["client_secret"], None)
        self.assertEqual(effect["after"]["scim_config"]["secret"], {"redacted": True})
        self.assertNotIn("held", str(effect))

    def test_values_unknowns_replacements_and_sensitive_values(self):
        change = {
            "address": "resource.proof",
            "type": "resource",
            "mode": "managed",
            "change": {
                "actions": ["delete", "create"],
                "before": {"public": False, "secret": "old-secret"},
                "after": {"public": True, "secret": "new-secret", "nested": ["token"]},
                "before_sensitive": {"secret": True},
                "after_sensitive": {"secret": True, "nested": [True]},
                "after_unknown": {"id": True},
                "replace_paths": [["public"]],
            },
        }
        effects = reviewable_changes(
            {
                "resource_changes": [change],
                "resource_drift": [change],
                "output_changes": {
                    "secret": {"actions": ["create"], "after": "output-secret", "after_sensitive": True}
                },
            }
        )
        text = str(effects)
        for value in ["old-secret", "new-secret", "token", "output-secret"]:
            self.assertNotIn(value, text)
        self.assertTrue(effects["resources"][0]["after"]["public"])
        self.assertEqual(effects["resources"][0]["after_unknown"], {"id": True})
        self.assertEqual(effects["resources"][0]["replace_paths"], [["public"]])
        self.assertEqual(len(effects["drift"]), 1)


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(shutil.which("tofu"), "OpenTofu required")
class NativeDesiredStateTests(unittest.TestCase):
    def test_native_tfvars_update_and_removal_need_no_workflow_operation(self):
        with tempfile.TemporaryDirectory() as area:
            root = Path(area)
            module = root / "infra"
            module.mkdir()
            source = module / "main.tf"
            variables = 'variable "revision" { type = string }\n'
            source.write_text(variables + 'resource "terraform_data" "proof" { input = var.revision }\n')
            tfvars = module / "proof.auto.tfvars"
            tfvars.write_text('revision = "one"\n')
            for index, revision, remove, expected in [
                (1, "one", False, "changes"),
                (2, "two", False, "changes"),
                (3, "two", False, "no_changes"),
                (4, "two", True, "changes"),
            ]:
                tfvars.write_text('revision = "' + revision + '"\n')
                if remove:
                    source.write_text(variables)
                tool = OpenTofu(module, root / str(index), process_environment(os.environ))
                tool.initialize()
                tool.set_inputs({})
                preview = tool.preview()
                self.assertEqual(preview["status"], expected)
                if remove:
                    self.assertEqual(preview["effects"]["resources"][0]["actions"], ["delete"])
                tool.apply()
            self.assertEqual(tool.resources(), [])


ALIASED = """
terraform {
  required_providers { terraform = { source = "terraform.io/builtin/terraform" } }
}
variable "cloudflare_api_token_777" {
  type      = string
  ephemeral = true
  sensitive = true
}
provider "terraform" { alias = "partner" }
provider "terraform" {
  alias    = "many"
  for_each = toset(["a", "b"])
}
"""
RESOURCES = """
resource "terraform_data" "own" {}
resource "terraform_data" "theirs" {
  provider = terraform.partner
  count    = 1
  provisioner "local-exec" {
    command     = "printf %s \\"$TOKEN\\" > used"
    environment = { TOKEN = var.cloudflare_api_token_777 }
  }
}
resource "terraform_data" "each" {
  for_each = toset(["a", "b"])
  provider = terraform.many[each.key]
}
module "child" {
  source    = "./child"
  for_each  = toset(["x.y[0]"])
  providers = { terraform = terraform.partner }
}
"""
CHILD = ALIASED.split("variable")[0] + 'resource "terraform_data" "x" {}\n'


@unittest.skipUnless(shutil.which("tofu"), "OpenTofu required")
class TenantAliasTests(unittest.TestCase):
    """One root with a provider alias per tenant, each fed by an ephemeral variable."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.module = self.root / "infra"
        (self.module / "child").mkdir(parents=True)
        (self.module / "child/main.tf").write_text(CHILD)
        (self.module / "main.tf").write_text(ALIASED + RESOURCES)

    def tool(self, job, token):
        tool = OpenTofu(self.module, self.root / job, process_environment(os.environ), plan_key=PLAN_KEY)
        tool.initialize()
        tool.set_ephemeral_inputs({"cloudflare_api_token_777": token})
        return tool

    def test_a_removed_instance_is_shown_with_the_provider_opentofu_uses_for_it(self):
        recorded = 'provider["terraform.io/builtin/terraform"].many["a"]'
        instances = [{"index_key": "a", "provider": recorded}]
        instances.append({"index_key": "a", "deposed": "0a1b2c3d", "provider": recorded.replace('"a"', '"old"')})
        place = {"mode": "managed", "type": "terraform_data", "name": "each"}
        state = {"resources": [place | {"instances": instances}]}
        for alias, deposed, actions, expected in [
            ("many", {}, ["delete"], recorded),
            ("many", {"deposed": "0a1b2c3d"}, ["delete"], recorded.replace('"a"', '"old"')),
            # The block now names another configuration, which OpenTofu then takes.
            ("partner", {}, ["delete"], "terraform.partner"),
            ("many", {}, ["update"], "terraform.many"),
        ]:
            block = place | {"provider_config_key": "terraform." + alias}
            change = place | deposed | {"address": "x", "index": "a", "change": {"actions": actions}}
            plan = {"resource_changes": [change], "configuration": {"root_module": {"resources": [block]}}}
            with self.subTest(alias=alias, deposed=deposed, actions=actions):
                self.assertEqual(reviewable_changes(plan, state)["resources"][0]["provider_config_key"], expected)

    def test_a_removed_instance_of_a_modules_own_provider_keeps_its_instance(self):
        header = CHILD.split("resource")[0]
        child = (
            header
            + """
        provider "terraform" {
          alias    = "many"
          for_each = toset(["a", "x\\"].y[0]"])
        }
        resource "terraform_data" "each" {
          for_each = toset(%s)
          provider = terraform.many[each.key]
        }
        """
        )
        (self.module / "main.tf").write_text(ALIASED + 'module "child" { source = "./child" }\n')
        for index, instances in enumerate(['["a", "x\\"].y[0]"]', '["a"]']):
            (self.module / "child/main.tf").write_text(child % instances)
            tool = self.tool(str(index), "token-of-tenant-777")
            effects = tool.preview()["effects"]["resources"]
            tool.apply()
        found = {effect["provider_config_key"]: effect["actions"] for effect in effects}
        removed = r'module.child.provider["terraform.io/builtin/terraform"].many["x\"].y[0]"]'
        self.assertEqual(found, {"module.child:terraform.many": ["no-op"], removed: ["delete"]})

    def test_a_plan_is_refused_when_opentofu_reads_the_variable_as_one_it_may_keep(self):
        # OpenTofu ends a heredoc at a marker with a space after it; the parser of the earlier check reads on.
        hidden = 'variable "cloudflare_api_token_777" {\n  ephemeral = false\n}\n'
        override = f"locals {{\n  a = <<E\nE \n}}\n{hidden}locals {{\n  b = <<E\nE\n}}\n"
        main = ALIASED + 'locals {\n  a = ""\n  b = ""\n}\nresource "terraform_data" "own" {}\n'
        (self.module / "main.tf").write_text(main)
        (self.module / "x_override.tf").write_text(override)
        self.assertEqual(tenants(self.module, "cloudflare_api_token_"), ["777"])
        tool = self.tool("plan", "token-of-tenant-777")
        with self.assertRaisesRegex(Rejected, "must be ephemeral and sensitive"):
            tool.preview()
        self.assertFalse(tool.plan.exists())

    def test_a_review_sees_the_alias_of_each_change_also_of_a_removed_block(self):
        recorded = 'provider["terraform.io/builtin/terraform"]'
        planned = {
            "terraform_data.own": "terraform",
            "terraform_data.theirs[0]": "terraform.partner",
            'terraform_data.each["a"]': "terraform.many",
            'terraform_data.each["b"]': "terraform.many",
            'module.child["x.y[0]"].terraform_data.x': "terraform.partner",
        }
        removed = {
            "terraform_data.own": recorded,
            "terraform_data.theirs[0]": recorded + ".partner",
            'terraform_data.each["a"]': recorded + '.many["a"]',
            'terraform_data.each["b"]': recorded + '.many["b"]',
            'module.child["x.y[0]"].terraform_data.x': recorded + ".partner",
        }
        # One instance of a block goes, and only the state still says which provider instance it used.
        one = RESOURCES.replace('for_each = toset(["a", "b"])\n  provider', 'for_each = toset(["b"])\n  provider')
        fewer = planned | {'terraform_data.each["a"]': removed['terraform_data.each["a"]']}
        steps = [(RESOURCES, planned), (one, fewer), ("", removed)]
        del removed['terraform_data.each["a"]']
        for index, (resources, expected) in enumerate(steps):
            (self.module / "main.tf").write_text(ALIASED + resources)
            tool = self.tool(str(index), "token-of-tenant-777")
            effects = tool.preview()["effects"]["resources"]
            self.assertEqual({effect["address"]: effect["provider_config_key"] for effect in effects}, expected)
            tool.apply()
        # Neither source nor state knows it: said, not left out.
        change = {"address": "a.b", "mode": "managed", "type": "a", "name": "b", "change": {"actions": ["delete"]}}
        self.assertIsNone(reviewable_changes({"resource_changes": [change]})["resources"][0]["provider_config_key"])

    def test_apply_runs_the_saved_plan_with_its_own_jobs_token_and_neither_is_kept(self):
        planner = self.tool("plan", "token-of-the-preview")
        review = json.dumps(planner.preview())
        described = planner.run("show", "-json", str(planner.plan)).stdout.decode()
        executor = self.tool("apply", "token-of-the-apply")
        executor.plan.write_bytes(planner.plan.read_bytes())
        executor.apply()
        self.assertEqual((self.module / "used").read_text(), "token-of-the-apply")
        kept = [review, described, executor.state_file.read_text(), json.dumps(executor.resources())]
        for token in ("token-of-the-preview", "token-of-the-apply"):
            self.assertFalse([text for text in kept if token in text])
