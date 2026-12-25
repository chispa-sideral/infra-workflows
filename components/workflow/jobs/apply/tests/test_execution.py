"""Plan, approve and apply in fresh local workspaces against Git state."""

from importlib import import_module
from io import BytesIO
from dataclasses import replace
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from infra_workflow import execution, redaction, runtime, sops, state_codec
from infra_workflow.config import TenantConfig
from infra_workflow.contracts import Rejected, encoded, sha256
from infra_workflow.git_state import GitState
from infra_workflow.opentofu import ToolFailure, command, plan_encryption

apply = import_module("jobs.apply.scripts.apply")


def git(root, *args, data=None):
    return (
        subprocess.check_output(["git", "-C", str(root), *args], input=data, stderr=subprocess.DEVNULL).decode().strip()
    )


def empty_branch(root):
    root.mkdir()
    git(root, "init", "--bare", "--quiet")
    tree = git(root, "mktree", data=b"")
    commit = git(
        root,
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit-tree",
        tree,
        "-m",
        "Initialize state",
    )
    git(root, "update-ref", "refs/heads/state", commit)


def age_keypair():
    raw = subprocess.check_output(["age-keygen"], stderr=subprocess.DEVNULL).decode()
    secret = next(line.strip() for line in raw.splitlines() if line.startswith("AGE-SECRET-KEY-1"))
    recipient = subprocess.check_output(["age-keygen", "-y"], input=secret.encode()).decode().strip()
    return secret, recipient


@unittest.skipUnless(shutil.which("tofu") and shutil.which("age-keygen"), "OpenTofu and age required")
class ExecutionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.remote = self.root / "remote"
        empty_branch(self.remote)
        pairs = [age_keypair() for _ in range(3)]
        self.secrets = [pair[0] for pair in pairs]
        self.recipients = [pair[1] for pair in pairs]
        exe = shutil.which("sops") or sops.binary(self.root)
        self.mock("infra_workflow.execution.sops.binary", return_value=exe)
        self.mock(
            "infra_workflow.execution.GitState",
            side_effect=lambda p, i, r, **_: GitState(
                p, i, r, state_repository="org/infra-state", remote=str(self.remote)
            ),
        )
        # OpenTofu's lowest PBKDF2 cost: these tests run dozens of plans and applies. The product's own
        # settings are exercised by SavedPlanTests in test_opentofu.py.
        self.mock(
            "infra_workflow.opentofu.plan_encryption",
            side_effect=lambda key: plan_encryption(key).replace("{\n", "{\n  iterations = 200000\n", 1),
        )
        self.boot = runtime.Bootstrap(
            state_repository="org/infra-state",
            config_commit="e" * 40,
            config_age_key="config-identity",
            reserved_audiences=("broker-audience",),
            state_age_key=self.secrets[0],
            state_identities=self.secrets[0],
            state_age_recipient=self.recipients[0],
            saved_plans_master=runtime.derive_saved_plans_master(self.secrets[0]),
        )
        self.provider_payloads = {
            "preview": b'{"example/service":{"env":{"SERVICE_TOKEN":"planner"}}}',
            "apply": (
                b'{"example/service":{"oidc":{"SERVICE_CLIENT_ID":"executor","SERVICE_AUDIENCE":"example-audience"}}}'
            ),
        }
        self.config = self.make_config(recovery_recipient=self.recipients[1])
        self.env = {
            "PATH": str(Path(shutil.which("tofu") or "").parent),
            "INFRA_PROJECT_AGE_RECIPIENT": self.recipients[2],
            "INFRA_STATE_TOKEN": "fake-installation-token",
        }
        self.exe = exe
        self.stack = {"id": "default", "directory": "infra"}

    def make_config(self, recovery_recipient=None):
        cfg = TenantConfig(
            state_repository="org/infra-state",
            config_commit="e" * 40,
            allowed_signers=b"",
            workflow_repository="chispa-sideral/infra-workflows",
            recovery_recipient=recovery_recipient,
            reviewer_adapter="claude",
            reviewer_model="",
            files={},
        )
        return cfg

    def mock(self, name, *args, **kwargs):
        mock = patch(name, *args, **kwargs)
        mock.start()
        self.addCleanup(mock.stop)

    def packet(self, hcl, exports=None):
        scope = {"github": {"repository": "org/project"}}
        if exports is not None:
            scope["exports"] = exports
        return {
            "identity": {"repository_id": "123", "operation": "apply", "source_sha": "a" * 40, "run_id": "1"},
            "approved_scope": scope,
            "sources": {"infra/main.tf": hcl},
            "specification": {"stacks": [self.stack]},
        }

    def plan(self, prepared, config=None, scratch_name="planner"):
        cfg = config or self.config
        with patch.object(
            TenantConfig, "provider_payload", side_effect=lambda phase, *_: self.provider_payloads[phase]
        ):
            executor = execution.Executor(
                prepared, self.env, self.root / scratch_name, "preview", bootstrap=self.boot, config=cfg
            )
            native = executor.stack(self.stack)
            plan = native.preview(exports=executor.export_recipients)
        folder = self.root / f"review-{scratch_name}"
        folder.mkdir(exist_ok=True)
        source_sha = prepared["identity"]["source_sha"]
        review = encoded(
            {
                "source_sha": source_sha,
                "state_blob": executor.snapshot.blob,
                "state_commit": executor.snapshot.commit,
                "plan_sha256": plan["plan_sha256"],
            }
        )
        (folder / "plan.tfplan").write_bytes(native.plan.read_bytes())
        (folder / "review.json").write_bytes(review)
        return apply.reviewed_plan(folder, prepared, plan["plan_sha256"], source_sha, sha256(review))

    def test_executor_loads_only_its_phase_login(self):
        prepared = self.packet('resource "terraform_data" "keep" { input = "planned" }')
        prepared["specification"]["providers"] = ["example/service", "example/unknown"]
        oidc = {
            "ACTIONS_ID_TOKEN_REQUEST_URL": "https://run.actions.githubusercontent.com/oidc",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "fixture-oidc-bearer",
        }
        for phase, credentials in [
            ("preview", {"SERVICE_TOKEN": "planner"}),
            ("apply", {"SERVICE_CLIENT_ID": "executor", "SERVICE_AUDIENCE": "example-audience"}),
        ]:
            with self.subTest(phase=phase):
                executor = execution.Executor(
                    prepared, self.env | oidc, self.root / phase, phase, bootstrap=self.boot, config=self.config
                )
                with patch.object(
                    TenantConfig, "provider_payload", side_effect=lambda p, *_: self.provider_payloads[p]
                ) as read:
                    instance = executor.stack(self.stack)
                # Shared provider logins decrypt with the tenant config identity, never the state identity.
                self.assertEqual(
                    [(call.args[0], call.args[2]) for call in read.call_args_list], [(phase, "config-identity")]
                )
                self.assertEqual(executor.provider_credentials, credentials)
                self.assertEqual({name: instance.env[name] for name in credentials}, credentials)
                self.assertEqual(oidc.keys() & instance.env.keys(), oidc.keys() if phase == "apply" else set())
                if phase == "apply":
                    self.assertEqual({name: instance.env[name] for name in oidc}, oidc)
        missing_oidc = execution.Executor(
            prepared, self.env, self.root / "missing-oidc", "apply", bootstrap=self.boot, config=self.config
        )
        with (
            patch.object(TenantConfig, "provider_payload", side_effect=lambda p, *_: self.provider_payloads[p]),
            self.assertRaisesRegex(Rejected, "GitHub OIDC capability required"),
        ):
            missing_oidc.stack(self.stack)

    def test_file_login_is_private_to_each_plan_or_apply(self):
        prepared = self.packet('resource "terraform_data" "keep" {}')
        prepared["specification"]["providers"] = ["example/service"]
        config = encoded(
            {
                "example/service": {
                    "oidc": {"CREDENTIALS": '{"file":"${SERVICE_FILE}","other":"${HOME}"}'},
                    "audience": "example/a&b",
                    "token_file": "SERVICE_FILE",
                }
            }
        )
        env = self.env | {
            "ACTIONS_ID_TOKEN_REQUEST_URL": "https://example.invalid/token?api=1",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "request-bearer",
        }
        executor = execution.Executor(
            prepared, env, self.root / "file", "apply", bootstrap=self.boot, config=self.config
        )
        paths = []

        def inspect(args, cwd, environment, allowed):
            del cwd, allowed
            self.assertNotIn("ACTIONS_ID_TOKEN_REQUEST_TOKEN", environment)
            if args[1] == "show":
                self.assertNotIn("SERVICE_FILE", environment)
                self.assertNotIn("CREDENTIALS", environment)
                return
            path = Path(environment["SERVICE_FILE"])
            paths.append(path)
            self.assertTrue(path.is_relative_to(executor.scratch) and not path.is_relative_to(executor.root))
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(path.read_text(), "sample.subject.token")
            self.assertEqual(json.loads(environment["CREDENTIALS"]), {"file": str(path), "other": "${HOME}"})
            if args[1] == "apply":
                raise ToolFailure("apply failed")

        with (
            patch.object(TenantConfig, "provider_payload", return_value=config),
            patch("infra_workflow.providers.build_opener") as opener,
        ):
            instance = executor.stack(self.stack)
            self.assertEqual(executor.provider_credentials, {})
            opener.assert_not_called()
            opener.return_value.open.side_effect = lambda *_a, **_kw: BytesIO(b'{"value":"sample.subject.token"}')
            with patch("infra_workflow.opentofu.command", side_effect=inspect):
                instance.run("plan")
                self.assertFalse(paths[0].exists())
                with self.assertRaises(ToolFailure):
                    instance.run("apply")
                self.assertFalse(paths[1].exists())
                instance.run("show")
            self.assertEqual(opener.return_value.open.call_count, 2)
            request = opener.return_value.open.call_args.args[0]
            self.assertEqual(request.full_url, "https://example.invalid/token?api=1&audience=example%2Fa%26b")
            self.assertEqual(request.get_header("Authorization"), "Bearer request-bearer")
            self.assertNotIn("sample.subject.token", redaction.redacted("error: sample.subject.token"))

    def test_reviewed_external_files_are_available_during_plan_and_apply(self):
        consumer = self.root / "consumer"
        sources = {
            "infra/main.tf": """
                module "shared" {
                  source = "../modules/shared"
                  value  = file("${path.module}/../config/settings.txt")
                }
                output "setting" { value = module.shared.setting }
            """,
            "modules/shared/main.tf": 'variable "value" { type = string }\noutput "setting" { value = var.value }\n',
            "config/settings.txt": "reviewed setting\n",
            ".github/workflows/infra.yml": "name: Infrastructure\n",
        }
        for name, body in (sources | {"unrelated.txt": "not reviewed"}).items():
            path = consumer / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body)
        git(consumer, "init", "-q")
        git(consumer, "add", ".")
        git(consumer, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "Fixture")
        identity = self.packet("")["identity"] | {
            "source_sha": git(consumer, "rev-parse", "HEAD"),
            "run_attempt": "1",
            "implementation_sha": "b" * 40,
            "workflow_sha": "b" * 40,
            "workflow_repository": "chispa-sideral/infra-workflows",
            "state_repository": "org/infra-state",
            "config_commit": "e" * 40,
            "operation_id": "fixture",
        }
        prepared = execution.source_packet(
            consumer, {"INFRA_PATHS": "config/settings.txt"}, identity, {"github": {"repository": "org/project"}}
        )
        self.assertEqual(prepared["sources"], sources)
        plan, review = self.plan(prepared)
        executor = apply.Apply(
            prepared, self.env, self.root / "executor", "apply", bootstrap=self.boot, config=self.config
        )
        copy = {
            path.relative_to(executor.root).as_posix(): path.read_text()
            for path in executor.root.rglob("*")
            if path.is_file()
        }
        self.assertEqual(copy, sources)
        with patch("infra_workflow.opentofu.command", wraps=command) as run:
            outputs, published = executor.apply(plan, review, {"stacks": []}, self.root / "recovery.sops.json")
        shows = [call.args[0][1:] for call in run.call_args_list if call.args[0][1] == "show"]
        self.assertEqual(shows, [["show", "-json", str(executor.state_file)]])
        self.assertEqual(outputs, {"default": {"setting": sources["config/settings.txt"]}})
        # Recovery key decrypts published state when recovery_recipient is configured.
        committed = executor.store.read(published)
        state_from_recovery = state_codec.load(state_codec.decrypt_state(self.exe, committed, self.secrets[1]))
        self.assertEqual(state_from_recovery["outputs"]["setting"]["value"], sources["config/settings.txt"])

    def test_recipients_in_preview_and_apply(self):
        state, recovery, project = self.recipients
        prepared = self.packet("")
        for phase in ("preview", "apply"):
            for index, value in enumerate(("", state, recovery, "bad")):
                with self.subTest(phase=phase, consumer=value), self.assertRaises(Rejected):
                    execution.Executor(
                        prepared,
                        self.env | {"INFRA_PROJECT_AGE_RECIPIENT": value},
                        self.root / f"consumer-{phase}-{index}",
                        phase,
                        bootstrap=self.boot,
                        config=self.config,
                    )

        prepared["approved_scope"]["github"]["repository"] = self.boot.state_repository.upper()
        for phase in ("preview", "apply"):
            for index, (value, expected) in enumerate(
                [
                    ("", [recovery, state]),
                    (state, [recovery, state]),
                    (recovery, [recovery, state]),
                    (project, [recovery, state, project]),
                ]
            ):
                with self.subTest(phase=phase, self_managed=value):
                    executor = execution.Executor(
                        prepared,
                        self.env | {"INFRA_PROJECT_AGE_RECIPIENT": value},
                        self.root / f"self-{phase}-{index}",
                        phase,
                        bootstrap=self.boot,
                        config=self.config,
                    )
                    self.assertEqual(executor.recipients, expected)

    def test_self_managed_import_publishes_to_state_and_preserves_main(self):
        consumer = self.root / "checkout"
        consumer.mkdir()
        git(consumer, "init", "-qb", "main")
        (consumer / "infra").mkdir()
        (consumer / "infra/main.tf").write_text("""resource "terraform_data" "adopted" {}
import {
  to = terraform_data.adopted
  id = "adopted-fixture"
}
""")
        (consumer / "config").mkdir()
        (consumer / "config/settings.json").write_text("{}")
        git(consumer, "add", ".")
        git(consumer, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "Import")
        git(consumer, "push", str(self.remote), "main")
        main = git(self.remote, "rev-parse", "main")
        identity = self.packet("")["identity"] | {
            "source_sha": main,
            "run_attempt": "1",
            "implementation_sha": "b" * 40,
            "workflow_sha": "b" * 40,
            "workflow_repository": self.config.workflow_repository,
            "state_repository": self.boot.state_repository,
            "config_commit": main,
            "operation_id": "import",
        }
        prepared = execution.source_packet(
            consumer, {}, identity, {"github": {"repository": self.boot.state_repository}}
        )
        self.assertEqual(set(prepared["sources"]), {"infra/main.tf"})
        del self.env["INFRA_PROJECT_AGE_RECIPIENT"]
        config = self.make_config()
        plan, review = self.plan(prepared, config)
        executor = apply.Apply(prepared, self.env, self.root / "executor", "apply", bootstrap=self.boot, config=config)
        _, published = executor.apply(plan, review, {"stacks": []}, self.root / "recovery.sops.json")
        self.assertEqual(executor.recipients, [self.boot.state_age_recipient])
        self.assertEqual(published.commit, git(self.remote, "rev-parse", "state"))
        self.assertEqual(main, git(self.remote, "rev-parse", "main"))
        raw = state_codec.decrypt_state(self.exe, executor.store.read(published), self.secrets[0])
        (resource,) = state_codec.load(raw)["resources"]
        self.assertEqual(resource["instances"][0]["attributes"]["id"], "adopted-fixture")

    def test_apply_without_recovery_recipient_encrypts_to_two_recipients(self):
        cfg_no_recovery = self.make_config(recovery_recipient=None)
        prepared = self.packet('resource "terraform_data" "keep" { input = "two-recipients" }')
        plan, review = self.plan(prepared, config=cfg_no_recovery)
        executor = apply.Apply(
            prepared, self.env, self.root / "executor-two", "apply", bootstrap=self.boot, config=cfg_no_recovery
        )
        self.assertEqual(executor.recipients, [self.recipients[0], self.recipients[2]])
        _, published = executor.apply(plan, review, {"stacks": []}, self.root / "recovery-two.sops.json")
        committed = executor.store.read(published)
        for secret in (self.secrets[0], self.secrets[2]):
            state = state_codec.load(state_codec.decrypt_state(self.exe, committed, secret))
            self.assertIn("keep", {resource["name"] for resource in state["resources"]})

    def test_partial_apply_is_published_in_the_executor_workspace(self):
        prepared = self.packet("""
            resource "terraform_data" "keep" { input = "public-resource" }
            resource "terraform_data" "fails" {
              depends_on = [terraform_data.keep]
              provisioner "local-exec" { command = "exit 1" }
            }
        """)
        plan, review = self.plan(prepared)
        executor = apply.Apply(
            prepared, self.env, self.root / "executor", "apply", bootstrap=self.boot, config=self.config
        )
        with self.assertRaises(ToolFailure):
            executor.apply(plan, review, {"stacks": []}, self.root / "recovery.sops.json")
        snapshot = executor.store.snapshot()
        self.assertTrue(snapshot.blob)
        committed = executor.store.read(snapshot)
        state = state_codec.load(state_codec.decrypt_state(self.exe, committed, self.secrets[2]))
        self.assertIn("keep", {resource["name"] for resource in state["resources"]})
        self.assertFalse((self.root / "recovery.sops.json").exists())

    def test_publish_failure_retains_emergency_recovery_decryptable_by_recovery_key(self):
        prepared = self.packet('resource "terraform_data" "keep" { input = "recover-me" }')
        plan, review = self.plan(prepared)
        executor = apply.Apply(
            prepared, self.env, self.root / "executor-recovery", "apply", bootstrap=self.boot, config=self.config
        )
        recovery_path = self.root / "emergency-recovery.sops.json"
        with (
            patch.object(executor.store, "publish", side_effect=Rejected("could not publish encrypted state")),
            self.assertRaisesRegex(Rejected, "could not publish"),
        ):
            executor.apply(plan, review, {"stacks": []}, recovery_path)
        self.assertTrue(recovery_path.is_file())
        decrypted = subprocess.check_output(
            [
                str(self.exe),
                "--config",
                "/dev/null",
                "decrypt",
                "--input-type",
                "json",
                "--output-type",
                "binary",
                "/dev/stdin",
            ],
            input=recovery_path.read_bytes(),
            env={"SOPS_AGE_KEY": self.secrets[1]},
        )
        state = state_codec.load(decrypted)
        self.assertIn("keep", {resource["name"] for resource in state["resources"]})

    def test_consumer_blob_change_refuses_the_old_plan(self):
        prepared = self.packet('resource "terraform_data" "keep" { input = "planned" }')
        plan, review = self.plan(prepared)
        git_state = GitState(
            self.root / "other", "123", "org/project", state_repository="org/infra-state", remote=str(self.remote)
        )
        git_state.publish(git_state.snapshot(), b"changed")
        executor = apply.Apply(
            prepared, self.env, self.root / "executor", "apply", bootstrap=self.boot, config=self.config
        )
        with self.assertRaisesRegex(Rejected, "differs from the reviewed snapshot"):
            executor.apply(plan, review, {"stacks": []}, self.root / "recovery.sops.json")

    def decrypt_binary(self, ciphertext, secret):
        return subprocess.check_output(
            [
                str(self.exe),
                "--config",
                "/dev/null",
                "decrypt",
                "--input-type",
                "json",
                "--output-type",
                "binary",
                "/dev/stdin",
            ],
            input=ciphertext,
            env={"SOPS_AGE_KEY": secret},
        )

    def test_apply_exports_lifecycle_recipients_noop_and_stale_removal(self):
        host1_secret, host1_rec = age_keypair()
        host2_secret, host2_rec = age_keypair()
        hcl = """
            resource "terraform_data" "keep" { input = "exported" }
            output "default_secret" {
              sensitive = true
              value     = "default-token-value"
            }
            output "host_secret" {
              sensitive = true
              value     = { API_KEY = "host-token-value", EMPTY = "" }
            }
        """
        exports_v1 = {"default_secret": [], "host_secret": [host1_rec], "not_produced": [host1_rec]}
        prepared_v1 = self.packet(hcl, exports=exports_v1)
        plan_v1, review_v1 = self.plan(prepared_v1, scratch_name="planner-v1")
        exec_v1 = apply.Apply(
            prepared_v1, self.env, self.root / "exec-v1", "apply", bootstrap=self.boot, config=self.config
        )
        outputs_v1, pub_v1 = exec_v1.apply(plan_v1, review_v1, {"stacks": []}, self.root / "rec-v1.sops.json")
        self.assertEqual(outputs_v1, {"default": {}})
        output_map_v1 = dict(pub_v1.outputs)
        self.assertEqual(
            set(output_map_v1), {"outputs/123/default_secret.sops.json", "outputs/123/host_secret.sops.json"}
        )

        default_blob = exec_v1.store.read_blob(output_map_v1["outputs/123/default_secret.sops.json"])
        host_blob = exec_v1.store.read_blob(output_map_v1["outputs/123/host_secret.sops.json"])
        self.assertNotIn(b"default-token-value", default_blob)
        self.assertNotIn(b"host-token-value", host_blob)
        self.assertNotIn(b"API_KEY", host_blob)
        for secret in self.secrets:
            self.assertEqual(state_codec.load(self.decrypt_binary(default_blob, secret)), "default-token-value")
        for secret in (host1_secret, self.secrets[1]):
            self.assertEqual(
                state_codec.load(self.decrypt_binary(host_blob, secret)), {"API_KEY": "host-token-value", "EMPTY": ""}
            )
        for denied_secret in (self.secrets[0], self.secrets[2], host2_secret):
            result = subprocess.run(
                [
                    str(self.exe),
                    "--config",
                    "/dev/null",
                    "decrypt",
                    "--input-type",
                    "json",
                    "--output-type",
                    "binary",
                    "/dev/stdin",
                ],
                input=host_blob,
                capture_output=True,
                env={"SOPS_AGE_KEY": denied_secret},
            )
            self.assertNotEqual(result.returncode, 0)

        # No-op apply with identical state and reordered equivalent recipients skips commit.
        exports_reordered = {
            "default_secret": [],
            "host_secret": [self.recipients[1], host1_rec],
            "not_produced": [host1_rec],
        }
        prepared_noop = self.packet(hcl, exports=exports_reordered)
        plan_noop, review_noop = self.plan(prepared_noop, scratch_name="planner-noop")
        exec_noop = apply.Apply(
            prepared_noop, self.env, self.root / "exec-noop", "apply", bootstrap=self.boot, config=self.config
        )
        _, pub_noop = exec_noop.apply(plan_noop, review_noop, {"stacks": []}, self.root / "rec-noop.sops.json")
        self.assertEqual(pub_noop.commit, pub_v1.commit)

        # Recipient-only update + stale export removal commits without changing state blob.
        exports_v2 = {"host_secret": [host2_rec]}
        prepared_v2 = self.packet(hcl, exports=exports_v2)
        plan_v2, review_v2 = self.plan(prepared_v2, scratch_name="planner-v2")
        exec_v2 = apply.Apply(
            prepared_v2, self.env, self.root / "exec-v2", "apply", bootstrap=self.boot, config=self.config
        )
        _, pub_v2 = exec_v2.apply(plan_v2, review_v2, {"stacks": []}, self.root / "rec-v2.sops.json")
        self.assertNotEqual(pub_v2.commit, pub_v1.commit)
        self.assertEqual(pub_v2.blob, pub_v1.blob)
        output_map_v2 = dict(pub_v2.outputs)
        self.assertEqual(set(output_map_v2), {"outputs/123/host_secret.sops.json"})
        host_blob_v2 = exec_v2.store.read_blob(output_map_v2["outputs/123/host_secret.sops.json"])
        for secret in (host2_secret, self.secrets[1]):
            self.assertEqual(
                state_codec.load(self.decrypt_binary(host_blob_v2, secret)),
                {"API_KEY": "host-token-value", "EMPTY": ""},
            )
        self.assertEqual(state_codec.sops_recipients(host_blob_v2), {host2_rec, self.recipients[1]})

        # Explicit recipients without recovery_recipient configured encrypt only to listed recipients.
        cfg_no_recovery = self.make_config(recovery_recipient=None)
        plan_v3, review_v3 = self.plan(prepared_v2, config=cfg_no_recovery, scratch_name="planner-v3")
        exec_v3 = apply.Apply(
            prepared_v2, self.env, self.root / "exec-v3", "apply", bootstrap=self.boot, config=cfg_no_recovery
        )
        _, pub_v3 = exec_v3.apply(plan_v3, review_v3, {"stacks": []}, self.root / "rec-v3.sops.json")
        self.assertNotEqual(pub_v3.commit, pub_v2.commit)
        host_blob_v3 = exec_v3.store.read_blob(dict(pub_v3.outputs)["outputs/123/host_secret.sops.json"])
        self.assertEqual(state_codec.sops_recipients(host_blob_v3), {host2_rec})

        # Output disappearing from OpenTofu while still declared in exports removes its stale file.
        hcl_without_host = 'resource "terraform_data" "keep" { input = "exported" }\n'
        prepared_v4 = self.packet(hcl_without_host, exports=exports_v2)
        plan_v4, review_v4 = self.plan(prepared_v4, config=cfg_no_recovery, scratch_name="planner-v4")
        exec_v4 = apply.Apply(
            prepared_v4, self.env, self.root / "exec-v4", "apply", bootstrap=self.boot, config=cfg_no_recovery
        )
        _, pub_v4 = exec_v4.apply(plan_v4, review_v4, {"stacks": []}, self.root / "rec-v4.sops.json")
        self.assertEqual(pub_v4.outputs, ())

    def test_partial_apply_failure_defers_new_export_grants(self):
        host_secret, host_rec = age_keypair()
        hcl_fail = """
            resource "terraform_data" "keep" { input = "partial" }
            resource "terraform_data" "fails" {
              depends_on = [terraform_data.keep]
              provisioner "local-exec" { command = "exit 1" }
            }
            output "existing_secret" {
              sensitive = true
              value     = "old-unrotated-secret"
            }
        """
        prepared = self.packet(hcl_fail, exports={"existing_secret": [host_rec]})
        plan, review = self.plan(prepared, scratch_name="planner-partial-export")
        executor = apply.Apply(
            prepared, self.env, self.root / "exec-partial-export", "apply", bootstrap=self.boot, config=self.config
        )
        with self.assertRaises(ToolFailure):
            executor.apply(plan, review, {"stacks": []}, self.root / "rec-partial-export.sops.json")
        snapshot = executor.store.snapshot()
        self.assertTrue(snapshot.blob)
        self.assertEqual(snapshot.outputs, ())
        self.assertTrue(snapshot.exports_pending)
        self.assertFalse((self.root / "rec-partial-export.sops.json").exists())

        # Follow-up successful retry refreshes the rotated export even when state itself is unchanged,
        # and clears the pending export marker.
        prepared_initial = self.packet(
            """
            resource "terraform_data" "keep" { input = "old" }
            output "existing_secret" {
              sensitive = true
              value     = "old-secret-value"
            }
            """,
            exports={"existing_secret": [host_rec]},
        )
        plan_init, review_init = self.plan(prepared_initial, scratch_name="planner-rot-init")
        exec_init = apply.Apply(
            prepared_initial, self.env, self.root / "exec-rot-init", "apply", bootstrap=self.boot, config=self.config
        )
        _, pub_init = exec_init.apply(plan_init, review_init, {"stacks": []}, self.root / "rec-rot-init.sops.json")
        self.assertFalse(pub_init.exports_pending)
        init_blob = exec_init.store.read_blob(dict(pub_init.outputs)["outputs/123/existing_secret.sops.json"])
        self.assertEqual(state_codec.load(self.decrypt_binary(init_blob, host_secret)), "old-secret-value")

        # Partial failure after rotating the credential updates state and marks exports pending,
        # leaving the published export untouched until retry succeeds.
        hcl_rot_fail = """
            resource "terraform_data" "keep" { input = "rotated" }
            resource "terraform_data" "fails" {
              depends_on = [terraform_data.keep]
              provisioner "local-exec" { command = "exit 1" }
            }
            output "existing_secret" {
              sensitive = true
              value     = terraform_data.keep.output
            }
        """
        prepared_rot_fail = self.packet(hcl_rot_fail, exports={"existing_secret": [host_rec]})
        plan_rf, review_rf = self.plan(prepared_rot_fail, scratch_name="planner-rot-fail")
        exec_rf = apply.Apply(
            prepared_rot_fail, self.env, self.root / "exec-rot-fail", "apply", bootstrap=self.boot, config=self.config
        )
        with self.assertRaises(ToolFailure):
            exec_rf.apply(plan_rf, review_rf, {"stacks": []}, self.root / "rec-rot-fail.sops.json")
        snap_rf = exec_rf.store.snapshot()
        self.assertTrue(snap_rf.exports_pending)
        rf_blob = exec_rf.store.read_blob(dict(snap_rf.outputs)["outputs/123/existing_secret.sops.json"])
        self.assertEqual(state_codec.load(self.decrypt_binary(rf_blob, host_secret)), "old-secret-value")

        # Retry succeeds without further state changes and refreshes the rotated export.
        hcl_rot_ok = """
            resource "terraform_data" "keep" { input = "rotated" }
            output "existing_secret" {
              sensitive = true
              value     = terraform_data.keep.output
            }
        """
        prepared_rot_ok = self.packet(hcl_rot_ok, exports={"existing_secret": [host_rec]})
        plan_ro, review_ro = self.plan(prepared_rot_ok, scratch_name="planner-rot-ok")
        exec_ro = apply.Apply(
            prepared_rot_ok, self.env, self.root / "exec-rot-ok", "apply", bootstrap=self.boot, config=self.config
        )
        _, pub_ro = exec_ro.apply(plan_ro, review_ro, {"stacks": []}, self.root / "rec-rot-ok.sops.json")
        self.assertFalse(pub_ro.exports_pending)
        ro_blob = exec_ro.store.read_blob(dict(pub_ro.outputs)["outputs/123/existing_secret.sops.json"])
        self.assertEqual(state_codec.load(self.decrypt_binary(ro_blob, host_secret)), "rotated")

        # Pure pending-only retry (state unchanged, exports_pending=True) refreshes export without changing state blob.
        stale_export = state_codec.encrypt_output(self.exe, "stale-val", [self.recipients[1], host_rec])
        snap_pending = exec_ro.store.publish(
            pub_ro,
            None,
            outputs={"outputs/123/existing_secret.sops.json": stale_export},
            exports_pending=True,
        )
        plan_pend, review_pend = self.plan(prepared_rot_ok, scratch_name="planner-pend-only")
        exec_pend = apply.Apply(
            prepared_rot_ok, self.env, self.root / "exec-pend-only", "apply", bootstrap=self.boot, config=self.config
        )
        _, pub_pend = exec_pend.apply(plan_pend, review_pend, {"stacks": []}, self.root / "rec-pend-only.sops.json")
        self.assertEqual(pub_pend.blob, snap_pending.blob)
        self.assertFalse(pub_pend.exports_pending)
        pend_blob = exec_pend.store.read_blob(dict(pub_pend.outputs)["outputs/123/existing_secret.sops.json"])
        self.assertEqual(state_codec.load(self.decrypt_binary(pend_blob, host_secret)), "rotated")

        # Rotating project-age-recipient on unchanged infrastructure re-encrypts state for the replacement key.
        new_proj_secret, new_proj_rec = age_keypair()
        rotated_env = self.env | {"INFRA_PROJECT_AGE_RECIPIENT": new_proj_rec}
        plan_proj, review_proj = self.plan(prepared_rot_ok, scratch_name="planner-proj-rot")
        exec_proj = apply.Apply(
            prepared_rot_ok, rotated_env, self.root / "exec-proj-rot", "apply", bootstrap=self.boot, config=self.config
        )
        _, pub_proj = exec_proj.apply(plan_proj, review_proj, {"stacks": []}, self.root / "rec-proj-rot.sops.json")
        self.assertNotEqual(pub_proj.blob, pub_pend.blob)
        decrypted_state = state_codec.load(
            state_codec.decrypt_state(self.exe, exec_proj.store.read(pub_proj), new_proj_secret)
        )
        self.assertEqual(decrypted_state["outputs"]["existing_secret"]["value"], "rotated")

        # Rotating the repository's state identity: the previous identity only decrypts, and the next
        # apply re-encrypts the snapshot to the new one although the infrastructure did not change.
        new_state_secret, new_state_rec = age_keypair()
        self.boot = replace(
            self.boot,
            state_age_key=new_state_secret,
            state_identities=new_state_secret + "\n" + self.secrets[0],
            state_age_recipient=new_state_rec,
            saved_plans_master=runtime.derive_saved_plans_master(new_state_secret),
        )
        plan_key, review_key = self.plan(prepared_rot_ok, scratch_name="planner-key-rot")
        exec_key = apply.Apply(
            prepared_rot_ok, rotated_env, self.root / "exec-key-rot", "apply", bootstrap=self.boot, config=self.config
        )
        _, pub_key = exec_key.apply(plan_key, review_key, {"stacks": []}, self.root / "rec-key-rot.sops.json")
        self.assertNotEqual(pub_key.blob, pub_proj.blob)
        moved = exec_key.store.read(pub_key)
        self.assertEqual(state_codec.sops_recipients(moved), {new_state_rec, self.recipients[1], new_proj_rec})
        self.assertEqual(
            state_codec.load(state_codec.decrypt_state(self.exe, moved, new_state_secret))["outputs"][
                "existing_secret"
            ]["value"],
            "rotated",
        )
        with self.assertRaises(Rejected):
            state_codec.decrypt_state(self.exe, moved, self.secrets[0])

    def test_a_job_without_a_state_identity_cannot_execute(self):
        prepared = self.packet('resource "terraform_data" "keep" {}')
        gate = replace(
            self.boot, state_age_key=None, state_identities=None, state_age_recipient=None, saved_plans_master=None
        )
        with self.assertRaisesRegex(Rejected, "holds no state identity"):
            execution.Executor(prepared, self.env, self.root / "gate", "preview", bootstrap=gate, config=self.config)

    def test_nonsensitive_export_rejected_in_preview_and_apply_preserves_recovery_and_hides_readback(self):
        bad_hcl = """
            resource "terraform_data" "keep" { input = "changed" }
            output "leaked" { value = "should-not-leak" }
        """
        prepared = self.packet(bad_hcl, exports={"leaked": []})
        with self.assertRaisesRegex(Rejected, "exported output must be marked sensitive"):
            self.plan(prepared, scratch_name="planner-nonsensitive")

        # Invalid explicit age recipient checksum fails fast in Executor.__init__ for preview and apply.
        bad_rec = "age1" + "q" * 58
        for phase in ("preview", "apply"):
            with self.subTest(phase=phase), self.assertRaises(Rejected):
                execution.Executor(
                    self.packet(bad_hcl, exports={"leaked": [bad_rec]}),
                    self.env,
                    self.root / f"bad-rec-{phase}",
                    phase,
                    bootstrap=self.boot,
                    config=self.config,
                )

        # Even if preview was bypassed, apply writes recovery before export validation and hides export from readback.
        plan_ok, review_ok = self.plan(self.packet(bad_hcl), scratch_name="planner-bypass")
        exec_apply = apply.Apply(
            prepared, self.env, self.root / "exec-bypass", "apply", bootstrap=self.boot, config=self.config
        )
        recovery_path = self.root / "bypass-recovery.sops.json"
        receipt = {"stacks": []}
        with self.assertRaisesRegex(Rejected, "exported output must be marked sensitive"):
            exec_apply.apply(plan_ok, review_ok, receipt, recovery_path)
        self.assertTrue(recovery_path.is_file())
        recovered = state_codec.load(self.decrypt_binary(recovery_path.read_bytes(), self.secrets[1]))
        self.assertIn("keep", {resource["name"] for resource in recovered["resources"]})
        self.assertEqual(receipt["stacks"][0]["outputs"], {})


class GitPublicationTests(unittest.TestCase):
    def test_other_file_advances_and_historical_state_refs(self):
        with tempfile.TemporaryDirectory() as area:
            root = Path(area)
            remote = root / "remote"
            empty_branch(remote)
            one = GitState(root / "one", "1", "org/one", state_repository="org/infra-state", remote=str(remote))
            two = GitState(root / "two", "2", "org/two", state_repository="org/infra-state", remote=str(remote))
            base = one.snapshot()
            advance = two.publish(two.snapshot(), b"second consumer")
            first = one.publish(base, b"first consumer")
            self.assertEqual(two.read(two.snapshot()), b"second consumer")
            self.assertEqual(one.snapshot(advance.commit).blob, "")
            self.assertEqual(one.read(one.snapshot(first.commit)), b"first consumer")
            with self.assertRaisesRegex(Rejected, "state changed while publishing"):
                one.publish(base, b"stale consumer write")
            orphan = git(
                remote,
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "commit-tree",
                git(remote, "mktree", data=b""),
                "-m",
                "Other branch",
            )
            git(remote, "update-ref", "refs/heads/main", orphan)
            with self.assertRaisesRegex(Rejected, "outside the branch history"):
                one.snapshot(orphan)

    def test_output_only_publish_concurrency_and_path_validation(self):
        with tempfile.TemporaryDirectory() as area:
            root = Path(area)
            remote = root / "remote"
            empty_branch(remote)
            one = GitState(root / "one", "1", "org/one", state_repository="org/infra-state", remote=str(remote))
            two = GitState(root / "two", "2", "org/two", state_repository="org/infra-state", remote=str(remote))
            first = one.publish(one.snapshot(), b"state-v1", outputs={"outputs/1/a.sops.json": b"enc-a"})
            self.assertEqual(len(first.outputs), 1)
            # Unrelated consumer advance does not block output-only publish.
            two.publish(two.snapshot(), b"other-consumer")
            second = one.publish(
                first,
                None,
                outputs={"outputs/1/b.sops.json": b"enc-b"},
                remove_outputs=["outputs/1/a.sops.json"],
            )
            self.assertEqual(second.blob, first.blob)
            self.assertEqual(second.path, first.path)
            self.assertEqual(dict(second.outputs).keys(), {"outputs/1/b.sops.json"})
            self.assertEqual(one.read_blob(dict(second.outputs)["outputs/1/b.sops.json"]), b"enc-b")
            # Historical snapshot still sees old outputs.
            self.assertEqual(dict(one.snapshot(first.commit).outputs).keys(), {"outputs/1/a.sops.json"})
            # Competing output-only write against stale snapshot is rejected.
            with self.assertRaisesRegex(Rejected, "state changed while publishing"):
                one.publish(first, None, outputs={"outputs/1/c.sops.json": b"enc-c"})
            # Stale removal against a competing writer that already replaced A with B is rejected.
            with self.assertRaisesRegex(Rejected, "state changed while publishing"):
                one.publish(first, None, remove_outputs=["outputs/1/a.sops.json"])
            # Invalid output paths are rejected.
            for bad_path in (
                "outputs/2/a.sops.json",
                "outputs/1/../x.sops.json",
                "outputs/1/a.json",
                "state/1.sops.json",
            ):
                with self.subTest(bad_path=bad_path), self.assertRaisesRegex(Rejected, "invalid Git output path"):
                    one.publish(second, None, outputs={bad_path: b"x"})
