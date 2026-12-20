"""Plan, approve and apply in fresh local workspaces against Git state."""

from importlib import import_module
from io import BytesIO
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from shared import execution, redaction, runtime, sops, state_codec
from shared.config import TenantConfig
from shared.contracts import Rejected, encoded, sha256
from shared.git_state import GitState
from shared.opentofu import ToolFailure, command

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
        self.mock("shared.execution.sops.binary", return_value=exe)
        self.mock(
            "shared.execution.GitState",
            side_effect=lambda p, i, r, **_: GitState(
                p, i, r, state_repository="org/infra-state", remote=str(self.remote)
            ),
        )
        self.boot = runtime.Bootstrap(
            state_repository="org/infra-state",
            state_age_key=self.secrets[0],
            app_id="12345",
            app_private_key="-----BEGIN RSA PRIVATE KEY-----\nFAKE\n-----END RSA PRIVATE KEY-----",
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

    def packet(self, hcl):
        return {
            "identity": {"repository_id": "123", "operation": "apply", "source_sha": "a" * 40, "run_id": "1"},
            "approved_scope": {"github": {"repository": "org/project"}},
            "sources": {"infra/main.tf": hcl},
            "specification": {"stacks": [self.stack]},
        }

    def plan(self, prepared, config=None):
        cfg = config or self.config
        with patch.object(
            TenantConfig, "provider_payload", side_effect=lambda phase, *_: self.provider_payloads[phase]
        ):
            executor = execution.Executor(
                prepared, self.env, self.root / "planner", "preview", bootstrap=self.boot, config=cfg
            )
            native = executor.stack(self.stack)
            plan = native.preview()
        folder = self.root / "review"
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
                self.assertEqual([call.args[0] for call in read.call_args_list], [phase])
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
            patch("shared.providers.build_opener") as opener,
        ):
            instance = executor.stack(self.stack)
            self.assertEqual(executor.provider_credentials, {})
            opener.assert_not_called()
            opener.return_value.open.side_effect = lambda *_a, **_kw: BytesIO(b'{"value":"sample.subject.token"}')
            with patch("shared.opentofu.command", side_effect=inspect):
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
        with patch("shared.opentofu.command", wraps=command) as run:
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
