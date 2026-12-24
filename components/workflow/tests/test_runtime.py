"""Bootstrap secret parsing, X25519/HKDF derivation, redaction, and state-repo config."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from infra_workflow import config as tenant_config, redaction, runtime, sops
from infra_workflow.contracts import Rejected
from infra_workflow.git_state import GitState
from infra_workflow.opentofu import run_plan_key

SAMPLE_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMdsSyntheticKeyForTestsOnly000000000000000"
SIGNERS = f'owner namespaces="infra-workflows-scope" {SAMPLE_KEY}\n'.encode()
PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEFAKEKEYLINE1111111111\n"
    "MIIEFAKEKEYLINE2222222222\n-----END RSA PRIVATE KEY-----"
)


def git(root, *args, data=None):
    return (
        subprocess.check_output(["git", "-C", str(root), *args], input=data, stderr=subprocess.DEVNULL).decode().strip()
    )


def commit_files(remote, branch, files, parent=None):
    entries = []
    for path, content in sorted(files.items()):
        blob = git(remote, "hash-object", "-w", "--stdin", data=content)
        entries.append((path, blob))
    # Build tree with `config/` prefix cleanly using a temporary index.
    with tempfile.TemporaryDirectory() as tmp:
        env = os.environ | {"GIT_DIR": str(remote), "GIT_INDEX_FILE": str(Path(tmp) / "index")}
        for path, blob in entries:
            subprocess.run(["git", "update-index", "--add", "--cacheinfo", "100644", blob, path], env=env, check=True)
        tree = subprocess.check_output(["git", "write-tree"], env=env).decode().strip()
    args = ["-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit-tree", tree, "-m", "Config"]
    if parent:
        args += ["-p", parent]
    commit = git(remote, *args)
    git(remote, "update-ref", branch, commit)
    return commit


@unittest.skipUnless(shutil.which("age-keygen"), "age required")
class RuntimeAndConfigTests(unittest.TestCase):
    def make_age_key(self):
        raw = subprocess.check_output(["age-keygen"], stderr=subprocess.DEVNULL).decode()
        secret = next(line.strip() for line in raw.splitlines() if line.startswith("AGE-SECRET-KEY-1"))
        recipient = subprocess.check_output(["age-keygen", "-y"], input=secret.encode()).decode().strip()
        return secret, recipient

    def test_bootstrap_derives_matching_age_recipient_and_valid_plan_key(self):
        secret, expected_recipient = self.make_age_key()
        self.assertEqual(runtime.derive_age_recipient(secret), expected_recipient)
        # Flip the last checksum character -> must reject invalid Bech32 checksum.
        bad_char = "Q" if secret[-1] != "Q" else "P"
        with self.assertRaisesRegex(Rejected, "checksum"):
            runtime.decode_age_secret(secret[:-1] + bad_char)

        payload = json.dumps(
            {
                "state_repository": "chispa-sideral/infra-state",
                "state_age_key": secret,
                "app_id": "Iv23liExampleAppId",
                "app_private_key": PEM,
            }
        )
        boot = runtime.bootstrap({"INFRA_BOOTSTRAP": payload})
        self.assertEqual(boot.state_repository, "chispa-sideral/infra-state")
        self.assertEqual(boot.state_age_recipient, expected_recipient)
        self.assertEqual(len(boot.saved_plans_master), 44)
        plan_key = run_plan_key(boot.saved_plans_master, "123", "7", "a" * 40)
        self.assertEqual(len(plan_key), 44)
        self.assertNotEqual(plan_key, boot.saved_plans_master)

    def test_redaction_masks_bootstrap_pem_derived_key_and_sentry_dsn(self):
        secret, _ = self.make_age_key()
        payload = json.dumps(
            {
                "state_repository": "chispa-sideral/infra-state",
                "state_age_key": secret,
                "app_id": "12345",
                "app_private_key": PEM,
            }
        )
        master = runtime.derive_saved_plans_master(secret)
        dsn = "https://sentinel-dsn-secret@o123.ingest.sentry.io/456"
        redaction.protect_process_secrets({"INFRA_BOOTSTRAP": payload})
        redaction.protect(dsn, mask=True)
        for sentinel in (secret, "MIIEFAKEKEYLINE1111111111", "MIIEFAKEKEYLINE2222222222", master, dsn):
            self.assertNotIn(sentinel, redaction.redacted(f"leak={sentinel}"))

    def test_config_loads_from_pinned_main_commit_and_decrypts_sops_files(self):
        secret, recipient = self.make_age_key()
        _, recovery = self.make_age_key()
        with tempfile.TemporaryDirectory() as area:
            root = Path(area)
            remote = root / "remote"
            remote.mkdir()
            git(remote, "init", "--bare", "--quiet")
            exe = shutil.which("sops") or sops.binary(root)
            providers_plain = json.dumps({"example/dns": {"env": {"DNS_API_TOKEN": "secret-dns-token"}}}).encode()
            providers_enc = subprocess.check_output(
                [
                    str(exe),
                    "--config",
                    "/dev/null",
                    "encrypt",
                    "--age",
                    recipient,
                    "--input-type",
                    "json",
                    "--output-type",
                    "json",
                    "/dev/stdin",
                ],
                input=providers_plain,
                env={},
            )
            settings_v1 = json.dumps(
                {
                    "recovery_recipient": recovery,
                    "workflow_repository": "chispa-sideral/infra-workflows",
                    "reviewer": {"adapter": "claude", "model": "claude-sonnet-5-5"},
                }
            ).encode()
            c1 = commit_files(
                remote,
                "refs/heads/main",
                {
                    "config/allowed_signers": SIGNERS,
                    "config/settings.json": settings_v1,
                    "config/providers-preview.sops.json": providers_enc,
                },
            )
            # Advance main to a second commit with a different reviewer adapter.
            settings_v2 = json.dumps({"reviewer": {"adapter": "codex", "model": "gpt-5.4"}}).encode()
            c2 = commit_files(
                remote,
                "refs/heads/main",
                {
                    "config/allowed_signers": SIGNERS,
                    "config/settings.json": settings_v2,
                },
                parent=c1,
            )
            self.assertNotEqual(c1, c2)

            store = GitState(
                root / "git", "123", "org/consumer", state_repository="org/infra-state", remote=str(remote)
            )
            pinned = tenant_config.load_config(store, commit=c1)
            self.assertEqual(pinned.config_commit, c1)
            self.assertEqual(pinned.recovery_recipient, recovery)
            self.assertEqual(pinned.reviewer_adapter, "claude")
            self.assertEqual(pinned.reviewer_model, "claude-sonnet-5-5")
            payload = pinned.provider_payload("preview", exe, secret)
            self.assertEqual(json.loads(payload), {"example/dns": {"env": {"DNS_API_TOKEN": "secret-dns-token"}}})
            self.assertEqual(pinned.provider_payload("apply", exe, secret), b"{}")

            latest = tenant_config.load_config(store)
            self.assertEqual(latest.config_commit, c2)
            self.assertEqual(latest.reviewer_adapter, "codex")
            self.assertIsNone(latest.recovery_recipient)

            # Reject config commit outside main history.
            orphan = commit_files(remote, "refs/heads/state", {"state/1-a.enc.tfstate": b"{}"})
            with self.assertRaisesRegex(Rejected, "outside the branch history"):
                tenant_config.load_config(store, commit=orphan)

    def test_sops_binary_creates_missing_scratch_directory(self):
        with tempfile.TemporaryDirectory() as area:
            target_dir = Path(area) / "nested" / "tools"
            self.assertFalse(target_dir.exists())
            fake_bin = b"fake-sops"
            import hashlib

            digest = hashlib.sha256(fake_bin).hexdigest()

            class FakeResp:
                def read(self, _n=-1):
                    return fake_bin

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

            with patch.object(sops, "SOPS_SHA256", digest), patch.object(sops, "urlopen", return_value=FakeResp()):
                exe = sops.binary(target_dir)
            self.assertTrue(target_dir.is_dir())
            self.assertEqual(exe.read_bytes(), fake_bin)

    def test_github_provider_refuses_missing_config_without_bootstrap_fallback(self):
        from importlib import import_module

        prep = import_module("jobs.github-provider.scripts.prepare")
        secret, _ = self.make_age_key()
        with tempfile.TemporaryDirectory() as area:
            root = Path(area)
            remote = root / "remote"
            remote.mkdir()
            git(remote, "init", "--bare", "--quiet")
            c1 = commit_files(remote, "refs/heads/main", {"config/allowed_signers": SIGNERS})
            boot_json = json.dumps(
                {
                    "state_repository": "org/infra-state",
                    "state_age_key": secret,
                    "app_id": "12345",
                    "app_private_key": PEM,
                }
            )
            env = {
                "PATH": os.environ["PATH"],
                "INFRA_BOOTSTRAP": boot_json,
                "INFRA_CONFIG_COMMIT": c1,
                "INFRA_STATE_TOKEN": "fake-token",
                "INFRA_PROVIDER_ACCESS": "read",
                "RUNNER_TEMP": str(root),
                "GITHUB_REPOSITORY_ID": "123",
                "GITHUB_REPOSITORY": "org/consumer",
            }
            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(
                    prep,
                    "GitState",
                    side_effect=lambda p, i, r, **_: GitState(
                        p, i, r, state_repository="org/infra-state", remote=str(remote)
                    ),
                ),
                self.assertRaisesRegex(Rejected, "github-provider.sops.json is required"),
            ):
                prep.prepare_provider()
