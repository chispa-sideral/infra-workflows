"""Bootstrap secret parsing, X25519/HKDF derivation, redaction, and state-repo config."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from infra_workflow import config as tenant_config, job, redaction, runtime, sops, state_codec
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

        config_secret, _ = self.make_age_key()
        previous, _ = self.make_age_key()
        grant = {
            "state_repository": "tenant/infra-state",
            "config_commit": "c" * 40,
            "config_age_key": config_secret,
            "reserved_audiences": ["broker", "https://iam.googleapis.com/projects/1/example"],
        }
        boot = runtime.bootstrap({"INFRA_BOOTSTRAP": json.dumps(grant | {"state_age_key": secret})})
        self.assertEqual(boot.state_repository, "tenant/infra-state")
        self.assertEqual((boot.config_commit, boot.config_age_key), ("c" * 40, config_secret))
        self.assertEqual(boot.reserved_audiences, tuple(grant["reserved_audiences"]))
        self.assertEqual(boot.state_age_recipient, expected_recipient)
        self.assertEqual(boot.state_identities, secret)
        self.assertEqual(len(boot.saved_plans_master), 44)
        plan_key = run_plan_key(boot.saved_plans_master, "123", "7", "a" * 40, "default")
        self.assertEqual(len(plan_key), 44)
        self.assertNotEqual(plan_key, boot.saved_plans_master)
        # A rotation adds the previous identity for decryption; recipient and plan key follow the current one.
        rotating = runtime.bootstrap(
            {"INFRA_BOOTSTRAP": json.dumps(grant | {"state_age_key": secret, "previous_state_age_key": previous})}
        )
        self.assertEqual(rotating.state_identities, secret + "\n" + previous)
        self.assertEqual(
            (rotating.state_age_recipient, rotating.saved_plans_master),
            (boot.state_age_recipient, boot.saved_plans_master),
        )
        # Gates and diagnostics receive no state identity.
        gate = runtime.bootstrap({"INFRA_BOOTSTRAP": json.dumps(grant)})
        self.assertEqual(
            (gate.state_age_key, gate.state_identities, gate.state_age_recipient, gate.saved_plans_master),
            (None, None, None, None),
        )
        for name, changed in {
            "retired static secret": grant | {"state_age_key": secret, "app_id": "1", "app_private_key": PEM},
            "previous identity alone": grant | {"previous_state_age_key": previous},
            "branch instead of commit": grant | {"config_commit": "main"},
            "no reserved audience": grant | {"reserved_audiences": []},
            "malformed config identity": grant | {"config_age_key": "AGE-SECRET-KEY-1"},
        }.items():
            with self.subTest(name), self.assertRaises(Rejected):
                runtime.bootstrap({"INFRA_BOOTSTRAP": json.dumps(changed)})

    def test_trust_gate_pin_must_be_the_commit_the_broker_served(self):
        boot = runtime.Bootstrap("tenant/infra-state", "c" * 40, "config-key", ("broker",))
        self.assertEqual(job.pinned_config_commit("c" * 40, boot), "c" * 40)
        with self.assertRaisesRegex(Rejected, "tenant configuration changed since the trust gate"):
            job.pinned_config_commit("d" * 40, boot)
        with self.assertRaisesRegex(Rejected, "pinned config commit required"):
            job.pinned_config_commit("", boot)
        self.assertEqual(job.failure_diagnostic(Rejected(job.CONFIG_CHANGED)), {"stage": "authorization"})

    def test_redaction_masks_brokered_identities_derived_key_and_sentry_dsn(self):
        secret, _ = self.make_age_key()
        config_secret, _ = self.make_age_key()
        previous, _ = self.make_age_key()
        payload = json.dumps(
            {
                "state_repository": "tenant/infra-state",
                "config_commit": "c" * 40,
                "config_age_key": config_secret,
                "state_age_key": secret,
                "previous_state_age_key": previous,
                "reserved_audiences": ["broker"],
            }
        )
        master = runtime.derive_saved_plans_master(secret)
        dsn = "https://sentinel-dsn-secret@o123.ingest.sentry.io/456"
        redaction.protect_process_secrets({"INFRA_BOOTSTRAP": payload})
        redaction.protect(dsn, mask=True)
        for sentinel in (secret, config_secret, previous, master, dsn):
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

    def test_a_post_quantum_recipient_is_refused_by_name(self):
        post_quantum = "age1pq1" + "q" * 58
        with self.assertRaisesRegex(Rejected, "post-quantum age recipient"):
            state_codec.recipients([post_quantum])
        settings = json.dumps({"recovery_recipient": post_quantum}).encode()
        with tempfile.TemporaryDirectory() as area:
            remote = Path(area) / "remote.git"
            subprocess.run(["git", "init", "--bare", "-q", str(remote)], check=True)
            commit_files(
                remote, "refs/heads/main", {"config/allowed_signers": SIGNERS, "config/settings.json": settings}
            )
            store = GitState(
                Path(area) / "git", "123", "org/consumer", state_repository="org/infra-state", remote=str(remote)
            )
            with self.assertRaisesRegex(Rejected, "post-quantum age recipient"):
                tenant_config.load_config(store)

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
