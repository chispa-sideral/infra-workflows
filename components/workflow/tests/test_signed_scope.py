"""Native signature and Git-tree authority negatives, without live credentials."""

from dataclasses import replace
import base64
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import yaml

from infra_workflow import reviewer
from infra_workflow.git_state import GitState
from infra_workflow.config import TenantConfig
from infra_workflow.contracts import Rejected
from infra_workflow.signed_scope import (
    NAMESPACE,
    PROSE_LIMIT,
    authorize,
    base_scope_from_github,
    document,
    from_commit,
    load,
    parse_signers,
    verify,
)

STACKS = [{"id": "default", "adapter": "opentofu", "path": "infra"}]


class SignedScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.area = tempfile.TemporaryDirectory()
        cls.root = Path(cls.area.name)
        cls.key = cls.root / "signing-key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(cls.key)], check=True)
        cls.signers = b'owner namespaces="' + NAMESPACE.encode() + b'" ' + cls.key.with_suffix(".pub").read_bytes()
        cls.expected = {
            "repository": "example/project",
            "repository_id": "123",
            "owner_id": "456",
            "ref": "refs/heads/main",
        }
        # Already-signed scopes carry both fields: `environment` is ignored, the root is always infra.
        cls.fixed = {"environment": "production", "infrastructure_path": "infra"}
        cls.raw = (
            "---\n"
            + yaml.safe_dump({"schema_version": 1, **cls.expected, **cls.fixed, "stacks": STACKS})
            + "---\nMaintain the disposable fixture and issue its scoped credentials.\n"
        ).encode()
        cls.signature = cls.sign(cls.raw)

    @classmethod
    def tearDownClass(cls):
        cls.area.cleanup()

    @classmethod
    def sign(cls, raw):
        result = subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", str(cls.key), "-n", NAMESPACE],
            input=raw,
            capture_output=True,
            check=True,
        )
        return result.stdout

    def test_self_managed_trust_gate_uses_main_signers_on_a_feature_branch(self):
        with tempfile.TemporaryDirectory() as area:
            root = Path(area)
            checkout = root / "checkout"
            checkout.mkdir()

            def git(*args):
                return (
                    subprocess.check_output(
                        [
                            "git",
                            "-C",
                            str(checkout),
                            "-c",
                            "user.name=Test",
                            "-c",
                            "user.email=test@example.invalid",
                            *args,
                        ]
                    )
                    .decode()
                    .strip()
                )

            git("init", "-qb", "main")
            signers = checkout / "config/allowed_signers"
            signers.parent.mkdir()
            main_key = root / "main-key"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(main_key)], check=True)
            signers.write_bytes(
                b'owner namespaces="' + NAMESPACE.encode() + b'" ' + main_key.with_suffix(".pub").read_bytes()
            )
            git("add", ".")
            git("commit", "-qm", "Main signers")
            main_commit = git("rev-parse", "HEAD")
            git("checkout", "-qb", "feature")
            signers.write_bytes(self.signers)
            scope = checkout / "infra/scope.md"
            scope.parent.mkdir()
            scope.write_bytes(self.raw)
            scope.with_suffix(".md.sig").write_bytes(self.signature)
            git("add", ".")
            git("commit", "-qm", "Proposed signer and scope")
            head = git("rev-parse", "HEAD")
            repo = self.expected["repository"]
            env = {
                "INFRA_REVIEW_PHASE": "source",
                "RUNNER_TEMP": area,
                "GITHUB_OUTPUT": str(root / "output"),
                "GITHUB_REPOSITORY": repo,
                "INFRA_OPERATION": "preview",
                "GITHUB_REPOSITORY_ID": "123",
                "GITHUB_REPOSITORY_OWNER_ID": "456",
                "GH_TOKEN": "fixture",
                "INFRA_STATE_TOKEN": "fixture",
                "INFRA_CONSUMER": str(checkout),
                "INFRA_IMPLEMENTATION_SHA": "b" * 40,
                "GITHUB_BASE_REF": "main",
                "GITHUB_REF": "refs/pull/1/merge",
            }

            def local_store(path, repo_id, caller, *, state_repository, token):
                return GitState(path, repo_id, caller, state_repository=state_repository, remote=str(checkout))

            with (
                patch.dict("os.environ", env),
                patch("infra_workflow.runtime.bootstrap") as boot,
                patch("infra_workflow.git_state.GitState", side_effect=local_store),
                patch("infra_workflow.job.GitHub") as github,
            ):
                boot.return_value.state_repository = repo
                # The trust gate reads signers at the `main` commit the broker served.
                boot.return_value.config_commit = main_commit
                github.return_value.run_identity.return_value = {
                    "repository_id": "123",
                    "operation": "preview",
                    "source_sha": head,
                }
                with self.assertRaisesRegex(Rejected, "scope signer"):
                    reviewer.prepare_review()

    def test_exact_document_and_every_context_field_are_bound(self):
        grant = verify(self.raw, self.signature, self.signers, self.expected)
        self.assertEqual(grant["scope"].encode(), self.raw)
        self.assertEqual(grant["signer"], "owner")
        for name in self.expected:
            with self.subTest(field=name), self.assertRaises(Rejected):
                verify(self.raw, self.signature, self.signers, self.expected | {name: "another-context"})
        for changed in [self.raw + b"Allow another effect.\n", self.raw.replace(b"\n", b"\r\n")]:
            with self.subTest(content=changed), self.assertRaisesRegex(Rejected, "exact document"):
                verify(changed, self.signature, self.signers, self.expected)
        crlf = self.raw.replace(b"\n", b"\r\n")
        self.assertEqual(verify(crlf, self.sign(crlf), self.signers, self.expected)["scope"].encode(), crlf)

    def test_ref_rule_and_signed_ref_binding(self):
        for ref in ["refs/heads/-x", "refs/heads/a//b", "refs/heads/./x", "refs/heads/x.lock", "refs/tags/v1"]:
            raw = (
                "---\n"
                + yaml.safe_dump({"schema_version": 1, **self.expected, **self.fixed, "ref": ref})
                + "---\nScope.\n"
            ).encode()
            with self.subTest(ref=ref), self.assertRaisesRegex(Rejected, "invalid scope ref"):
                document(raw, {k: v for k, v in self.expected.items() if k != "ref"})
        with self.assertRaisesRegex(Rejected, "another execution context"):
            document(self.raw, self.expected | {"ref": "refs/heads/other"})
        unrefd = {k: v for k, v in self.expected.items() if k != "ref"}
        self.assertEqual(verify(self.raw, self.signature, self.signers, unrefd)["context"]["ref"], "refs/heads/main")
        edited = self.raw.replace(b"refs/heads/main", b"refs/heads/other")
        with self.assertRaisesRegex(Rejected, "does not authenticate"):
            verify(edited, self.signature, self.signers, unrefd)

    def test_environment_is_ignored_and_the_root_is_always_infra(self):
        for environment in ["default", "production", "Anything"]:
            raw = (
                "---\n"
                + yaml.safe_dump({"schema_version": 1, **self.expected, **self.fixed, "environment": environment})
                + "---\nScope.\n"
            ).encode()
            with self.subTest(environment=environment):
                self.assertEqual(document(raw, self.expected)[0]["environment"], environment)
        for root in ["infra/production", "infra/", "other", ""]:
            raw = (
                "---\n"
                + yaml.safe_dump({"schema_version": 1, **self.expected, **self.fixed, "infrastructure_path": root})
                + "---\nScope.\n"
            ).encode()
            with self.subTest(root=root), self.assertRaisesRegex(Rejected, "infrastructure_path must be infra"):
                document(raw, self.expected)
        without = (
            "---\n"
            + yaml.safe_dump({"schema_version": 1, **self.expected, "infrastructure_path": "infra"})
            + "---\nScope.\n"
        ).encode()
        with self.assertRaisesRegex(Rejected, "frontmatter fields"):
            document(without, self.expected)
        with self.assertRaisesRegex(Rejected, "complete admitted scope context"):
            document(self.raw, self.expected | {"environment": "production"})

    def test_unadmitted_key_and_wrong_namespace_do_not_authorize(self):
        other = self.root / "other-key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(other)], check=True)
        wrong = b"owner " + other.with_suffix(".pub").read_bytes()
        with self.assertRaises(Rejected):
            verify(self.raw, self.signature, wrong, self.expected)
        result = subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", str(self.key), "-n", "another-product"],
            input=self.raw,
            capture_output=True,
            check=True,
        )
        with self.assertRaises(Rejected):
            verify(self.raw, result.stdout, self.signers, self.expected)

    def test_duplicate_extra_untyped_and_unbounded_scope_refused(self):
        for raw in [
            self.raw.replace(b"schema_version: 1", b"schema_version: 1\nschema_version: 1"),
            self.raw.replace(b"schema_version: 1", b"schema_version: true"),
            self.raw.replace(b"schema_version: 1", b"schema_version: 1\ncredentials: broad"),
            self.raw.replace(b"'123'", b"123"),
            b"x" * 16385,
            b"\xff",
            b"unsigned text",
        ]:
            with self.subTest(raw=raw[:80]), self.assertRaises(Rejected):
                document(raw, self.expected)

    def test_signed_scopes_reject_retired_issuer_fields(self):
        for version, retired in [
            (2, {"credentials": [], "adopt": {}, "provider_secret_inputs": []}),
            (3, {"tokens_sha256": "a" * 64}),
        ]:
            header = {"schema_version": version, **self.expected, **self.fixed}
            scope = ("---\n" + yaml.safe_dump(header) + "---\nManage project infrastructure.\n").encode()
            self.assertEqual(verify(scope, self.sign(scope), self.signers, self.expected)["context"], header)
            for field, value in retired.items():
                raw = (
                    "---\n" + yaml.safe_dump(header | {field: value}) + "---\nManage project infrastructure.\n"
                ).encode()
                with self.subTest(field=field), self.assertRaisesRegex(Rejected, "invalid scope frontmatter fields"):
                    verify(raw, self.sign(raw), self.signers, self.expected)

    def test_a_scope_of_schema_4_binds_the_same_run_and_leaves_the_reviewer_to_the_tenant(self):
        stacks = [*STACKS, {"id": "erp", "adapter": "odoo", "path": "infra/erp"}]
        header = {"schema_version": 4, **self.expected}
        raw = ("---\n" + yaml.safe_dump(header | {"stacks": stacks}) + "---\nScope.\n").encode()
        verified = verify(raw, self.sign(raw), self.signers, self.expected)
        self.assertEqual((verified["context"], verified["stacks"]), (header, stacks))
        self.assertEqual((verified["reviewer"], verified["exports"]), (None, {}))
        for name in self.expected:
            with self.subTest(field=name), self.assertRaisesRegex(Rejected, "another execution context"):
                document(raw, self.expected | {name: "another-context"})

    def test_optional_exports_frontmatter_validation_and_binding(self):
        base_header = {"schema_version": 3, **self.expected, **self.fixed}
        r1 = "age1" + "q" * 58
        r2 = "age1" + "p" * 58
        without = ("---\n" + yaml.safe_dump(base_header) + "---\nScope.\n").encode()
        verified_without = verify(without, self.sign(without), self.signers, self.expected)
        self.assertEqual(verified_without["exports"], {})
        self.assertEqual(verified_without["context"], base_header)

        valid_exports = {"dev_cred": [r1, r2], "default_empty": [], "default_null": None}
        with_exports = ("---\n" + yaml.safe_dump(base_header | {"exports": valid_exports}) + "---\nScope.\n").encode()
        verified = verify(with_exports, self.sign(with_exports), self.signers, self.expected)
        self.assertEqual(verified["context"], base_header)
        self.assertEqual(verified["exports"], {"dev_cred": [r1, r2], "default_empty": [], "default_null": []})

        empty_exports = ("---\n" + yaml.safe_dump(base_header | {"exports": {}}) + "---\nScope.\n").encode()
        self.assertEqual(verify(empty_exports, self.sign(empty_exports), self.signers, self.expected)["exports"], {})

        for bad in [
            None,
            [],
            "dev_cred",
            {"../escape": [r1]},
            {"a/b": [r1]},
            {".hidden": [r1]},
            {"1bad": [r1]},
            {"bad name": [r1]},
            {"ok": "not-a-list"},
            {"ok": ["not-age"]},
            {"ok": [r1, r1]},
            {"ok": [f"age1{'q' * 56}{i // 32}{'qpzry9x8gf2tvdw0s3jn54khce6mua7l'[i % 32]}" for i in range(65)]},
            {f"out_{i}": [] for i in range(65)},
        ]:
            raw = ("---\n" + yaml.safe_dump(base_header | {"exports": bad}) + "---\nScope.\n").encode()
            with self.subTest(bad=bad), self.assertRaises(Rejected):
                document(raw, self.expected)

    def test_optional_grants_frontmatter_is_validated_and_changes_nothing_the_workflow_uses(self):
        base_header = {"schema_version": 3, **self.expected, **self.fixed}
        grant = {
            "caller_owner_id": "456",
            "caller_repository_id": "124",
            "refs": ["refs/heads/main", "refs/tags/v1"],
            "events": ["push", "workflow_dispatch"],
            "workflows": ["example/caller/.github/workflows/release.yml@refs/heads/main"],
            "runner_environment": "github-hosted",
            "permissions": {"contents": "read"},
        }

        def scope(header):
            return ("---\n" + yaml.safe_dump(header) + "---\nScope.\n").encode()

        without, granted = scope(base_header), scope(base_header | {"grants": [grant]})
        plain = verify(without, self.sign(without), self.signers, self.expected)
        verified = verify(granted, self.sign(granted), self.signers, self.expected)
        # The broker enforces grants; a job's own authorization result has the same shape with or without them.
        self.assertEqual(set(verified), set(plain))
        self.assertEqual(verified["context"], plain["context"])
        self.assertEqual(document(granted, self.expected)[0]["grants"], [grant])
        write = grant | {"runner_environment": "self-hosted", "permissions": {"contents": "write", "packages": "read"}}
        workflows = grant | {"permissions": {"contents": "write", "workflows": "write"}}
        self.assertEqual(
            document(scope(base_header | {"grants": [grant, write, workflows]}), self.expected)[0]["grants"],
            [grant, write, workflows],
        )
        for message, bad in [
            ("nonempty grants list", []),
            ("nonempty grants list", grant),
            ("nonempty grants list", [grant] * 33),
            ("grant fields", [grant | {"environment": "production"}]),
            ("grant fields", [{name: value for name, value in grant.items() if name != "refs"}]),
            ("caller owner and repository IDs", [grant | {"caller_owner_id": 456}]),
            ("grant refs", [grant | {"refs": ["refs/heads/*"]}]),
            ("grant refs", [grant | {"refs": "refs/heads/main"}]),
            ("grant events", [grant | {"events": []}]),
            ("grant workflows", [grant | {"workflows": ["example/caller/.github/workflows/release.yml"]}]),
            ("runner_environment", [grant | {"runner_environment": "any"}]),
            ("grant permissions", [grant | {"permissions": {}}]),
            ("grant permissions", [grant | {"permissions": {"administration": "read"}}]),
            ("grant permissions", [grant | {"permissions": {"secrets": "read"}}]),
            ("workflows at write", [grant | {"permissions": {"workflows": "read"}}]),
            ("workflows at write", [grant | {"permissions": {"contents": "write", "workflows": "read"}}]),
            ("grant permissions", [grant | {"permissions": {"organization_secrets": "read"}}]),
            ("grant permissions", [grant | {"permissions": {"contents": "admin"}}]),
        ]:
            with self.subTest(bad=bad), self.assertRaisesRegex(Rejected, message):
                document(scope(base_header | {"grants": bad}), self.expected)

    def test_signed_preferences_and_conflicting_selection(self):
        entries = ["claude/sonnet:medium", "codex/astra:medium"]
        raw = self.raw.replace(b"---\n", b"---\n" + yaml.safe_dump({"reviewers": entries}).encode(), 1)
        signature = self.sign(raw)
        self.assertEqual(verify(raw, signature, self.signers, self.expected)["reviewer"], entries)
        with self.assertRaises(Rejected):
            verify(raw.replace(b"medium", b"high"), signature, self.signers, self.expected)
        with self.assertRaises(Rejected):
            document(
                raw.replace(b"reviewers:", b"reviewer: {adapter: claude, model: sonnet}\nreviewers:"), self.expected
            )

    def test_optional_reviewer_frontmatter_validation_and_tampering(self):
        base_header = {"schema_version": 3, **self.expected, **self.fixed}
        without = ("---\n" + yaml.safe_dump(base_header) + "---\nScope.\n").encode()
        verified_without = verify(without, self.sign(without), self.signers, self.expected)
        self.assertIsNone(verified_without["reviewer"])

        choice = {"adapter": "codex", "model": "gpt-5.4"}
        with_reviewer = ("---\n" + yaml.safe_dump(base_header | {"reviewer": choice}) + "---\nScope.\n").encode()
        sig = self.sign(with_reviewer)
        verified = verify(with_reviewer, sig, self.signers, self.expected)
        self.assertEqual(verified["reviewer"], choice)
        self.assertEqual(verified["context"], base_header)

        tampered = with_reviewer.replace(b"gpt-5.4", b"gpt-4.1")
        with self.assertRaisesRegex(Rejected, "exact document"):
            verify(tampered, sig, self.signers, self.expected)

        for bad in [
            None,
            [],
            "codex",
            {},
            {"adapter": "codex"},
            {"model": "gpt-5.4"},
            {"adapter": "codex", "model": ""},
            {"adapter": "codex", "model": "bad model"},
            {"adapter": "other", "model": "gpt-5.4"},
            {"adapter": "codex", "model": "gpt-5.4", "base_url": "https://llm.example.invalid"},
            {"adapter": "codex", "model": "gpt-5.4", "auth": "none"},
        ]:
            raw = ("---\n" + yaml.safe_dump(base_header | {"reviewer": bad}) + "---\nScope.\n").encode()
            with self.subTest(bad=bad), self.assertRaises(Rejected):
                document(raw, self.expected)

    @staticmethod
    def _fake_github(pr_head, base_sha, root_tree, infra_tree, blobs):
        class FakeGitHub:
            def run_identity(self, _env, _impl, op, *, workflow_repository, state_repository, config_commit):
                return {
                    "source_sha": pr_head,
                    "repository_id": "123",
                    "operation": op,
                    "workflow_repository": workflow_repository,
                    "state_repository": state_repository,
                    "config_commit": config_commit,
                }

            def get(self, path):
                if path.endswith("/git/ref/heads/main"):
                    return {"ref": "refs/heads/main", "object": {"sha": base_sha}}
                if path.endswith("/git/trees/" + base_sha):
                    return root_tree
                if "/git/trees/" in path:
                    return infra_tree
                if "/git/blobs/" in path:
                    return blobs[path.rsplit("/", 1)[1]]
                raise AssertionError(f"unexpected path {path}")

        return FakeGitHub()

    @staticmethod
    def _git_blob_oid(raw_bytes):
        return hashlib.sha1(f"blob {len(raw_bytes)}\0".encode() + raw_bytes).hexdigest()

    @classmethod
    def _base_scope_github(cls, pr_head, raw_bytes, sig_bytes, base_sha="1" * 40):
        infra_sha = "2" * 40
        scope_sha = cls._git_blob_oid(raw_bytes)
        sig_sha = cls._git_blob_oid(sig_bytes)
        return cls._fake_github(
            pr_head,
            base_sha,
            {"truncated": False, "tree": [{"path": "infra", "mode": "040000", "type": "tree", "sha": infra_sha}]},
            {
                "truncated": False,
                "tree": [
                    {"path": "scope.md", "mode": "100644", "type": "blob", "size": len(raw_bytes), "sha": scope_sha},
                    {"path": "scope.md.sig", "mode": "100644", "type": "blob", "size": len(sig_bytes), "sha": sig_sha},
                ],
            },
            {
                scope_sha: {"encoding": "base64", "content": base64.b64encode(raw_bytes).decode()},
                sig_sha: {"encoding": "base64", "content": base64.b64encode(sig_bytes).decode()},
            },
        )

    def test_pr_replay_safeguard_and_cross_gate_binding_stability(self):
        base_header = {"schema_version": 3, **self.expected, **self.fixed, "stacks": STACKS}
        scope_a = (
            "---\n"
            + yaml.safe_dump(base_header | {"reviewer": {"adapter": "claude", "model": "claude-opus-5-5"}})
            + "---\nScope A.\n"
        ).encode()
        sig_a = self.sign(scope_a)
        scope_b = (
            "---\n"
            + yaml.safe_dump(base_header | {"reviewer": {"adapter": "codex", "model": "gpt-5.4"}})
            + "---\nScope B.\n"
        ).encode()
        sig_b = self.sign(scope_b)

        with tempfile.TemporaryDirectory() as area:
            root = Path(area)
            scope = root / "infra/scope.md"
            scope.parent.mkdir(parents=True)
            scope.write_bytes(scope_b)
            scope.with_suffix(".md.sig").write_bytes(sig_b)

            def git(*args):
                return (
                    subprocess.check_output(
                        [
                            "git",
                            "-C",
                            str(root),
                            "-c",
                            "user.name=Test",
                            "-c",
                            "user.email=test@example.invalid",
                            "-c",
                            "commit.gpgsign=false",
                            *args,
                        ],
                        stderr=subprocess.DEVNULL,
                    )
                    .decode()
                    .strip()
                )

            git("init", "-q")
            git("add", ".")
            git("commit", "-qm", "replayed-scope-b")
            pr_head = git("rev-parse", "HEAD")

            cfg = TenantConfig(
                state_repository="example/infra-state",
                config_commit="e" * 40,
                allowed_signers=self.signers,
                workflow_repository="chispa-sideral/infra-workflows",
                recovery_recipient=None,
                reviewer_adapter="claude",
                reviewer_model="claude-sonnet-5-5",
                files={},
                reviewer_allowed=(("claude", "claude-opus-5-5"), ("codex", "gpt-5.4")),
            )
            pr_env = {
                "INFRA_IMPLEMENTATION_SHA": "b" * 40,
                "INFRA_OPERATION": "preview",
                "GITHUB_REPOSITORY": "example/project",
                "INFRA_CONSUMER": str(root),
                "GITHUB_REPOSITORY_OWNER_ID": "456",
                "GITHUB_BASE_REF": "main",
                "GITHUB_REF": "refs/pull/7/merge",
            }
            # PR replays validly signed scope_b (codex), but admitted base has scope_a (claude-opus-5-5).
            gh_a = self._base_scope_github(pr_head, scope_a, sig_a, base_sha="1" * 40)
            _, grant_pr, binding_pr = authorize(pr_env, gh_a, cfg, require_binding=False)
            self.assertEqual(grant_pr["reviewer"], {"adapter": "codex", "model": "gpt-5.4"})
            self.assertEqual(grant_pr["effective_reviewer"], {"adapter": "claude", "model": "claude-opus-5-5"})

            entries = ["claude/claude-opus-5-5:medium", "codex/gpt-5.4:high"]
            ordered = ("---\n" + yaml.safe_dump(base_header | {"reviewers": entries}) + "---\nScope.\n").encode()
            base = self._base_scope_github(pr_head, ordered, self.sign(ordered), base_sha="3" * 40)
            _, grant, binding = authorize(pr_env, base, cfg, require_binding=False)
            self.assertEqual(grant["effective_reviewer"], entries)
            self.assertNotEqual(binding, binding_pr)

            # Unrelated commit advances base_sha while keeping scope_a -> binding stays stable across gates.
            gh_a_advanced = self._base_scope_github(pr_head, scope_a, sig_a, base_sha="9" * 40)
            _, grant_scope_gate, binding_scope_gate = authorize(
                pr_env | {"INFRA_AUTHORIZATION_BINDING": binding_pr}, gh_a_advanced, cfg, require_binding=True
            )
            self.assertEqual(binding_scope_gate, binding_pr)
            self.assertEqual(grant_scope_gate["effective_reviewer"], grant_pr["effective_reviewer"])

            # Mid-run base-branch reviewer change -> scope-gate fails closed on authorization binding mismatch.
            gh_b = self._base_scope_github(pr_head, scope_b, sig_b, base_sha="8" * 40)
            with self.assertRaisesRegex(Rejected, "authorization differs"):
                authorize(pr_env | {"INFRA_AUTHORIZATION_BINDING": binding_pr}, gh_b, cfg, require_binding=True)

            # Post-merge push (non-PR) activates scope_b's reviewer directly.
            push_env = pr_env | {"INFRA_OPERATION": "apply", "GITHUB_REF": "refs/heads/main"}
            gh_push = self._base_scope_github(pr_head, scope_b, sig_b, base_sha=pr_head)
            _, grant_push, _ = authorize(push_env, gh_push, cfg, require_binding=False)
            self.assertEqual(grant_push["effective_reviewer"], {"adapter": "codex", "model": "gpt-5.4"})

            # First-time onboarding: no infra/ directory OR neither scope file on base -> effective_reviewer is None.
            for root_tree, infra_tree in [
                ({"truncated": False, "tree": [{"path": "README.md", "mode": "100644", "type": "blob"}]}, {}),
                (
                    {
                        "truncated": False,
                        "tree": [{"path": "infra", "mode": "040000", "type": "tree", "sha": "2" * 40}],
                    },
                    {"truncated": False, "tree": [{"path": "main.tf", "mode": "100644", "type": "blob"}]},
                ),
            ]:
                gh_onboard = self._fake_github(pr_head, "1" * 40, root_tree, infra_tree, {})
                _, grant_onboard, _ = authorize(pr_env, gh_onboard, cfg, require_binding=False)
                self.assertIsNone(grant_onboard["effective_reviewer"])

    def test_prose_limit_applies_to_the_submitted_scope_in_bytes_on_pr_and_push(self):
        header = {"schema_version": 3, **self.expected, **self.fixed, "stacks": STACKS}

        def scope(prose, **extra):
            raw = ("---\n" + yaml.safe_dump(header | extra) + "---\n" + prose).encode()
            return raw, self.sign(raw)

        short = scope("x" * PROSE_LIMIT)
        over = scope("x" * (PROSE_LIMIT + 1))
        recipient = "age1" + "q" * 58
        exports = {f"credential_{index}": [recipient] for index in range(64)}
        cases = {
            "at the limit": (short, True),
            "one byte over": (over, False),
            "characters under, bytes over": (scope("é" * (PROSE_LIMIT // 2 + 1)), False),
            "large frontmatter": (scope("x" * PROSE_LIMIT, exports=exports), True),
        }
        cfg = TenantConfig(
            state_repository="example/infra-state",
            config_commit="e" * 40,
            allowed_signers=self.signers,
            workflow_repository="chispa-sideral/infra-workflows",
            recovery_recipient=None,
            reviewer_adapter="claude",
            reviewer_model="",
            files={},
        )
        for name, (submitted, accepted) in cases.items():
            with tempfile.TemporaryDirectory() as area:
                path = Path(area) / "infra/scope.md"
                path.parent.mkdir()
                path.write_bytes(submitted[0])
                path.with_suffix(".md.sig").write_bytes(submitted[1])
                git = ["git", "-C", area, "-c", "user.name=Test", "-c", "user.email=test@example.invalid"]
                subprocess.run([*git, "init", "-q"], check=True)
                subprocess.run([*git, "add", "."], check=True)
                subprocess.run([*git, "-c", "commit.gpgsign=false", "commit", "-qm", "scope"], check=True)
                head = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
                env = {
                    "INFRA_IMPLEMENTATION_SHA": "b" * 40,
                    "GITHUB_REPOSITORY": "example/project",
                    "INFRA_CONSUMER": area,
                    "GITHUB_REPOSITORY_OWNER_ID": "456",
                    "GITHUB_BASE_REF": "main",
                }
                runs = {
                    # The admitted base is over the limit: only the submitted scope decides.
                    "preview": ("refs/pull/7/merge", self._base_scope_github(head, *over, base_sha="1" * 40)),
                    "apply": ("refs/heads/main", self._base_scope_github(head, *submitted, base_sha=head)),
                }
                for operation, (ref, github) in runs.items():
                    run = env | {"INFRA_OPERATION": operation, "GITHUB_REF": ref}
                    with self.subTest(name, operation=operation):
                        if accepted:
                            authorize(run, github, cfg)
                        else:
                            with self.assertRaisesRegex(Rejected, r"has \d+ bytes of prose .* limit is 6144\."):
                                authorize(run, github, cfg)

    def test_a_run_needs_signed_stacks_but_the_admitted_base_may_predate_them(self):
        header = {"schema_version": 3, **self.expected, **self.fixed}
        before = ("---\n" + yaml.safe_dump(header) + "---\nScope.\n").encode()
        after = ("---\n" + yaml.safe_dump(header | {"stacks": STACKS}) + "---\nScope.\n").encode()
        self.assertIsNone(verify(before, self.sign(before), self.signers, self.expected)["stacks"])
        cfg = TenantConfig(
            state_repository="example/infra-state",
            config_commit="e" * 40,
            allowed_signers=self.signers,
            workflow_repository="chispa-sideral/infra-workflows",
            recovery_recipient=None,
            reviewer_adapter="claude",
            reviewer_model="",
            files={},
        )
        for submitted, accepted in [(after, True), (before, False)]:
            with self.subTest(accepted=accepted), tempfile.TemporaryDirectory() as area:
                path = Path(area) / "infra/scope.md"
                path.parent.mkdir()
                path.write_bytes(submitted)
                path.with_suffix(".md.sig").write_bytes(self.sign(submitted))
                git = ["git", "-C", area, "-c", "user.name=Test", "-c", "user.email=test@example.invalid"]
                subprocess.run([*git, "init", "-q"], check=True)
                subprocess.run([*git, "add", "."], check=True)
                subprocess.run([*git, "-c", "commit.gpgsign=false", "commit", "-qm", "scope"], check=True)
                head = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
                env = {
                    "INFRA_IMPLEMENTATION_SHA": "b" * 40,
                    "INFRA_OPERATION": "preview",
                    "GITHUB_REPOSITORY": "example/project",
                    "INFRA_CONSUMER": area,
                    "GITHUB_REPOSITORY_OWNER_ID": "456",
                    "GITHUB_BASE_REF": "main",
                    "GITHUB_REF": "refs/pull/7/merge",
                }
                github = self._base_scope_github(head, before, self.sign(before))
                if accepted:
                    self.assertEqual(authorize(env, github, cfg)[1]["stacks"], STACKS)
                else:
                    with self.assertRaisesRegex(Rejected, "must declare `stacks`"):
                        authorize(env, github, cfg)

    def test_base_scope_from_github_fails_closed_on_ambiguous_or_tampered_trees(self):
        scope_oid = self._git_blob_oid(self.raw)
        sig_oid = self._git_blob_oid(self.signature)
        bad_cases = [
            # Truncated tree or missing truncated flag
            self._fake_github("0" * 40, "1" * 40, {"truncated": True, "tree": []}, {}, {}),
            self._fake_github("0" * 40, "1" * 40, {"tree": []}, {}, {}),
            # Malformed nested path or duplicate paths in non-recursive tree
            self._fake_github(
                "0" * 40,
                "1" * 40,
                {"truncated": False, "tree": [{"path": "infra/scope.md", "mode": "100644", "type": "blob"}]},
                {},
                {},
            ),
            self._fake_github(
                "0" * 40,
                "1" * 40,
                {
                    "truncated": False,
                    "tree": [
                        {"path": "README.md", "mode": "100644", "type": "blob"},
                        {"path": "README.md", "mode": "100644", "type": "blob"},
                    ],
                },
                {},
                {},
            ),
            # Symlink infra entry
            self._fake_github(
                "0" * 40,
                "1" * 40,
                {"truncated": False, "tree": [{"path": "infra", "mode": "120000", "type": "blob", "sha": "2" * 40}]},
                {},
                {},
            ),
            # Scope present without signature
            self._fake_github(
                "0" * 40,
                "1" * 40,
                {"truncated": False, "tree": [{"path": "infra", "mode": "040000", "type": "tree", "sha": "2" * 40}]},
                {
                    "truncated": False,
                    "tree": [{"path": "scope.md", "mode": "100644", "type": "blob", "size": 10, "sha": "3" * 40}],
                },
                {},
            ),
            # Blob size mismatch against tree entry
            self._fake_github(
                "0" * 40,
                "1" * 40,
                {"truncated": False, "tree": [{"path": "infra", "mode": "040000", "type": "tree", "sha": "2" * 40}]},
                {
                    "truncated": False,
                    "tree": [
                        {
                            "path": "scope.md",
                            "mode": "100644",
                            "type": "blob",
                            "size": len(self.raw) + 1,
                            "sha": scope_oid,
                        },
                        {
                            "path": "scope.md.sig",
                            "mode": "100644",
                            "type": "blob",
                            "size": len(self.signature),
                            "sha": sig_oid,
                        },
                    ],
                },
                {
                    scope_oid: {"encoding": "base64", "content": base64.b64encode(self.raw).decode()},
                    sig_oid: {"encoding": "base64", "content": base64.b64encode(self.signature).decode()},
                },
            ),
            # Blob OID mismatch (e.g. substituted previously valid signed blob)
            self._fake_github(
                "0" * 40,
                "1" * 40,
                {"truncated": False, "tree": [{"path": "infra", "mode": "040000", "type": "tree", "sha": "2" * 40}]},
                {
                    "truncated": False,
                    "tree": [
                        {"path": "scope.md", "mode": "100644", "type": "blob", "size": len(self.raw), "sha": "a" * 40},
                        {
                            "path": "scope.md.sig",
                            "mode": "100644",
                            "type": "blob",
                            "size": len(self.signature),
                            "sha": sig_oid,
                        },
                    ],
                },
                {
                    "a" * 40: {"encoding": "base64", "content": base64.b64encode(self.raw).decode()},
                    sig_oid: {"encoding": "base64", "content": base64.b64encode(self.signature).decode()},
                },
            ),
            # Tampered base scope signature
            self._base_scope_github("0" * 40, self.raw + b"tampered", self.signature),
        ]
        for gh_bad in bad_cases:
            with self.subTest(gh_bad=gh_bad), self.assertRaises(Rejected):
                base_scope_from_github(gh_bad, "example/project", "1" * 40, self.signers, self.expected)

    def test_commit_blobs_override_dirty_working_authority_and_require_binding_downstream(self):
        with tempfile.TemporaryDirectory() as area:
            root = Path(area)
            scope = root / "infra/scope.md"
            scope.parent.mkdir(parents=True)
            scope.write_bytes(self.raw)
            scope.with_suffix(".md.sig").write_bytes(self.signature)

            def git(*args):
                return (
                    subprocess.check_output(["git", "-C", str(root), *args], stderr=subprocess.DEVNULL).decode().strip()
                )

            git("init", "-q")
            git("add", ".")
            git(
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "fixture",
            )
            revision = git("rev-parse", "HEAD")
            scope.write_text("dirty and unapproved")
            grant = from_commit(root, revision, self.signers, self.expected)
            self.assertEqual(grant["scope"].encode(), self.raw)

            cfg = TenantConfig(
                state_repository="chispa-sideral/infra-state",
                config_commit="e" * 40,
                allowed_signers=self.signers,
                workflow_repository="chispa-sideral/infra-workflows",
                recovery_recipient=None,
                reviewer_adapter="claude",
                reviewer_model="",
                files={},
            )
            env = {
                "INFRA_IMPLEMENTATION_SHA": "b" * 40,
                "INFRA_OPERATION": "apply",
                "GITHUB_REPOSITORY": "example/project",
                "INFRA_CONSUMER": str(root),
                "GITHUB_REPOSITORY_OWNER_ID": "456",
                "GITHUB_REF": "refs/heads/main",
            }

            class GitHub:
                head = revision
                tree = []

                def run_identity(self, _env, _impl, _op, *, workflow_repository, state_repository, config_commit):
                    return {
                        "source_sha": revision,
                        "repository_id": "123",
                        "operation": "apply",
                        "workflow_repository": workflow_repository,
                        "state_repository": state_repository,
                        "config_commit": config_commit,
                    }

                def get(self, path):
                    if "/git/trees/" in path:
                        return {"tree": self.tree}
                    return {"ref": "refs/heads/main", "object": {"sha": self.head}}

            github = GitHub()
            _, admitted, binding = authorize(env, github, cfg, require_binding=False)
            self.assertEqual(admitted["signed_scope"]["scope_sha256"], grant["scope_sha256"])
            self.assertTrue(binding)
            # Downstream stages must require non-empty matching binding and config commit.
            with self.assertRaisesRegex(Rejected, "authorization differs"):
                authorize(env, github, cfg, require_binding=True)
            self.assertEqual(
                authorize(env | {"INFRA_AUTHORIZATION_BINDING": binding}, github, cfg, require_binding=True)[2], binding
            )
            cfg_other_commit = replace(cfg, config_commit="f" * 40)
            with self.assertRaisesRegex(Rejected, "authorization differs"):
                authorize(
                    env | {"INFRA_AUTHORIZATION_BINDING": binding}, github, cfg_other_commit, require_binding=True
                )

            with self.assertRaisesRegex(Rejected, "another execution context"):
                authorize(env | {"GITHUB_REPOSITORY_OWNER_ID": "789"}, github, cfg)
            with self.assertRaisesRegex(Rejected, "outside standing authority"):
                authorize(env | {"GITHUB_REF": "refs/heads/other"}, github, cfg)
            with self.assertRaisesRegex(Rejected, "outside standing authority"):
                authorize(
                    env | {"INFRA_OPERATION": "preview", "GITHUB_REF": "refs/pull/1/merge", "GITHUB_BASE_REF": "other"},
                    github,
                    cfg,
                )
            github.head = "c" * 40
            with self.assertRaisesRegex(Rejected, "reviewed infrastructure changed"):
                authorize(env, github, cfg)
            github.tree = [{"path": "infra", "type": "tree", "sha": git("rev-parse", revision + ":infra")}]
            self.assertEqual(authorize(env, github, cfg)[2], binding)
            scope.unlink()
            scope.symlink_to("outside")
            git("add", ".")
            git(
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "symlink",
            )
            with self.assertRaisesRegex(Rejected, "regular Git blobs"):
                from_commit(root, git("rev-parse", "HEAD"), self.signers, self.expected)


KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMdsSyntheticKeyForTestsOnly000000000000000"


class AuthorityTests(unittest.TestCase):
    def test_load_needs_a_checkout_and_valid_repository(self):
        valid = f'owner namespaces="infra-workflows-scope" {KEY}\n'.encode()
        with self.assertRaisesRegex(Rejected, "consumer checkout required"):
            load(valid, "example/consumer")
        for repository in ["../project", "example/..", "example"]:
            with self.subTest(repository=repository), self.assertRaises(Rejected):
                load(valid, repository, consumer="/nonexistent")

    def test_parse_signers_refuses_empty_comment_only_and_unscoped_entries(self):
        for empty in [b"", b"# only comment\n"]:
            with self.subTest(empty=empty), self.assertRaises(Rejected):
                parse_signers(empty)
        good = f'# owners\nann namespaces="infra-workflows-scope" {KEY}'.encode()
        self.assertTrue(parse_signers(good).endswith(b"\n"))
        scoped = 'carl namespaces="infra-workflows-scope" '
        for entry in [
            "carl " + KEY,
            'carl cert-authority,namespaces="infra-workflows-scope" ' + KEY,
            'carl namespaces="git" ' + KEY,
            scoped + "cert-authority " + KEY,
            scoped + "garbage zz",
            "\x1f#x " + KEY,
            "\x0c#x " + KEY,
            "\x1f" + scoped + KEY,
            " " + scoped + KEY,
            scoped + KEY + "\r",
        ]:
            with self.subTest(entry=entry), self.assertRaises(Rejected):
                parse_signers(entry.encode() + b"\n")
        with self.assertRaises(Rejected):
            parse_signers(b"\xff\n")


if __name__ == "__main__":
    unittest.main()
