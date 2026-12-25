"""Run/source provenance, fresh attempts and unsafe checkout refusal."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from infra_workflow.contracts import Rejected, Superseded
from infra_workflow.github import GitHub, snapshot, source_modes

WF_REPO = "chispa-sideral/infra-workflows"
STATE_REPO = "chispa-sideral/infra-state"
CONFIG_SHA = "e" * 40
WF_REF = f"{WF_REPO}/.github/workflows/infra.yml@refs/tags/v1"


class GitHubTests(unittest.TestCase):
    def test_write_sends_objects_as_given_and_text_as_a_comment_body(self):
        client = GitHub("offline-github-token")
        with patch("infra_workflow.github.json_request") as transport:
            client.write("repos/owner/consumer/labels", {"name": "example"})
            self.assertEqual(transport.call_args.args[2], {"name": "example"})
            client.write("repos/owner/consumer/issues/12/comments", "Comment")
            self.assertEqual(transport.call_args.args[2], {"body": "Comment"})

    def test_run_identity_refuses_substituted_caller_source_workflow_event_and_attempt(self):
        env = dict(
            GITHUB_REPOSITORY="owner/consumer",
            GITHUB_REPOSITORY_ID="123",
            GITHUB_REPOSITORY_OWNER_ID="456",
            GITHUB_RUN_ID="7",
            GITHUB_RUN_ATTEMPT="1",
            GITHUB_EVENT_NAME="workflow_dispatch",
            GITHUB_REF="refs/heads/main",
            INFRA_SOURCE_SHA="a" * 40,
            INFRA_WORKFLOW_REF=WF_REF,
        )
        run = {
            "repository": {"id": 123, "owner": {"id": 456}},
            "run_attempt": 1,
            "event": "workflow_dispatch",
            "head_sha": "a" * 40,
            "head_branch": "main",
            "referenced_workflows": [{"path": WF_REF, "sha": "b" * 40}],
        }
        client = GitHub("offline")
        kw = dict(workflow_repository=WF_REPO, state_repository=STATE_REPO, config_commit=CONFIG_SHA)
        with patch.object(client, "get", return_value=run):
            identity = client.run_identity(env, "b" * 40, "apply", **kw)
            self.assertEqual(identity["workflow_sha"], "b" * 40)
            self.assertEqual(identity["workflow_repository"], WF_REPO)
            self.assertEqual(identity["state_repository"], STATE_REPO)
            self.assertEqual(identity["config_commit"], CONFIG_SHA)
        with patch.object(client, "get", return_value=run | {"event": "schedule"}):
            self.assertEqual(
                client.run_identity(env | {"GITHUB_EVENT_NAME": "schedule"}, "b" * 40, "apply", **kw)["operation"],
                "apply",
            )
        for update in [
            {"run_attempt": 2},
            {"head_sha": "d" * 40},
            {"referenced_workflows": []},
            {"referenced_workflows": [{"path": WF_REF, "sha": "b" * 40}, {"path": WF_REF, "sha": "b" * 40}]},
            {
                "referenced_workflows": [
                    {"path": "other/infra-workflows/.github/workflows/infra.yml@v1", "sha": "b" * 40}
                ]
            },
            {"event": "pull_request_target"},
            {"head_branch": "other"},
            {"repository": {"id": 999, "owner": {"id": 456}}},
            {"repository": {"id": 123, "owner": {"id": 999}}},
        ]:
            with self.subTest(update=update), patch.object(client, "get", return_value=run | update):
                with self.assertRaises(Rejected):
                    client.run_identity(env, "b" * 40, "apply", **kw)
        for bad_ref in [
            "",
            f"{WF_REPO}/.github/workflows/infra.yml@",
            "other/infra-workflows/.github/workflows/infra.yml@v1",
        ]:
            with (
                self.subTest(bad_ref=bad_ref),
                patch.object(client, "get", return_value=run),
                self.assertRaises(Rejected),
            ):
                client.run_identity(env | {"INFRA_WORKFLOW_REF": bad_ref}, "b" * 40, "apply", **kw)
        with patch.object(client, "get", return_value=run):
            with self.assertRaises(Rejected):
                client.run_identity(env, "mutable-main", "apply", **kw)

    def test_pr_preview_requires_live_same_repository_head_and_never_allows_apply(self):
        with tempfile.TemporaryDirectory() as area:
            event = Path(area) / "event.json"
            event.write_text(json.dumps({"number": 12}))
            env = dict(
                GITHUB_REPOSITORY="owner/consumer",
                GITHUB_REPOSITORY_ID="123",
                GITHUB_REPOSITORY_OWNER_ID="456",
                GITHUB_RUN_ID="7",
                GITHUB_RUN_ATTEMPT="1",
                GITHUB_EVENT_NAME="pull_request",
                GITHUB_REF="refs/pull/12/merge",
                GITHUB_BASE_REF="main",
                GITHUB_EVENT_PATH=str(event),
                INFRA_SOURCE_SHA="a" * 40,
                INFRA_WORKFLOW_REF=WF_REF,
            )
            run = {
                "repository": {"id": 123, "owner": {"id": 456}},
                "run_attempt": 1,
                "event": "pull_request",
                "head_sha": "a" * 40,
                "head_branch": "feature",
                "referenced_workflows": [{"path": WF_REF, "sha": "b" * 40}],
            }
            pr = {
                "state": "open",
                "title": "Desired change",
                "body": "Consumer context",
                "head": {"repo": {"id": 123}, "sha": "a" * 40},
                "base": {"repo": {"id": 123}, "ref": "main"},
            }
            client = GitHub("offline")
            kw = dict(workflow_repository=WF_REPO, state_repository=STATE_REPO, config_commit=CONFIG_SHA)
            with patch.object(client, "get", side_effect=[run, pr]):
                identity = client.run_identity(env, "b" * 40, "preview", **kw)
                self.assertEqual(identity["operation"], "preview")
                self.assertEqual((client.pull_request_context or {})["body"], "Consumer context")
            moved = {"head": {"repo": {"id": 123}, "sha": "d" * 40}}
            with patch.object(client, "get", side_effect=[run, pr | moved]), self.assertRaises(Superseded):
                client.run_identity(env, "b" * 40, "preview", **kw)
            # A moved head excuses nothing else: any other mismatch is the same rejection with and without it.
            pull_request = "only current same-repository pull requests may preview"
            provenance = "shared workflow provenance missing or ambiguous"
            for sha in ["a" * 40, "d" * 40]:
                live = pr | {"head": {"repo": {"id": 123}, "sha": sha}}
                for case, message, changed_run, changed_pr, changed_env, operation in [
                    ("closed", pull_request, {}, {"state": "closed"}, {}, "preview"),
                    ("fork", pull_request, {}, {"head": {"repo": {"id": 999}, "sha": sha}}, {}, "preview"),
                    ("base", pull_request, {}, {"base": {"repo": {"id": 123}, "ref": "other"}}, {}, "preview"),
                    ("ref", pull_request, {}, {}, {"GITHUB_REF": "refs/heads/main"}, "preview"),
                    ("apply", pull_request, {}, {}, {}, "apply"),
                    ("provenance", provenance, {"referenced_workflows": []}, {}, {}, "preview"),
                ]:
                    with (
                        self.subTest(case=case, sha=sha),
                        patch.object(client, "get", side_effect=[run | changed_run, live | changed_pr]),
                        self.assertRaisesRegex(Rejected, message) as refused,
                    ):
                        client.run_identity(env | changed_env, "b" * 40, operation, **kw)
                    self.assertNotIsInstance(refused.exception, Superseded)
            for sha in ["", None, "d" * 39]:
                unknown = pr | {"head": {"repo": {"id": 123}, "sha": sha}}
                with (
                    self.subTest(sha=sha),
                    patch.object(client, "get", side_effect=[run, unknown]),
                    self.assertRaisesRegex(Rejected, pull_request) as refused,
                ):
                    client.run_identity(env, "b" * 40, "preview", **kw)
                self.assertNotIsInstance(refused.exception, Superseded)

    def test_snapshot_refuses_ignored_untracked_changed_and_symlinked_source(self):
        with tempfile.TemporaryDirectory() as area:
            root = Path(area)

            def git(*args):
                return subprocess.check_output(["git", "-C", area, *args], stderr=subprocess.DEVNULL).decode().strip()

            git("init")
            git("config", "user.name", "Offline test")
            git("config", "user.email", "offline@example.test")
            (root / "infra").mkdir()
            (root / "infra/main.tf").write_text("reviewed")
            (root / ".gitignore").write_text("ignored\n")
            (root / "infra/script.py").write_text("print('reviewed')\n")
            (root / "infra/script.py").chmod(0o755)
            git("add", ".")
            git("commit", "-m", "Fixture")
            sha = git("rev-parse", "HEAD")
            self.assertEqual(snapshot(root, sha)["infra/main.tf"], "reviewed")
            self.assertEqual(source_modes(root)["infra/script.py"], "100755")
            from infra_workflow.execution import execution_copy

            with tempfile.TemporaryDirectory() as copy_area:
                copy = execution_copy(
                    {"sources": snapshot(root, sha), "specification": {"source_modes": source_modes(root)}},
                    Path(copy_area) / "execution",
                )
                self.assertEqual((copy / "infra/script.py").stat().st_mode & 0o777, 0o755)
                self.assertEqual((copy / "infra/main.tf").stat().st_mode & 0o777, 0o644)
            for name in ["untracked", "ignored"]:
                (root / name).write_text("unreviewed")
                with self.assertRaises(Rejected):
                    snapshot(root, sha)
                (root / name).unlink()
            (root / "infra/main.tf").write_text("changed")
            with self.assertRaises(Rejected):
                snapshot(root, sha)
            git("checkout", "--", "infra/main.tf")
            (root / "link").symlink_to(root / "infra/main.tf")
            git("add", "link")
            git("commit", "-m", "Symlink")
            with self.assertRaises(Rejected):
                snapshot(root, git("rev-parse", "HEAD"))
