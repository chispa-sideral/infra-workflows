"""Review packet custody and both reviewer adapters (claude, codex)."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from shared import reviewer
from shared.config import TenantConfig, parse_settings
from shared.contracts import Rejected, encoded, sha256
from shared.review import packet
from shared.runtime import Bootstrap

IDENTITY = dict(
    repository_id="123",
    source_sha="a" * 40,
    implementation_sha="b" * 40,
    workflow_sha="c" * 40,
    workflow_repository="chispa-sideral/infra-workflows",
    state_repository="chispa-sideral/infra-state",
    config_commit="e" * 40,
    run_id="17",
    run_attempt="2",
    operation="preview",
    operation_id="fixture",
)


def make_boot():
    return Bootstrap("chispa-sideral/infra-state", "AGE-SECRET-KEY-1FAKE", "123", "PEM", "age1fake", "A" * 44)


def make_config(adapter, model="", files=None):
    return TenantConfig(
        state_repository="chispa-sideral/infra-state",
        config_commit="e" * 40,
        allowed_signers=b"",
        workflow_repository="chispa-sideral/infra-workflows",
        recovery_recipient=None,
        reviewer_adapter=adapter,
        reviewer_model=model,
        files=files or {},
    )


class ReviewerCustodyTests(unittest.TestCase):
    def test_claude_adapter_uses_only_config_reviewer_secret_and_never_writes_it_to_packet(self):
        prepared = {"phase": "source", "sources": {"infra/main.tf": "# source"}}
        cfg = make_config("claude", model="claude-sonnet-4-6", files={"reviewer.sops.json": b"enc"})
        with (
            tempfile.TemporaryDirectory() as area,
            patch.dict(os.environ, {"INFRA_REVIEW_PHASE": "source"}),
            patch.object(
                reviewer, "context", return_value=(os.environ, prepared, Path(area), "authorization", make_boot(), cfg)
            ),
            patch.object(reviewer, "_load_reviewer_secrets", return_value={"claude_oauth_token": "fake-model-key"}),
            patch.object(reviewer, "output") as output,
            patch("builtins.print"),
        ):
            reviewer.prepare_review()
            for file in Path(area).iterdir():
                self.assertNotIn("fake-model-key", file.read_text())
            output.assert_any_call("adapter", "claude")
            output.assert_any_call("claude_oauth_token", "fake-model-key")
            output.assert_any_call("config_commit", "e" * 40)
            output.assert_any_call("authorization", "authorization")
            output.assert_any_call("packet_sha256", sha256((Path(area) / "review-packet.json").read_bytes()))

    def test_codex_adapter_prepares_api_key_and_schema_without_leaking_key(self):
        prepared = {"phase": "source", "sources": {"infra/main.tf": "# source"}}
        cfg = make_config("codex", model="gpt-5.4", files={"reviewer.sops.json": b"enc"})
        with (
            tempfile.TemporaryDirectory() as area,
            patch.dict(os.environ, {"INFRA_REVIEW_PHASE": "source"}),
            patch.object(
                reviewer, "context", return_value=(os.environ, prepared, Path(area), "authorization", make_boot(), cfg)
            ),
            patch.object(reviewer, "_load_reviewer_secrets", return_value={"openai_api_key": "sk-codex-secret"}),
            patch.object(reviewer, "output") as output,
            patch("builtins.print"),
        ):
            reviewer.prepare_review()
            for file in Path(area).iterdir():
                self.assertNotIn("sk-codex-secret", file.read_text())
            output.assert_any_call("adapter", "codex")
            output.assert_any_call("model", "gpt-5.4")
            output.assert_any_call("openai_api_key", "sk-codex-secret")

    def test_retired_github_models_adapter_is_rejected(self):
        with self.assertRaisesRegex(Rejected, "unsupported reviewer adapter"):
            parse_settings(json.dumps({"reviewer": {"adapter": "github-models"}}).encode())

    def test_decide_validates_both_adapters_and_checks_packet_digest(self):
        prepared = packet(
            "source", IDENTITY, {"stacks": [{"id": "default"}]}, {"scope": "approved"}, {"infra/main.tf": "# source"}
        )
        decision = dict(decision="approve", safety_assessment="Safe", reasons=["Reviewed source"])
        for adapter, extra_env in [
            ("claude", {"INFRA_CLAUDE_CONCLUSION": "success", "INFRA_CLAUDE_OUTPUT": json.dumps(decision)}),
            ("codex", {"INFRA_CODEX_CONCLUSION": "success", "INFRA_CODEX_OUTPUT": json.dumps(decision)}),
        ]:
            with self.subTest(adapter=adapter), tempfile.TemporaryDirectory() as root:
                area = Path(root) / "infra-fixture"
                area.mkdir()
                path = area / "review-packet.json"
                path.write_bytes(encoded(prepared))
                env = (
                    dict(
                        RUNNER_TEMP=root,
                        INFRA_REVIEW_AREA=str(area),
                        INFRA_REVIEW_PACKET_SHA256=sha256(path.read_bytes()),
                        INFRA_REVIEW_PHASE="source",
                        INFRA_REVIEW_ADAPTER=adapter,
                        INFRA_REVIEW_MODEL="test-model",
                        GITHUB_RUN_ID="17",
                        GITHUB_RUN_ATTEMPT="2",
                    )
                    | extra_env
                )
                with patch.dict(os.environ, env, clear=True), patch.object(reviewer, "output") as output:
                    reviewer.decide()
                    output.assert_any_call("binding", prepared["binding"])
                    record = json.loads((area / "decision.json").read_text())
                    self.assertEqual(record["reviewer"], f"{adapter}:test-model")
                    with (
                        patch.dict(os.environ, {"GITHUB_RUN_ATTEMPT": "3"}),
                        self.assertRaisesRegex(Rejected, "belongs to another operation"),
                    ):
                        reviewer.decide()
                    path.write_bytes(
                        encoded(
                            packet(
                                "source",
                                IDENTITY,
                                prepared["specification"],
                                prepared["approved_scope"],
                                {"infra/main.tf": "# replaced"},
                            )
                        )
                    )
                    with self.assertRaisesRegex(Rejected, "prepared review packet changed"):
                        reviewer.decide()
