"""Review packet custody and all three reviewer adapters (claude, github-models, codex)."""

from email.message import Message
from io import BytesIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import urllib.error

from shared import reviewer
from shared.config import TenantConfig
from shared.contracts import Rejected, encoded, sha256
from shared.github import HTTPFailure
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


class FakeResponse:
    def __init__(self, payload):
        self.stream = BytesIO(payload)

    def read(self, n=-1):
        return self.stream.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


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

    def test_github_models_adapter_sends_prompt_and_packet_and_fails_closed(self):
        decision = dict(decision="approve", safety_assessment="Safe", reasons=["Reviewed source"])
        ok_body = json.dumps(
            {"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(decision)}}]}
        ).encode()
        captured = {}

        class Opener:
            def __init__(self, body=None, error=None):
                self.body, self.error = body, error

            def open(self, req, timeout=0):
                captured["url"] = req.full_url
                captured["payload"] = json.loads(req.data.decode())
                if self.error:
                    raise self.error
                return FakeResponse(self.body)

        with patch("urllib.request.build_opener", return_value=Opener(body=ok_body)):
            out = reviewer.call_github_models("source", b'{"phase":"source"}', "openai/gpt-4.1", "gh-token")
        self.assertEqual(json.loads(out), decision)
        self.assertEqual(captured["url"], reviewer.GITHUB_MODELS_URL)
        self.assertEqual(captured["payload"]["messages"][0]["role"], "system")
        self.assertIn("OpenTofu", captured["payload"]["messages"][0]["content"])
        self.assertEqual(captured["payload"]["messages"][1]["content"], '{"phase":"source"}')
        self.assertEqual(captured["payload"]["max_tokens"], reviewer.GITHUB_MODELS_MAX_TOKENS)

        # Oversize input fails closed without truncating.
        with self.assertRaisesRegex(Rejected, "exceeds github-models budget"):
            reviewer.call_github_models(
                "source", b"x" * (reviewer.GITHUB_MODELS_INPUT_LIMIT + 1), "openai/gpt-4.1", "gh-token"
            )

        # HTTP 413 / 429 fail closed.
        for code in (413, 429):
            err = urllib.error.HTTPError(reviewer.GITHUB_MODELS_URL, code, "err", Message(), BytesIO(b""))
            with (
                self.subTest(code=code),
                patch("urllib.request.build_opener", return_value=Opener(error=err)),
                self.assertRaises(HTTPFailure),
            ):
                reviewer.call_github_models("source", b"{}", "openai/gpt-4.1", "gh-token")

        # Truncated finish_reason or refusal fail closed.
        for bad in [
            {"choices": [{"finish_reason": "length", "message": {"content": json.dumps(decision)}}]},
            {"choices": [{"finish_reason": "stop", "message": {"refusal": "cannot comply", "content": ""}}]},
            {"choices": []},
        ]:
            with (
                self.subTest(bad=bad),
                patch("urllib.request.build_opener", return_value=Opener(body=json.dumps(bad).encode())),
                self.assertRaises(Rejected),
            ):
                reviewer.call_github_models("source", b"{}", "openai/gpt-4.1", "gh-token")

    def test_decide_validates_all_three_adapters_and_checks_packet_digest(self):
        prepared = packet(
            "source", IDENTITY, {"stacks": [{"id": "default"}]}, {"scope": "approved"}, {"infra/main.tf": "# source"}
        )
        decision = dict(decision="approve", safety_assessment="Safe", reasons=["Reviewed source"])
        for adapter, extra_env in [
            ("claude", {"INFRA_CLAUDE_CONCLUSION": "success", "INFRA_CLAUDE_OUTPUT": json.dumps(decision)}),
            ("codex", {"INFRA_CODEX_CONCLUSION": "success", "INFRA_CODEX_OUTPUT": json.dumps(decision)}),
            ("github-models", {"INFRA_GITHUB_MODELS_CONCLUSION": "success"}),
        ]:
            with self.subTest(adapter=adapter), tempfile.TemporaryDirectory() as root:
                area = Path(root) / "infra-fixture"
                area.mkdir()
                path = area / "review-packet.json"
                path.write_bytes(encoded(prepared))
                if adapter == "github-models":
                    (area / "model-output.json").write_text(json.dumps(decision), encoding="utf-8")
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
