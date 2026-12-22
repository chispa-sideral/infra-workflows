"""Review packet custody and both reviewer adapters (claude, codex)."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from shared import reviewer
from shared.config import ReviewerAdapterConfig, TenantConfig, parse_settings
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


def make_config(adapter, model="", files=None, *, base_url="", auth="", allowed=(), adapters=None):
    return TenantConfig(
        state_repository="chispa-sideral/infra-state",
        config_commit="e" * 40,
        allowed_signers=b"",
        workflow_repository="chispa-sideral/infra-workflows",
        recovery_recipient=None,
        reviewer_adapter=adapter,
        reviewer_model=model,
        files=files or {},
        reviewer_base_url=base_url,
        reviewer_auth=auth,
        reviewer_allowed=allowed,
        reviewer_adapters=adapters or {},
    )


def make_prepared(effective_reviewer=None, *, reviewer_choice=None):
    approved_scope = {"effective_reviewer": effective_reviewer}
    if reviewer_choice is not None:
        approved_scope["reviewer"] = reviewer_choice
    return {"phase": "source", "sources": {"infra/main.tf": "# source"}, "approved_scope": approved_scope}


class ReviewerCustodyTests(unittest.TestCase):
    def test_claude_adapter_uses_only_config_reviewer_secret_and_never_writes_it_to_packet(self):
        prepared = make_prepared()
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
        prepared = make_prepared()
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

    def test_claude_keyless_custom_endpoint_never_loads_secrets(self):
        prepared = make_prepared()
        for files in [{}, {"reviewer.sops.json": b"enc"}]:
            cfg = make_config(
                "claude",
                model="claude-sonnet-5-5",
                files=files,
                base_url="https://llm.example.invalid",
                auth="none",
            )
            with (
                self.subTest(has_secret_file=bool(files)),
                tempfile.TemporaryDirectory() as area,
                patch.dict(os.environ, {"INFRA_REVIEW_PHASE": "source"}),
                patch.object(
                    reviewer,
                    "context",
                    return_value=(os.environ, prepared, Path(area), "authorization", make_boot(), cfg),
                ),
                patch.object(reviewer, "_load_reviewer_secrets", side_effect=AssertionError("must not load secrets")),
                patch.object(reviewer, "output") as output,
            ):
                reviewer.prepare_review()
                output.assert_any_call("adapter", "claude")
                output.assert_any_call("claude_home", str(Path(area) / "claude-home"))
                output.assert_any_call("claude_config_dir", str(Path(area) / "claude-home" / ".claude"))
                self.assertEqual((Path(area) / "claude-home").stat().st_mode & 0o777, 0o700)
                output.assert_any_call("claude_oauth_token", "")
                output.assert_any_call("anthropic_api_key", "keyless")
                output.assert_any_call("anthropic_base_url", "https://llm.example.invalid")

    def test_codex_keyless_custom_endpoint_writes_config_and_never_loads_secrets(self):
        prepared = make_prepared()
        for files in [{}, {"reviewer.sops.json": b"enc"}]:
            cfg = make_config(
                "codex",
                model="gpt-5.4",
                files=files,
                base_url="https://llm.example.invalid/v1",
                auth="none",
            )
            with (
                self.subTest(has_secret_file=bool(files)),
                tempfile.TemporaryDirectory() as area,
                patch.dict(os.environ, {"INFRA_REVIEW_PHASE": "source"}),
                patch.object(
                    reviewer,
                    "context",
                    return_value=(os.environ, prepared, Path(area), "authorization", make_boot(), cfg),
                ),
                patch.object(reviewer, "_load_reviewer_secrets", side_effect=AssertionError("must not load secrets")),
                patch.object(reviewer, "output") as output,
            ):
                reviewer.prepare_review()
                output.assert_any_call("adapter", "codex")
                output.assert_any_call("openai_api_key", "")
                output.assert_any_call("codex_custom", "true")
                config_file = Path(area) / "codex-home" / "config.toml"
                self.assertEqual(config_file.stat().st_mode & 0o777, 0o600)
                text = config_file.read_text(encoding="utf-8")
                self.assertIn('model_provider = "infra_custom"', text)
                self.assertIn('base_url = "https://llm.example.invalid/v1"', text)
                self.assertIn('wire_api = "responses"', text)
                self.assertIn("requires_openai_auth = false", text)

    def test_prepare_review_rejects_custom_base_url_without_keyless_auth(self):
        prepared = make_prepared()
        cfg = make_config("codex", base_url="https://llm.example.invalid/v1", auth="")
        with (
            tempfile.TemporaryDirectory() as area,
            patch.dict(os.environ, {"INFRA_REVIEW_PHASE": "source"}),
            patch.object(
                reviewer, "context", return_value=(os.environ, prepared, Path(area), "authorization", make_boot(), cfg)
            ),
            patch.object(reviewer, "_load_reviewer_secrets", side_effect=AssertionError("must not load secrets")),
            self.assertRaisesRegex(Rejected, "keyless auth"),
        ):
            reviewer.prepare_review()

    def test_prepare_review_requires_explicit_effective_reviewer_and_rejects_unauthorized_before_secrets(self):
        cfg = make_config(
            "claude",
            model="claude-sonnet-5-5",
            files={"reviewer.sops.json": b"enc"},
            allowed=(("codex", "gpt-5.4"),),
        )
        bad_packets = [
            ({"phase": "source", "sources": {"infra/main.tf": "# source"}}, "effective reviewer missing"),
            (
                {"phase": "source", "sources": {"infra/main.tf": "# source"}, "approved_scope": {}},
                "effective reviewer missing",
            ),
            (make_prepared({"adapter": "codex", "model": "gpt-4.1"}), "not authorized"),
            (
                make_prepared(None, reviewer_choice={"adapter": "codex", "model": "gpt-4.1"}),
                "not authorized",
            ),
        ]
        for prepared, pattern in bad_packets:
            with (
                self.subTest(pattern=pattern, prepared=prepared),
                tempfile.TemporaryDirectory() as area,
                patch.dict(os.environ, {"INFRA_REVIEW_PHASE": "source"}),
                patch.object(
                    reviewer,
                    "context",
                    return_value=(os.environ, prepared, Path(area), "authorization", make_boot(), cfg),
                ),
                patch.object(reviewer, "_load_reviewer_secrets", side_effect=AssertionError("must not load secrets")),
                self.assertRaisesRegex(Rejected, pattern),
            ):
                reviewer.prepare_review()

    def test_prepare_review_routes_both_custom_endpoints_and_mixed_credential_isolation(self):
        both_custom = make_config(
            "claude",
            model="claude-sonnet-5-5",
            files={"reviewer.sops.json": b"enc"},
            allowed=(("codex", "gpt-5.4"),),
            adapters={
                "claude": ReviewerAdapterConfig("https://claude.example.invalid", "none"),
                "codex": ReviewerAdapterConfig("https://codex.example.invalid/v1", "none"),
            },
        )
        for choice, expected_adapter, expected_model, expected_url in [
            (
                {"adapter": "claude", "model": "claude-sonnet-5-5"},
                "claude",
                "claude-sonnet-5-5",
                "https://claude.example.invalid",
            ),
            ({"adapter": "codex", "model": "gpt-5.4"}, "codex", "gpt-5.4", "https://codex.example.invalid/v1"),
        ]:
            for phase in ("source", "effects"):
                prepared = packet(
                    "source",
                    IDENTITY,
                    {"stacks": [{"id": "default"}]},
                    {"effective_reviewer": choice, "reviewer": choice},
                    {"infra/main.tf": "# source"},
                )
                review_doc = {
                    "source_sha": IDENTITY["source_sha"],
                    "state_blob": "1" * 40,
                    "state_commit": "2" * 40,
                    "plan_sha256": "f" * 64,
                    "stacks": [{"id": "default", "preview": {"status": "no_changes", "effects": {"resources": []}}}],
                }
                with (
                    self.subTest(adapter=expected_adapter, phase=phase),
                    tempfile.TemporaryDirectory() as area,
                    patch.dict(
                        os.environ,
                        {
                            "INFRA_REVIEW_PHASE": phase,
                            "INFRA_REVIEW_FILE": str(Path(area) / "review.json"),
                            "INFRA_REVIEW_SHA256": "0" * 64,
                            "INFRA_PLAN_SHA256": "f" * 64,
                        },
                    ),
                    patch.object(
                        reviewer,
                        "context",
                        return_value=(os.environ, prepared, Path(area), "authorization", make_boot(), both_custom),
                    ),
                    patch.object(reviewer, "preview_review", return_value=review_doc),
                    patch.object(
                        reviewer, "_load_reviewer_secrets", side_effect=AssertionError("must not load secrets")
                    ),
                    patch.object(reviewer, "output") as out,
                ):
                    reviewer.prepare_review()
                    out.assert_any_call("adapter", expected_adapter)
                    out.assert_any_call("model", expected_model)
                    if expected_adapter == "claude":
                        out.assert_any_call("anthropic_base_url", expected_url)
                        out.assert_any_call("anthropic_api_key", "keyless")
                    else:
                        out.assert_any_call("codex_custom", "true")
                        out.assert_any_call("openai_api_key", "")
                        self.assertIn(expected_url, (Path(area) / "codex-home" / "config.toml").read_text())

        # Mixed tenant: keyless Claude + vendor Codex (both directions), and both vendor keys in one file.
        mixed_claude_keyless = make_config(
            "claude",
            model="claude-sonnet-5-5",
            files={"reviewer.sops.json": b"enc"},
            allowed=(("codex", "gpt-5.4"),),
            adapters={"claude": ReviewerAdapterConfig("https://claude.example.invalid", "none")},
        )
        with (
            tempfile.TemporaryDirectory() as area,
            patch.dict(os.environ, {"INFRA_REVIEW_PHASE": "source"}),
            patch.object(
                reviewer,
                "context",
                return_value=(
                    os.environ,
                    make_prepared({"adapter": "claude", "model": "claude-sonnet-5-5"}),
                    Path(area),
                    "authorization",
                    make_boot(),
                    mixed_claude_keyless,
                ),
            ),
            patch.object(reviewer, "_load_reviewer_secrets", side_effect=AssertionError("must not load secrets")),
            patch.object(reviewer, "output") as out,
        ):
            reviewer.prepare_review()
            out.assert_any_call("adapter", "claude")
            out.assert_any_call("anthropic_base_url", "https://claude.example.invalid")
            out.assert_any_call("anthropic_api_key", "keyless")
        with (
            tempfile.TemporaryDirectory() as area,
            patch.dict(os.environ, {"INFRA_REVIEW_PHASE": "source"}),
            patch.object(
                reviewer,
                "context",
                return_value=(
                    os.environ,
                    make_prepared({"adapter": "codex", "model": "gpt-5.4"}),
                    Path(area),
                    "authorization",
                    make_boot(),
                    mixed_claude_keyless,
                ),
            ),
            patch.object(
                reviewer,
                "_load_reviewer_secrets",
                return_value={"claude_oauth_token": "claude-secret", "openai_api_key": "sk-codex-only"},
            ),
            patch.object(reviewer, "output") as out,
        ):
            reviewer.prepare_review()
            out.assert_any_call("adapter", "codex")
            out.assert_any_call("openai_api_key", "sk-codex-only")
            out.assert_any_call("codex_custom", "")
            for call in out.call_args_list:
                self.assertNotIn("claude-secret", call.args)

        mixed_codex_keyless = make_config(
            "codex",
            model="gpt-5.4",
            files={"reviewer.sops.json": b"enc"},
            allowed=(("claude", "claude-sonnet-5-5"),),
            adapters={"codex": ReviewerAdapterConfig("https://codex.example.invalid/v1", "none")},
        )
        with (
            tempfile.TemporaryDirectory() as area,
            patch.dict(os.environ, {"INFRA_REVIEW_PHASE": "source"}),
            patch.object(
                reviewer,
                "context",
                return_value=(
                    os.environ,
                    make_prepared({"adapter": "codex", "model": "gpt-5.4"}),
                    Path(area),
                    "authorization",
                    make_boot(),
                    mixed_codex_keyless,
                ),
            ),
            patch.object(reviewer, "_load_reviewer_secrets", side_effect=AssertionError("must not load secrets")),
            patch.object(reviewer, "output") as out,
        ):
            reviewer.prepare_review()
            out.assert_any_call("adapter", "codex")
            out.assert_any_call("codex_custom", "true")
            out.assert_any_call("openai_api_key", "")
            self.assertIn("https://codex.example.invalid/v1", (Path(area) / "codex-home" / "config.toml").read_text())
        with (
            tempfile.TemporaryDirectory() as area,
            patch.dict(os.environ, {"INFRA_REVIEW_PHASE": "source"}),
            patch.object(
                reviewer,
                "context",
                return_value=(
                    os.environ,
                    make_prepared({"adapter": "claude", "model": "claude-sonnet-5-5"}),
                    Path(area),
                    "authorization",
                    make_boot(),
                    mixed_codex_keyless,
                ),
            ),
            patch.object(
                reviewer,
                "_load_reviewer_secrets",
                return_value={"anthropic_api_key": "sk-ant-only", "openai_api_key": "sk-codex-secret"},
            ),
            patch.object(reviewer, "output") as out,
        ):
            reviewer.prepare_review()
            out.assert_any_call("adapter", "claude")
            out.assert_any_call("anthropic_api_key", "sk-ant-only")
            out.assert_any_call("anthropic_base_url", "")
            for call in out.call_args_list:
                self.assertNotIn("sk-codex-secret", call.args)

    def test_run_codex_isolates_env_unlinks_stale_output_and_retries_transient_stderr(self):
        with tempfile.TemporaryDirectory() as root:
            area = Path(root) / "infra-fixture"
            (area / "codex-home").mkdir(parents=True)
            (area / "prompt.txt").write_text("review prompt", encoding="utf-8")
            (area / "decision-schema.json").write_text("{}", encoding="utf-8")
            output_file = area / "codex-output.txt"
            output_file.write_text("stale", encoding="utf-8")

            calls = []

            def fake_run(command, **kwargs):
                calls.append((command, kwargs))
                self.assertFalse(output_file.exists())
                if len(calls) == 1:
                    return subprocess.CompletedProcess(
                        command, 1, stdout="", stderr="ERROR: error sending request: connection refused\n"
                    )
                output_file.write_text('{"decision":"approve"}', encoding="utf-8")
                return subprocess.CompletedProcess(command, 0, stdout="raw model log", stderr="")

            env = {
                "PATH": "/usr/bin:/bin",
                "RUNNER_TEMP": root,
                "GITHUB_WORKSPACE": root,
                "GITHUB_OUTPUT": "/tmp/should-not-leak",
                "INFRA_REVIEW_AREA": str(area),
                "INFRA_REVIEW_MODEL": "gpt-5.4",
                "OPENAI_API_KEY": "sk-leaked",
                "CODEX_API_KEY": "sk-leaked-2",
                "GH_TOKEN": "ghs_leaked",
                "INFRA_BOOTSTRAP": "secret",
            }
            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(reviewer.subprocess, "run", side_effect=fake_run),
                patch.object(reviewer.time, "sleep") as sleep,
                patch("builtins.print") as printer,
            ):
                reviewer.run_codex()

            self.assertEqual(len(calls), 2)
            sleep.assert_called_once_with(2)
            printer.assert_not_called()
            command, kwargs = calls[0]
            self.assertEqual(command[:4], ["codex", "exec", "--skip-git-repo-check", "--ephemeral"])
            self.assertIn("--sandbox", command)
            self.assertIn("read-only", command)
            self.assertIn("--model", command)
            self.assertIn("gpt-5.4", command)
            self.assertEqual(kwargs["input"], "review prompt")
            sub_env = kwargs["env"]
            self.assertEqual(sub_env["CODEX_HOME"], str(area / "codex-home"))
            for forbidden in ("OPENAI_API_KEY", "CODEX_API_KEY", "GH_TOKEN", "INFRA_BOOTSTRAP", "GITHUB_OUTPUT"):
                self.assertNotIn(forbidden, sub_env)
            self.assertEqual(output_file.stat().st_mode & 0o777, 0o600)

    def test_run_codex_does_not_retry_non_transient_or_partial_output_failures(self):
        cases = [
            ("non_transient_stderr", 1, "ERROR: 401 unauthorized\n", False, "codex review did not complete"),
            ("non_error_line_text", 1, "tool output: connection refused\n", False, "codex review did not complete"),
            (
                "partial_output_on_error",
                1,
                "ERROR: connection refused\n",
                True,
                "codex review did not complete",
            ),
            ("success_without_output", 0, "", False, "codex review produced no decision output"),
        ]
        for name, rc, stderr, write_partial, expected_msg in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as root:
                area = Path(root) / "infra-fixture"
                (area / "codex-home").mkdir(parents=True)
                (area / "prompt.txt").write_text("review prompt", encoding="utf-8")
                (area / "decision-schema.json").write_text("{}", encoding="utf-8")
                output_file = area / "codex-output.txt"

                def fake_run(command, **kwargs):
                    if write_partial:
                        output_file.write_text("partial", encoding="utf-8")
                    return subprocess.CompletedProcess(command, rc, stdout="", stderr=stderr)

                env = {
                    "PATH": "/usr/bin:/bin",
                    "RUNNER_TEMP": root,
                    "INFRA_REVIEW_AREA": str(area),
                }
                with (
                    patch.dict(os.environ, env, clear=True),
                    patch.object(reviewer.subprocess, "run", side_effect=fake_run) as run_mock,
                    patch.object(reviewer.time, "sleep") as sleep,
                    self.assertRaisesRegex(Rejected, expected_msg),
                ):
                    reviewer.run_codex()
                self.assertEqual(run_mock.call_count, 1)
                sleep.assert_not_called()
                self.assertFalse(output_file.exists())
                failure = json.loads((area / "failure.json").read_text(encoding="utf-8"))
                self.assertEqual(failure["failure"], expected_msg)

    def test_decide_custom_codex_reads_output_file_for_both_gates_and_blocks_failures(self):
        source_packet = packet(
            "source", IDENTITY, {"stacks": [{"id": "default"}]}, {"scope": "approved"}, {"infra/main.tf": "# source"}
        )
        effects_packet = packet(
            "effects",
            IDENTITY,
            {"stacks": [{"id": "default"}]},
            {"scope": "approved"},
            {"infra/main.tf": "# source"},
            preview={"status": "changes", "plan_sha256": "f" * 64, "effects": {"default": {"resources": []}}},
        )
        cases = [
            ("source", source_packet, dict(decision="approve", safety_assessment="Safe", reasons=["OK"])),
            (
                "effects",
                effects_packet,
                dict(decision="approve", scope_assessment="In scope", effects_assessment="Safe", reasons=["OK"]),
            ),
        ]
        for phase, prepared, decision in cases:
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as root:
                area = Path(root) / "infra-fixture"
                area.mkdir()
                packet_path = area / "review-packet.json"
                packet_path.write_bytes(encoded(prepared))
                output_file = area / "codex-output.txt"
                output_file.write_text(json.dumps(decision, indent=2), encoding="utf-8")
                base_env = {
                    "RUNNER_TEMP": root,
                    "INFRA_REVIEW_AREA": str(area),
                    "INFRA_REVIEW_PACKET_SHA256": sha256(packet_path.read_bytes()),
                    "INFRA_REVIEW_PHASE": phase,
                    "INFRA_REVIEW_ADAPTER": "codex",
                    "INFRA_REVIEW_MODEL": "gpt-5.4",
                    "INFRA_CODEX_CUSTOM": "true",
                    "INFRA_CODEX_CONCLUSION": "success",
                    "GITHUB_RUN_ID": "17",
                    "GITHUB_RUN_ATTEMPT": "2",
                }
                with patch.dict(os.environ, base_env, clear=True), patch.object(reviewer, "output") as out:
                    reviewer.decide()
                    out.assert_any_call("decision", "approve")

                # Failed conclusion must reject even with a valid output file on disk.
                with (
                    patch.dict(os.environ, base_env | {"INFRA_CODEX_CONCLUSION": "failure"}, clear=True),
                    self.assertRaisesRegex(Rejected, "did not complete"),
                ):
                    reviewer.decide()
                self.assertTrue((area / "failure.json").is_file())

                # Invalid UTF-8 and oversized / missing files must reject and record failure.json.
                output_file.write_bytes(b"\xff\xfe")
                with patch.dict(os.environ, base_env, clear=True), self.assertRaises(Rejected):
                    reviewer.decide()
                output_file.write_bytes(b"x" * 16385)
                with patch.dict(os.environ, base_env, clear=True), self.assertRaises(Rejected):
                    reviewer.decide()
                output_file.unlink()
                with patch.dict(os.environ, base_env, clear=True), self.assertRaises(Rejected):
                    reviewer.decide()
