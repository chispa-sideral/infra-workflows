"""Review packet custody and both reviewer adapters (claude, codex)."""

from dataclasses import replace
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from infra_workflow import reviewer
from infra_workflow.config import ReviewerAdapterConfig, TenantConfig, parse_settings
from infra_workflow.contracts import Rejected, encoded, sha256
from infra_workflow.opentofu import BASE_ENVIRONMENT, process_environment
from infra_workflow.review import adapter_result, packet
from infra_workflow.runtime import Bootstrap
from infra_workflow.signed_scope import PROSE_LIMIT, limit_prose
from jobs.report.scripts.report import decision_rows

IDENTITY = dict(
    repository_id="123",
    source_sha="a" * 40,
    implementation_sha="b" * 40,
    workflow_sha="c" * 40,
    workflow_repository="chispa-sideral/infra-workflows",
    state_repository="tenant/infra-state",
    config_commit="e" * 40,
    run_id="17",
    run_attempt="2",
    operation="preview",
    operation_id="fixture",
)
EDGE = {"id": "edge", "adapter": "opentofu", "path": "infra/edge", "providers": ["cloudflare/cloudflare"]}
STACKS = [
    {"id": "default", "adapter": "opentofu", "path": "infra", "providers": []},
    EDGE | {"tenant_logins": ["777/cloudflare/cloudflare"]},
]


def make_boot():
    return Bootstrap("tenant/infra-state", "e" * 40, "AGE-SECRET-KEY-1FAKE", ("broker",))


def make_config(adapter, model="", files=None, *, base_url="", auth="", allowed=(), adapters=None):
    return TenantConfig(
        state_repository="tenant/infra-state",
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
        issued_logins={"preview": ("cloudflare/cloudflare",)},
    )


def make_prepared(effective_reviewer=None, *, reviewer_choice=None):
    approved_scope = {"effective_reviewer": effective_reviewer}
    if reviewer_choice is not None:
        approved_scope["reviewer"] = reviewer_choice
    return {"phase": "source", "sources": {"infra/main.tf": "# source"}, "approved_scope": approved_scope}


JOB_SECRETS = {
    "GH_TOKEN": "job-token",
    "INFRA_BOOTSTRAP": "brokered-identities",
    "INFRA_STATE_TOKEN": "state-token",
    "INFRA_GITHUB_PROVIDER_TOKEN": "provider-token",
    "ACTIONS_ID_TOKEN_REQUEST_URL": "https://oidc.example.invalid/request",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "oidc-request-bearer",
    "ACTIONS_RUNTIME_TOKEN": "runtime-token",
    "OPENAI_API_KEY": "ambient-openai",
    "ANTHROPIC_AUTH_TOKEN": "ambient-anthropic",
}
CHILD_VARIABLES = {
    "claude": {"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "CLAUDE_CODE_MAX_RETRIES"},
    "codex": {"CODEX_HOME"},
}


def started(*results, platforms=("linux-x64",)):
    """A stand-in for `subprocess.run`: `npm ci` leaves Claude's binary, a CLI run takes the next result."""
    remaining = iter(results)

    def run(command, **arguments):
        if command[0] != "npm":
            return next(remaining)
        for platform in platforms:
            package = Path(arguments["cwd"]) / f"node_modules/@anthropic-ai/claude-code-{platform}"
            package.mkdir(parents=True)
            (package / "claude").touch()

    return run


class ReviewerCustodyTests(unittest.TestCase):
    decision = {"decision": "approve", "reasons": ["Safe"], "safety_assessment": "Reviewed"}

    def review(self, cfg, adapter, *, requested=None, secrets=None):
        """One source review by a single reviewer: the CLI call, its record, outputs and written files."""
        prepared = packet(
            "source", IDENTITY, {"stacks": STACKS}, {"effective_reviewer": requested}, {"infra/main.tf": "# source"}
        )
        if adapter == "claude":
            stdout = json.dumps({"type": "result", "is_error": False, "structured_output": self.decision})
        else:
            message = {"type": "agent_message", "text": json.dumps(self.decision)}
            stdout = "\n".join(
                map(json.dumps, [{"type": "item.completed", "item": message}, {"type": "turn.completed"}])
            )
        homes = {}

        completed = started(subprocess.CompletedProcess([], 0, stdout, ""))

        def run(command, **arguments):
            if command[0] != "npm":
                homes["files"] = {path.name: path.read_text() for path in Path(arguments["cwd"]).iterdir()}
            return completed(command, **arguments)

        if secrets is not None:
            load = patch.object(reviewer, "_load_reviewer_secrets", return_value=secrets)
        else:
            load = patch.object(reviewer, "_load_reviewer_secrets", side_effect=AssertionError("no secrets"))
        with tempfile.TemporaryDirectory() as root:
            area = Path(root) / "infra-fixture"
            area.mkdir()
            env = JOB_SECRETS | {
                "PATH": os.environ["PATH"],
                "RUNNER_TEMP": root,
                "GITHUB_OUTPUT": str(Path(root) / "output"),
                "INFRA_REVIEW_PHASE": "source",
                "GITHUB_RUN_ID": "17",
                "GITHUB_RUN_ATTEMPT": "2",
            }
            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(
                    reviewer, "context", return_value=(os.environ, prepared, area, "authorization", make_boot(), cfg)
                ),
                load,
                patch.object(reviewer, "output") as output,
                patch.object(subprocess, "run", side_effect=run) as calls,
                patch("builtins.print"),
            ):
                reviewer.prepare_review()
                digest = sha256((area / "review-packet.json").read_bytes())
                with patch.dict(os.environ, {"INFRA_REVIEW_AREA": str(area), "INFRA_REVIEW_PACKET_SHA256": digest}):
                    reviewer.decide()
            install, cli = calls.call_args_list
            # No model-driven process, nor the CLI install, sees the job's OIDC capability or credentials.
            for call in (install, cli):
                self.assertTrue(set(JOB_SECRETS).isdisjoint(call.kwargs["env"]))
                self.assertTrue(set(JOB_SECRETS.values()).isdisjoint(call.kwargs["env"].values()))
                self.assertNotIn("GITHUB_OUTPUT", call.kwargs["env"])
            written = "".join(path.read_text() for path in area.iterdir() if path.is_file())
            record = json.loads((area / "decision.json").read_bytes())
            output.assert_any_call("decision", "approve")
            output.assert_any_call("binding", prepared["binding"])
            output.assert_any_call("authorization", "authorization")
            output.assert_any_call("config_commit", "e" * 40)
        return cli, record, written, homes["files"]

    def test_single_reviewer_runs_as_a_filtered_child_with_only_its_own_credential(self):
        for adapter, model, secrets, variable, label in [
            (
                "claude",
                "claude-sonnet",
                {"claude_oauth_token": "fake-model-key"},
                "CLAUDE_CODE_OAUTH_TOKEN",
                "claude:claude-sonnet",
            ),
            ("claude", "", {"anthropic_api_key": "fake-model-key"}, "ANTHROPIC_API_KEY", "claude"),
            ("codex", "gpt-example", {"openai_api_key": "fake-model-key"}, "CODEX_API_KEY", "codex:gpt-example"),
            ("codex", "", {"openai_api_key": "fake-model-key"}, "CODEX_API_KEY", "codex"),
        ]:
            with self.subTest(adapter=adapter, model=model):
                cfg = make_config(adapter, model=model, files={"reviewer.sops.json": b"enc"})
                cli, record, written, _ = self.review(cfg, adapter, secrets=secrets | {"unrelated": "other-key"})
                env, command = cli.kwargs["env"], cli.args[0]
                self.assertEqual(env[variable], "fake-model-key")
                self.assertEqual(set(env) - BASE_ENVIRONMENT, {variable} | CHILD_VARIABLES[adapter])
                self.assertNotIn("other-key", env.values())
                self.assertEqual("--model" in command, bool(model))
                self.assertFalse(any("effort" in argument for argument in command))
                self.assertEqual((record["reviewer"], record["attempts"]), (label, []))
                self.assertEqual(record["decision"] | self.decision, record["decision"])
                self.assertNotIn("fake-model-key", written)
                self.assertIn("# source", cli.kwargs["input"])

    def test_keyless_custom_endpoint_never_loads_stored_credentials(self):
        url = "https://llm.example.invalid/v1"
        for files in [{}, {"reviewer.sops.json": b"enc"}]:
            with self.subTest(has_secret_file=bool(files)):
                cfg = make_config("claude", model="claude-sonnet", files=files, base_url=url, auth="none")
                cli, _, _, _ = self.review(cfg, "claude")
                self.assertEqual(
                    (cli.kwargs["env"]["ANTHROPIC_BASE_URL"], cli.kwargs["env"]["ANTHROPIC_API_KEY"]), (url, "keyless")
                )
                cfg = make_config("codex", model="gpt-example", files=files, base_url=url, auth="none")
                cli, _, _, home = self.review(cfg, "codex")
                self.assertNotIn("CODEX_API_KEY", cli.kwargs["env"])
                self.assertIn('model_provider = "infra_custom"', home["config.toml"])
                self.assertIn(f'base_url = "{url}"', home["config.toml"])
                self.assertIn("requires_openai_auth = false", home["config.toml"])

    def test_scope_selected_reviewer_uses_its_own_adapter_endpoint_and_credential(self):
        cfg = make_config(
            "claude",
            model="claude-sonnet",
            files={"reviewer.sops.json": b"enc"},
            allowed=(("codex", "gpt-example"),),
            adapters={"claude": ReviewerAdapterConfig(base_url="https://llm.example.invalid", auth="none")},
        )
        secrets = {"openai_api_key": "fake-model-key", "anthropic_api_key": "unselected-key"}
        requested = {"adapter": "codex", "model": "gpt-example"}
        cli, record, _, _ = self.review(cfg, "codex", requested=requested, secrets=secrets)
        self.assertEqual(cli.kwargs["env"]["CODEX_API_KEY"], "fake-model-key")
        self.assertNotIn("unselected-key", cli.kwargs["env"].values())
        self.assertEqual(record["reviewer"], "codex:gpt-example")
        # The tenant default stays keyless and never decrypts the stored credentials.
        cli, record, _, _ = self.review(cfg, "claude")
        self.assertEqual(cli.kwargs["env"]["ANTHROPIC_API_KEY"], "keyless")

    def test_retired_github_models_adapter_is_rejected(self):
        with self.assertRaisesRegex(Rejected, "unsupported reviewer adapter"):
            parse_settings(json.dumps({"reviewer": {"adapter": "github-models"}}).encode())

    def test_decide_admits_only_the_recorded_decision_of_this_operation_and_packet(self):
        prepared = packet(
            "source", IDENTITY, {"stacks": [{"id": "default"}]}, {"scope": "approved"}, {"infra/main.tf": "# source"}
        )
        with tempfile.TemporaryDirectory() as root:
            area = Path(root) / "infra-fixture"
            area.mkdir()
            path = area / "review-packet.json"
            path.write_bytes(encoded(prepared))
            admitted = adapter_result("claude", "success", json.dumps(self.decision), prepared)
            (area / "decision.json").write_bytes(encoded({"reviewer": "claude", "attempts": [], "decision": admitted}))
            env = dict(
                RUNNER_TEMP=root,
                INFRA_REVIEW_AREA=str(area),
                INFRA_REVIEW_PACKET_SHA256=sha256(path.read_bytes()),
                INFRA_REVIEW_PHASE="source",
                GITHUB_RUN_ID="17",
                GITHUB_RUN_ATTEMPT="2",
            )
            with patch.dict(os.environ, env, clear=True), patch.object(reviewer, "output") as output:
                reviewer.decide()
                output.assert_any_call("binding", prepared["binding"])
                with (
                    patch.dict(os.environ, {"GITHUB_RUN_ATTEMPT": "3"}),
                    self.assertRaisesRegex(Rejected, "belongs to another operation"),
                ):
                    reviewer.decide()
                (area / "decision.json").write_bytes(encoded({"decision": {"decision": "approve"}}))
                with self.assertRaises(Rejected):
                    reviewer.decide()
                changed = packet(
                    "source", IDENTITY, prepared["specification"], prepared["approved_scope"], {"infra/main.tf": "# x"}
                )
                path.write_bytes(encoded(changed))
                with self.assertRaisesRegex(Rejected, "prepared review packet changed"):
                    reviewer.decide()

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

    def test_scope_refused_while_preparing_the_review_reaches_the_report(self):
        with (
            tempfile.TemporaryDirectory() as root,
            patch.dict(
                os.environ,
                {"INFRA_REVIEW_PHASE": "source", "RUNNER_TEMP": root, "GITHUB_OUTPUT": str(Path(root) / "output")},
            ),
            patch.object(
                reviewer,
                "context",
                side_effect=lambda **_: limit_prose("---\nref: main\n---\n" + "x" * (PROSE_LIMIT + 1)),
            ),
        ):
            with self.assertRaisesRegex(Rejected, "6145 bytes"):
                reviewer.prepare_review()
            name, _, area = (Path(root) / "output").read_text().strip().partition("=")
            self.assertEqual(name, "area")
            record = json.loads((Path(area) / "failure.json").read_bytes())
        report = " ".join(decision_rows("source-decision", "Trust gate", record, False))
        for expected in ["**Trust gate failed:**", "6145 bytes", "limit is 6144", "Keep limits", "CONSUMERS.md#3-"]:
            self.assertIn(expected, report)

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
            (make_prepared(None, reviewer_choice=["codex/gpt-5.4:medium", "claude/other:high"]), "not authorized"),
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


class OrderedReviewerTests(unittest.TestCase):
    entries = ["claude/sonnet:medium", "codex/astra:high"]
    limited = subprocess.CompletedProcess([], 1, '{"type":"result","is_error":true,"api_error_status":429}', "")

    def test_removing_selection_requires_an_authorized_default_before_inference(self):
        cfg = replace(make_config("claude", allowed=(("codex", "astra"),)), inherited_reviewers=True)
        prepared = make_prepared(["codex/astra:medium"])
        with (
            patch.dict(os.environ, {"INFRA_REVIEW_PHASE": "source"}),
            patch.object(
                reviewer, "context", return_value=(os.environ, prepared, None, "authorization", make_boot(), cfg)
            ),
            self.assertRaisesRegex(Rejected, "no authorized shared reviewer"),
        ):
            reviewer.prepare_review()

    def test_quota_falls_back_with_isolated_credentials_and_preserves_both_bindings(self):
        for phase in ("source", "effects"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as root:
                area = Path(root) / "infra-fixture"
                area.mkdir()
                cfg = make_config(
                    "claude", "sonnet", base_url="https://example.invalid", auth="none", allowed=(("codex", "astra"),)
                )
                prepared = packet(
                    "source",
                    IDENTITY,
                    {"stacks": STACKS},
                    {"effective_reviewer": self.entries},
                    {"infra/main.tf": "# source"},
                )
                reviewed = prepared
                decision = {"decision": "approve", "reasons": ["Safe"], "safety_assessment": "Reviewed"}
                if phase == "effects":
                    reviewed = packet(
                        "effects",
                        IDENTITY,
                        prepared["specification"],
                        prepared["approved_scope"],
                        prepared["sources"],
                        {"status": "changes", "review_sha256": "a" * 64, "effects": {}},
                    )
                    decision = {
                        "decision": "approve",
                        "reasons": ["Safe"],
                        "scope_assessment": "OK",
                        "effects_assessment": "OK",
                    }
                events = [
                    {"type": "item.completed", "item": {"type": "agent_message", "text": json.dumps(decision)}},
                    {"type": "turn.completed"},
                ]
                result = subprocess.CompletedProcess([], 0, "\n".join(map(json.dumps, events)), "")
                env = dict(
                    RUNNER_TEMP=root,
                    INFRA_REVIEW_PHASE=phase,
                    GITHUB_RUN_ID="17",
                    GITHUB_RUN_ATTEMPT="2",
                    INFRA_REVIEW_AREA=str(area),
                    INFRA_REVIEW_PACKET_SHA256=sha256(encoded(reviewed)),
                    INFRA_REVIEW_FILE="review",
                    INFRA_REVIEW_SHA256="hash",
                    GH_TOKEN="sensitive",
                    ANTHROPIC_AUTH_TOKEN="sensitive",
                )
                with (
                    patch.dict(os.environ, env),
                    patch.object(
                        reviewer,
                        "context",
                        return_value=(os.environ, prepared, area, "authorization", make_boot(), cfg),
                    ),
                    patch.object(reviewer, "preview_review"),
                    patch.object(reviewer, "effects_packet", return_value=reviewed),
                    patch.object(
                        reviewer,
                        "_load_reviewer_secrets",
                        return_value={"openai_api_key": "test-key", "anthropic_api_key": "private"},
                    ),
                    patch.object(reviewer, "output") as output,
                    patch.object(subprocess, "run", side_effect=started(self.limited, result)) as run,
                    patch("builtins.print"),
                ):
                    reviewer.prepare_review()
                    reviewer.decide()
                install, first, fallback_install, second = run.call_args_list
                for call in (install, first, fallback_install, second):
                    self.assertNotIn("sensitive", call.kwargs["env"].values())
                    self.assertNotIn("private", call.kwargs["env"].values())
                # Each CLI is installed alone, from its own lockfile, and the fallback's only after the first gave up.
                for call, cli, adapter, program in (
                    (install, first, "claude", "node_modules/@anthropic-ai/claude-code-linux-x64/claude"),
                    (fallback_install, second, "codex", "node_modules/.bin/codex"),
                ):
                    self.assertEqual(call.args[0][:3], ["npm", "ci", "--ignore-scripts"])
                    tools = call.kwargs["cwd"]
                    for name in ("package.json", "package-lock.json"):
                        self.assertEqual(
                            (tools / name).read_bytes(), (reviewer.CLI_LOCKS / adapter / name).read_bytes()
                        )
                    self.assertEqual(cli.args[0][0], str(tools / program))
                self.assertNotEqual(first.kwargs["cwd"], second.kwargs["cwd"])
                self.assertEqual(first.kwargs["input"], second.kwargs["input"])
                self.assertEqual(first.kwargs["env"]["ANTHROPIC_API_KEY"], "keyless")
                self.assertEqual(first.kwargs["env"]["CLAUDE_CODE_MAX_RETRIES"], "4")
                self.assertNotIn("CODEX_API_KEY", first.kwargs["env"])
                self.assertEqual(second.kwargs["env"]["CODEX_API_KEY"], "test-key")
                self.assertNotIn("ANTHROPIC_API_KEY", second.kwargs["env"])
                self.assertIn('model_reasoning_effort="high"', second.args[0])
                self.assertIn('web_search="disabled"', second.args[0])
                self.assertIn("view_image", second.args[0])
                output.assert_any_call("decision", "approve")
                if phase == "source":
                    output.assert_any_call("binding", prepared["binding"])
                    output.assert_any_call("stacks", encoded(STACKS).decode())
                    output.assert_any_call("preview_logins", '["777/cloudflare/cloudflare","cloudflare/cloudflare"]')
                    output.assert_any_call("apply_logins", '["777/cloudflare/cloudflare"]')
                else:
                    output.assert_any_call("review_sha256", "a" * 64)
                    output.assert_any_call("source_sha", IDENTITY["source_sha"])
                record = json.loads((area / "decision.json").read_bytes())
                self.assertEqual(record["reviewer"], self.entries[1])
                self.assertEqual(record["attempts"], ["claude/sonnet:medium (rate limited)"])

    def test_terminal_decisions_and_ambiguous_failures_never_advance(self):
        cfg = make_config(
            "claude", "sonnet", base_url="https://example.invalid", auth="none", allowed=(("codex", "astra"),)
        )
        prepared = packet(
            "source", IDENTITY, {"stacks": STACKS}, {"effective_reviewer": self.entries}, {"infra/main.tf": "#"}
        )
        for choice in ["reject", "escalate", "approve", None]:
            with self.subTest(choice=choice), tempfile.TemporaryDirectory() as root:
                area = Path(root)
                (area / "decision-schema.json").write_text("{}")
                event = {
                    "type": "result",
                    "is_error": False,
                    "structured_output": {"decision": choice, "safety_assessment": "OK", "reasons": ["429"]},
                }
                with (
                    patch.object(
                        subprocess,
                        "run",
                        side_effect=started(subprocess.CompletedProcess([], 0, json.dumps(event), "")),
                    ) as run,
                    patch.object(reviewer, "_load_reviewer_secrets") as decrypt,
                ):
                    if choice:
                        reviewer.run_preferences(
                            area, cfg, make_boot(), reviewer.selections(self.entries), False, prepared
                        )
                        self.assertEqual(
                            json.loads((area / "decision.json").read_bytes())["decision"]["decision"], choice
                        )
                    else:
                        with self.assertRaises(Rejected):
                            reviewer.run_preferences(
                                area, cfg, make_boot(), reviewer.selections(self.entries), False, prepared
                            )
                    decrypt.assert_not_called()
                    self.assertEqual(run.call_count, 2)

    def test_a_claude_install_without_exactly_one_program_stops_the_gate(self):
        cfg = make_config(
            "claude", "sonnet", base_url="https://example.invalid", auth="none", allowed=(("codex", "astra"),)
        )
        for platforms in [(), ("linux-x64", "linux-x64-musl")]:
            with (
                self.subTest(platforms=platforms),
                tempfile.TemporaryDirectory() as root,
                patch.object(subprocess, "run", side_effect=started(platforms=platforms)) as run,
                self.assertRaisesRegex(Rejected, "no single program"),
            ):
                reviewer.run_preferences(
                    Path(root), cfg, make_boot(), reviewer.selections(self.entries), False, {"phase": "source"}
                )
            self.assertEqual(run.call_count, 1)

    def test_statusless_connection_failure_stops_at_claude(self):
        failed = subprocess.CompletedProcess([], 1, '{"type":"result","is_error":true,"api_error_status":null}', "")
        for url, retries in [("https://example.invalid", "4"), ("", "0")]:
            cfg = make_config(
                "claude", "sonnet", base_url=url, auth="none" if url else "", allowed=(("codex", "astra"),)
            )
            with (
                self.subTest(url=url),
                tempfile.TemporaryDirectory() as root,
                patch.object(subprocess, "run", side_effect=started(failed)) as run,
                patch.object(
                    reviewer, "_load_reviewer_secrets", return_value={"anthropic_api_key": "test-key"}
                ) as decrypt,
                patch("builtins.print"),
            ):
                area = Path(root)
                (area / "decision-schema.json").write_text("{}")
                with self.assertRaisesRegex(Rejected, "claude review did not complete"):
                    reviewer.run_preferences(
                        area, cfg, make_boot(), reviewer.selections(self.entries), False, {"phase": "effects"}
                    )
                self.assertEqual(run.call_count, 2)
                self.assertEqual(run.call_args.kwargs["env"]["CLAUDE_CODE_MAX_RETRIES"], retries)
                self.assertEqual(decrypt.call_count, 0 if url else 1)
                self.assertEqual(
                    json.loads((area / "failure.json").read_bytes()),
                    {"failure": "claude review did not complete (transport/connection error)", "attempts": []},
                )

    def test_an_upstream_500_advances_to_the_next_reviewer(self):
        cfg = make_config(
            "claude",
            "sonnet",
            adapters={a: ReviewerAdapterConfig("https://example.invalid", "none") for a in ("claude", "codex")},
        )
        prepared = packet("source", IDENTITY, {"stacks": STACKS}, {"scope": "test"}, {"infra/main.tf": "#"})
        failed = subprocess.CompletedProcess([], 1, '{"type":"result","is_error":true,"api_error_status":500}', "")
        decision = json.dumps({"decision": "approve", "reasons": ["Safe"], "safety_assessment": "Reviewed"})
        events = [
            {"type": "item.completed", "item": {"type": "agent_message", "text": decision}},
            {"type": "turn.completed"},
        ]
        approved = subprocess.CompletedProcess([], 0, "\n".join(map(json.dumps, events)), "")
        with (
            tempfile.TemporaryDirectory() as root,
            patch.object(subprocess, "run", side_effect=started(failed, approved)),
        ):
            area = Path(root)
            (area / "decision-schema.json").write_text("{}")
            reviewer.run_preferences(area, cfg, make_boot(), reviewer.selections(self.entries), False, prepared)
            record = json.loads((area / "decision.json").read_bytes())
        self.assertEqual(record["reviewer"], "codex/astra:high")
        self.assertEqual(record["attempts"], ["claude/sonnet:medium (provider unavailable)"])

    def test_a_rejection_names_only_the_class_of_the_failure(self):
        private = "private body https://example.invalid/key"
        claude = {"type": "result", "is_error": True, "result": private}
        for adapter, event, failure in [
            ("claude", claude | {"api_error_status": 400}, " (HTTP 400)"),
            ("claude", claude | {"api_error_status": 401}, " (HTTP 401)"),
            ("claude", claude | {"api_error_status": None}, " (transport/connection error)"),
            ("claude", claude, " (no HTTP status)"),
            ("claude", claude | {"api_error_status": private}, " (invalid HTTP status)"),
            ("claude", claude | {"api_error_status": 500, "structured_output": {"decision": "approve"}}, ""),
            (
                "codex",
                {"type": "turn.failed", "error": {"message": f"unexpected status 401 Unauthorized: {private}"}},
                " (HTTP 401)",
            ),
            ("codex", {"type": "turn.failed", "error": {"message": private}}, " (no HTTP status)"),
        ]:
            with self.subTest(event=event), self.assertRaises(Rejected) as rejected:
                reviewer.terminal_result(adapter, subprocess.CompletedProcess([], 1, json.dumps(event), private))
            self.assertEqual(str(rejected.exception), f"{adapter} review did not complete{failure}")

    def test_only_terminal_provider_status_can_advance(self):
        for event in [
            {"type": "result", "is_error": True, "result": "429 rate_limit_error"},
            {"type": "result", "is_error": True, "api_error_status": 401},
            {"type": "result", "is_error": True, "api_error_status": 429, "structured_output": {"decision": "reject"}},
            {"type": "turn.failed", "error": {"message": "untrusted 429"}},
        ]:
            with self.subTest(event=event), self.assertRaises(Rejected):
                reviewer.terminal_result(
                    "codex" if event["type"] == "turn.failed" else "claude",
                    subprocess.CompletedProcess([], 1, json.dumps(event), ""),
                )

    def test_only_inherited_defaults_skip_an_unconfigured_vendor(self):
        cfg = make_config("claude", adapters={"codex": ReviewerAdapterConfig("https://example.invalid", "none")})
        prepared = packet("source", IDENTITY, {"stacks": STACKS}, {"scope": "test"}, {"infra/main.tf": "#"})
        decision = json.dumps({"decision": "approve", "reasons": ["Safe"], "safety_assessment": "Reviewed"})
        with (
            tempfile.TemporaryDirectory() as root,
            patch.object(subprocess, "run"),
            patch.object(reviewer, "attempt", return_value=(decision, None)) as invoked,
        ):
            area = Path(root)
            reviewer.run_preferences(area, cfg, make_boot(), reviewer.selections(self.entries), True, prepared)
            self.assertEqual(invoked.call_count, 1)
            self.assertEqual(invoked.call_args.args[1], "codex")
            self.assertEqual(
                json.loads((area / "decision.json").read_bytes())["attempts"], ["claude/sonnet:medium (unconfigured)"]
            )
        with tempfile.TemporaryDirectory() as root, patch.object(subprocess, "run", side_effect=started()) as run:
            with self.assertRaisesRegex(Rejected, "exactly one"):
                reviewer.run_preferences(
                    Path(root), cfg, make_boot(), reviewer.selections(self.entries), False, prepared
                )
            self.assertEqual(run.call_count, 1)

    def test_codex_quota_and_outage_envelopes(self):
        for message, reason in [
            ("exceeded retry limit, last status: 429 Too Many Requests. Try again later.", "rate limited"),
            (
                "unexpected status 503 Service Unavailable: service unavailable, url: https://example.invalid",
                "provider unavailable",
            ),
            ("exceeded retry limit, last status: 500 Internal Server Error", "provider unavailable"),
        ]:
            events = [{"type": "error", "message": message}, {"type": "turn.failed", "error": {"message": message}}]
            result = subprocess.CompletedProcess([], 1, "\n".join(map(json.dumps, events)), "")
            self.assertEqual(reviewer.terminal_result("codex", result), (None, reason))

    def test_exhaustion_emits_only_safe_reasons(self):
        cfg = make_config(
            "claude",
            "sonnet",
            adapters={a: ReviewerAdapterConfig("https://example.invalid", "none") for a in ("claude", "codex")},
        )
        failed = subprocess.CompletedProcess(
            [], 1, '{"type":"turn.failed","error":{"message":"unexpected status 503 private"}}', ""
        )
        with (
            tempfile.TemporaryDirectory() as root,
            patch.object(subprocess, "run", side_effect=started(self.limited, failed)),
        ):
            area = Path(root)
            (area / "decision-schema.json").write_text("{}")
            with self.assertRaisesRegex(Rejected, "no reviewer available"):
                reviewer.run_preferences(
                    area, cfg, make_boot(), reviewer.selections(self.entries), False, {"phase": "source"}
                )
            record = json.loads((area / "failure.json").read_bytes())
            self.assertEqual(
                record["attempts"], ["claude/sonnet:medium (rate limited)", "codex/astra:high (provider unavailable)"]
            )
            self.assertFalse((area / "decision.json").exists())


@unittest.skipUnless(shutil.which("npm"), "Node.js required")
class ReviewerInstallTests(unittest.TestCase):
    """The committed lockfiles, installed from npm as a gate installs them, give a program that runs."""

    def version(self, adapter, package):
        lock = {
            name: (reviewer.CLI_LOCKS / adapter / name).read_bytes() for name in ("package.json", "package-lock.json")
        }
        with tempfile.TemporaryDirectory() as root:
            program = reviewer.install(adapter, Path(root), lock)
            env = process_environment(os.environ) | {"HOME": root}
            shown = subprocess.run(
                [str(program), "--version"],
                cwd=root,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=60,
                check=True,
            )
        self.assertIn(json.loads(lock["package.json"])["dependencies"][package], shown.stdout)

    def test_claude_runs_without_its_install_script(self):
        self.version("claude", "@anthropic-ai/claude-code")

    def test_codex_runs_from_its_lockfile(self):
        self.version("codex", "@openai/codex")
